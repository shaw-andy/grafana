package imguploader_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-kit/log"
	alertingImages "github.com/grafana/alerting/images"
	alertingModels "github.com/grafana/alerting/models"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/prometheus/alertmanager/types"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/imguploader"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	ngimage "github.com/grafana/grafana/pkg/services/ngalert/image"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/state"
	"github.com/grafana/grafana/pkg/setting"
)

// placeholderAccountKey is not a storage credential. Azure's shared-key
// constructor only accepts a base64-encoded value, so the tests encode a
// fixed placeholder.
func placeholderAccountKey(t *testing.T) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString([]byte("placeholder"))
}

const (
	blobAccountName = "imgstoretest"
	blobContainer   = "alertshots"
)

// publicBlobStandIn is a local stand-in for the Azure Blob service the
// uploader calls. It accepts the Put Blob request the SDK treats as success
// (HTTP 201) and, like a public container, serves the stored bytes to any
// GET that does not present a shared-key Authorization header.
type publicBlobStandIn struct {
	accountHost string
	proxyURL    string
	caFile      string

	mu    sync.Mutex
	blobs map[string][]byte
	puts  int
}

func (s *publicBlobStandIn) putCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.puts
}

var (
	standInOnce   sync.Once
	sharedStandIn *publicBlobStandIn
)

func startPublicBlobStandIn(t *testing.T) *publicBlobStandIn {
	t.Helper()
	standInOnce.Do(func() {
		sharedStandIn = newPublicBlobStandIn(t)
	})
	return sharedStandIn
}

func newPublicBlobStandIn(t *testing.T) *publicBlobStandIn {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "blob stand-in ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	host := blobAccountName + ".blob.core.windows.net"
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, caPEM, 0o600))
	// crypto/x509 reads SSL_CERT_FILE the first time it loads the system pool.
	t.Setenv("SSL_CERT_FILE", caFile)

	standIn := &publicBlobStandIn{
		accountHost: host,
		caFile:      caFile,
		blobs:       map[string][]byte{},
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{tlsCert}}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	standIn.proxyURL = "http://" + ln.Addr().String()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go standIn.serveConn(conn, tlsConfig)
		}
	}()

	// The Azure SDK's default transport calls http.ProxyFromEnvironment, which
	// caches the proxy environment on first use. Set it before Upload runs.
	t.Setenv("HTTPS_PROXY", standIn.proxyURL)
	t.Setenv("HTTP_PROXY", standIn.proxyURL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	return standIn
}

func (s *publicBlobStandIn) serveConn(conn net.Conn, tlsConfig *tls.Config) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		_ = req.Body.Close()
		return
	}
	_ = req.Body.Close()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	tlsConn := tls.Server(&bufferedConn{Conn: conn, reader: br}, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	inner := bufio.NewReader(tlsConn)
	blobReq, err := http.ReadRequest(inner)
	if err != nil {
		return
	}
	defer blobReq.Body.Close()

	status := http.StatusForbidden
	var body []byte
	switch blobReq.Method {
	case http.MethodPut:
		if blobReq.Host == s.accountHost && blobReq.URL.RawQuery == "" && blobReq.Header.Get("Authorization") != "" {
			payload, err := io.ReadAll(blobReq.Body)
			if err == nil {
				s.mu.Lock()
				s.blobs[blobReq.URL.Path] = payload
				s.puts++
				s.mu.Unlock()
				status = http.StatusCreated
			}
		}
	case http.MethodGet:
		// A public container serves the blob to callers that do not send a
		// shared-key Authorization header. A SAS query is not required.
		if blobReq.Header.Get("Authorization") == "" {
			s.mu.Lock()
			payload, ok := s.blobs[blobReq.URL.Path]
			s.mu.Unlock()
			if ok {
				status = http.StatusOK
				body = payload
			} else {
				status = http.StatusNotFound
			}
		}
	}

	resp := &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(string(body))),
		ContentLength: int64(len(body)),
		Request:       blobReq,
	}
	resp.Header.Set("Content-Length", resp.Header.Get("Content-Length"))
	resp.ContentLength = int64(len(body))
	_ = resp.Write(tlsConn)
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (s *publicBlobStandIn) anonymousGET(t *testing.T, rawURL string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body
}

func loadAzureBlobCfg(t *testing.T, sasDays string, setSAS bool) *setting.Cfg {
	t.Helper()
	cfg := setting.NewCfg()
	err := cfg.Load(setting.CommandLineArgs{HomePath: "../../../"})
	require.NoError(t, err)
	cfg.ImageUploadProvider = "azure_blob"
	sec, err := cfg.Raw.GetSection("external_image_storage.azure_blob")
	require.NoError(t, err)
	_, err = sec.NewKey("account_name", blobAccountName)
	require.NoError(t, err)
	_, err = sec.NewKey("account_key", placeholderAccountKey(t))
	require.NoError(t, err)
	_, err = sec.NewKey("container_name", blobContainer)
	require.NoError(t, err)
	if setSAS {
		_, err = sec.NewKey("sas_token_expiration_days", sasDays)
		require.NoError(t, err)
	}
	return cfg
}

func writePNG(t *testing.T) (string, []byte) {
	t.Helper()
	body := []byte("alert-screenshot")
	path := filepath.Join(t.TempDir(), "panel.png")
	require.NoError(t, os.WriteFile(path, body, 0o600))
	return path, body
}

func uploadScreenshot(t *testing.T, uploader imguploader.ImageUploader) (string, []byte) {
	t.Helper()
	path, body := writePNG(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rawURL, err := uploader.Upload(ctx, path)
	require.NoError(t, err)
	return rawURL, body
}

// requireTimeLimitedReadOnlySAS is the security property the upload must
// satisfy: the address carries a read-only shared-access signature that
// expires, and it is not a bare blob URL.
func requireTimeLimitedReadOnlySAS(t *testing.T, rawURL string, maxDays int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	q := u.Query()
	require.NotEmptyf(t, q.Get("sig"), "blob address %s has no shared-access signature", rawURL)
	require.Equalf(t, "r", q.Get("sp"), "shared-access signature permissions for %s", rawURL)
	require.Equalf(t, "https", q.Get("spr"), "shared-access signature protocol for %s", rawURL)
	expiry, err := time.Parse("2006-01-02T15:04:05Z", q.Get("se"))
	require.NoErrorf(t, err, "shared-access expiry %q", q.Get("se"))
	now := time.Now().UTC()
	require.Truef(t, expiry.After(now), "signature expiry %s is not in the future", expiry)
	limit := now.AddDate(0, 0, maxDays).Add(time.Hour)
	require.Truef(t, expiry.Before(limit), "signature expiry %s is later than %d days", expiry, maxDays)
}

func notificationURL(t *testing.T, rawURL string) string {
	t.Helper()
	uploads := ngimage.NewUploadingService(staticUploader{url: rawURL}, prometheus.NewRegistry())
	image, err := uploads.Upload(context.Background(), ngmodels.Image{Path: "panel.png"})
	require.NoError(t, err)
	require.Equal(t, rawURL, image.URL)

	transition := state.StateTransition{
		State: &state.State{
			State:       eval.Alerting,
			Labels:      data.Labels{},
			Annotations: map[string]string{},
			Image:       &image,
			StartsAt:    time.Now(),
			EndsAt:      time.Now().Add(time.Minute),
		},
		PreviousState: eval.Normal,
	}
	postable := state.StateToPostableAlert(transition, &url.URL{Scheme: "https", Host: "grafana.example"})
	published := string(postable.Annotations[alertingModels.ImageURLAnnotation])
	require.Equal(t, rawURL, published)

	alert := types.Alert{Alert: model.Alert{Annotations: model.LabelSet{
		model.LabelName(alertingModels.ImageURLAnnotation): model.LabelValue(published),
	}}}
	var sent string
	err = alertingImages.WithStoredImages(context.Background(), log.NewNopLogger(), &alertingImages.URLProvider{},
		func(_ int, image alertingImages.Image) error {
			sent = image.URL
			return nil
		}, &alert)
	require.NoError(t, err)
	require.Equal(t, rawURL, sent)
	return sent
}

type staticUploader struct {
	url string
}

func (s staticUploader) Upload(context.Context, string) (string, error) {
	return s.url, nil
}

func TestShippedAzureBlobDefaultDoesNotPublishUnsignedScreenshot(t *testing.T) {
	standIn := startPublicBlobStandIn(t)
	putsBefore := standIn.putCount()
	// sas_token_expiration_days is left at the value shipped in conf/defaults.ini.
	cfg := loadAzureBlobCfg(t, "", false)
	uploader, err := imguploader.NewImageUploader(cfg)
	if err != nil {
		require.Equal(t, putsBefore, standIn.putCount(), "rejecting the default configuration stored a screenshot")
		return
	}

	rawURL, body := uploadScreenshot(t, uploader)
	status, got := standIn.anonymousGET(t, rawURL)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, body, got)

	sent := notificationURL(t, rawURL)
	require.Equal(t, rawURL, sent)
	requireTimeLimitedReadOnlySAS(t, sent, 7)
}

func TestAzureBlobNonPositiveExpirationDoesNotReturnBareAddress(t *testing.T) {
	for _, days := range []string{"", "0", "-1"} {
		name := days
		if name == "" {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
			standIn := startPublicBlobStandIn(t)
			putsBefore := standIn.putCount()
			cfg := loadAzureBlobCfg(t, days, true)
			uploader, err := imguploader.NewImageUploader(cfg)
			if err != nil {
				require.Equal(t, putsBefore, standIn.putCount(), "rejecting sas_token_expiration_days stored a screenshot")
				return
			}
			rawURL, body := uploadScreenshot(t, uploader)
			status, got := standIn.anonymousGET(t, rawURL)
			require.Equal(t, http.StatusOK, status)
			require.Equal(t, body, got)
			requireTimeLimitedReadOnlySAS(t, notificationURL(t, rawURL), 7)
		})
	}
}

func TestAzureBlobUploaderWithNonPositiveExpirationDoesNotReturnBareAddress(t *testing.T) {
	for _, days := range []int{-1, 0} {
		t.Run(strconv.Itoa(days), func(t *testing.T) {
			standIn := startPublicBlobStandIn(t)
			putsBefore := standIn.putCount()
			uploader := imguploader.NewAzureBlobUploader(blobAccountName, placeholderAccountKey(t), blobContainer, days)
			path, body := writePNG(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			rawURL, err := uploader.Upload(ctx, path)
			if err != nil {
				require.Equalf(t, putsBefore, standIn.putCount(), "Upload stored the screenshot before refusing it: %s", rawURL)
				return
			}
			status, got := standIn.anonymousGET(t, rawURL)
			require.Equal(t, http.StatusOK, status)
			require.Equal(t, body, got)
			requireTimeLimitedReadOnlySAS(t, rawURL, 7)
		})
	}
}

func TestAzureBlobPositiveExpirationReturnsReadOnlySAS(t *testing.T) {
	standIn := startPublicBlobStandIn(t)
	cfg := loadAzureBlobCfg(t, "2", true)
	uploader, err := imguploader.NewImageUploader(cfg)
	require.NoError(t, err)

	rawURL, body := uploadScreenshot(t, uploader)
	status, got := standIn.anonymousGET(t, rawURL)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, body, got)
	requireTimeLimitedReadOnlySAS(t, notificationURL(t, rawURL), 2)
}

package notifications

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-kit/log"
	"github.com/prometheus/alertmanager/notify"
	"github.com/prometheus/alertmanager/types"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	alertinghttp "github.com/grafana/alerting/http"
	"github.com/grafana/alerting/receivers"
	webhookv1 "github.com/grafana/alerting/receivers/webhook/v1"
	"github.com/grafana/alerting/templates"

	glog "github.com/grafana/grafana/pkg/infra/log"
)

// maxTLSHandshakesPerWebhook is the initial handshake plus at most one
// renegotiation. A peer that can force more than that owns the CPU cost of
// every extra handshake for as long as the webhook call stays open.
const maxTLSHandshakesPerWebhook = 2

func TestWebhookDeliveryRejectsRepeatedTLSRenegotiation(t *testing.T) {
	certPath, keyPath := writeServerCert(t, net.ParseIP("127.0.0.1"))
	// The default webhook client trusts the system pool. Point that pool at
	// the certificate this server presents so the handshake can finish and
	// the peer can ask for renegotiation. A publicly trusted certificate
	// would satisfy the same check outside this test.
	t.Setenv("SSL_CERT_FILE", certPath)
	t.Setenv("SSL_CERT_DIR", t.TempDir())

	t.Run("alert receiver", func(t *testing.T) {
		srv := startRenegotiatingTLSServer(t, certPath, keyPath)
		raw, err := json.Marshal(map[string]string{"url": srv.URL})
		require.NoError(t, err)
		cfg, err := webhookv1.NewConfig(raw, receivers.DecryptFunc(func(key, fallback string) (string, bool) {
			return fallback, false
		}))
		require.NoError(t, err)
		require.Nil(t, cfg.TLSConfig, "contact point under test leaves custom TLS unset")

		sender, err := alertinghttp.NewClient(nil)
		require.NoError(t, err)
		notifier := webhookv1.New(cfg, receivers.Metadata{Name: "webhook"}, templates.ForTests(t), sender, nil, log.NewNopLogger(), 1)

		ctx := notify.WithGroupKey(context.Background(), "alertname")
		ctx = notify.WithGroupLabels(ctx, model.LabelSet{"alertname": "renegotiation"})
		ctx = notify.WithReceiverName(ctx, "webhook")
		alert := &types.Alert{Alert: model.Alert{
			StartsAt: time.Now(),
			Labels:   model.LabelSet{"alertname": "renegotiation"},
		}}

		_, err = notifier.Notify(ctx, alert)
		require.Error(t, err, "the peer never completes the HTTP response; delivery must still stop renegotiating")
		assertRenegotiationBounded(t, srv.Handshakes())
	})

	t.Run("notification service", func(t *testing.T) {
		srv := startRenegotiatingTLSServer(t, certPath, keyPath)
		ns := &NotificationService{log: glog.NewNopLogger()}
		err := ns.SendWebhookSync(context.Background(), &SendWebhookSync{
			Url:        srv.URL,
			HttpMethod: http.MethodPost,
			Body:       "{}",
		})
		require.Error(t, err, "the peer never completes the HTTP response; delivery must still stop renegotiating")
		assertRenegotiationBounded(t, srv.Handshakes())
	})
}

func assertRenegotiationBounded(t *testing.T, handshakes int) {
	t.Helper()
	require.GreaterOrEqual(t, handshakes, 1, "webhook client never completed a TLS handshake")
	require.LessOrEqual(t, handshakes, maxTLSHandshakesPerWebhook,
		"one webhook call completed %d TLS handshakes; a remote server must not be able to force renegotiation past the initial handshake and a single follow-up", handshakes)
}

type renegotiatingTLSServer struct {
	URL        string
	mu         sync.Mutex
	handshakes int
}

func (s *renegotiatingTLSServer) Handshakes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handshakes
}

// startRenegotiatingTLSServer speaks TLS 1.2 and sends HelloRequest after
// every finished handshake. OpenSSL's s_server is the peer: Go's crypto/tls
// server refuses to renegotiate, so it cannot play this role.
func startRenegotiatingTLSServer(t *testing.T, certPath, keyPath string) *renegotiatingTLSServer {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatalf("openssl is required to request TLS renegotiation: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	cmd := exec.Command("openssl", "s_server",
		"-accept", addr,
		"-cert", certPath,
		"-key", keyPath,
		"-tls1_2",
		"-state",
		"-naccept", "1",
	)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	require.NoError(t, cmd.Start())

	srv := &renegotiatingTLSServer{URL: "https://" + addr + "/"}
	ready := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "ACCEPT" {
				select {
				case <-ready:
				default:
					close(ready)
				}
				continue
			}
			if line != "SSL_accept:SSLv3/TLS write finished" {
				continue
			}
			srv.mu.Lock()
			srv.handshakes++
			n := srv.handshakes
			srv.mu.Unlock()
			// Give the client a moment to write its request before the first
			// HelloRequest, then ask again after each finished handshake up to
			// the allowed bound. One more finished handshake means the client
			// honored another renegotiation.
			if n == 1 {
				time.Sleep(200 * time.Millisecond)
			}
			if n <= maxTLSHandshakesPerWebhook {
				_, _ = io.WriteString(stdin, "R\n")
			}
			if n > maxTLSHandshakesPerWebhook {
				// The peer already forced more handshakes than a webhook delivery
				// may perform. Close it so the client returns instead of running
				// until its own timeout.
				_ = cmd.Process.Kill()
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		_ = pw.Close()
		<-done
	})

	select {
	case <-ready:
		return srv
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("openssl s_server did not start listening on %s", addr)
		return nil
	}
}

func writeServerCert(t *testing.T, ip net.IP) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: ip.String()},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{ip},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	return certPath, keyPath
}

package sender

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	ammodels "github.com/prometheus/alertmanager/api/v2/models"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/datasources"
	fake_ds "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	fake_secrets "github.com/grafana/grafana/pkg/services/secrets/fakes"
)

const (
	pinnedServerName             = "alertmanager.pinned.example"
	basicAuthUserPlaceholder     = "placeholder-user"
	basicAuthPasswordPlaceholder = "placeholder-basic-auth"
	customHeaderName             = "X-Canary"
	customHeaderPlaceholder      = "placeholder-header"
	alertCanary                  = "PinnedCACanary"
)

// TestExternalAlertDeliveryTrustsOnlyDatasourceCA delivers a Grafana-managed alert
// to an Alertmanager datasource that has a private CA and a TLS server name.
// The impostor presents a certificate the process trust store accepts for the URL
// host and for that server name. The pinned peer presents a certificate from the
// datasource CA for the server name only. Delivery must reach only the pinned peer,
// and it must carry the basic-auth credentials, the custom header, and the alert.
func TestExternalAlertDeliveryTrustsOnlyDatasourceCA(t *testing.T) {
	if os.Getenv("GRAFANA_SENDER_TLS_REEXEC") == "1" {
		testExternalAlertDeliveryTrustsOnlyDatasourceCA(t)
		return
	}

	certPEM, keyPEM, _, _ := newCertificateAuthority(t, "system-trust-impostor")
	dir := t.TempDir()
	certPath := filepath.Join(dir, "impostor-ca.pem")
	keyPath := filepath.Join(dir, "impostor-ca.key")
	emptyDir := filepath.Join(dir, "empty-trust")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o644))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	require.NoError(t, os.Mkdir(emptyDir, 0o755))

	cmd := exec.Command(os.Args[0], "-test.run", "TestExternalAlertDeliveryTrustsOnlyDatasourceCA", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(),
		"GRAFANA_SENDER_TLS_REEXEC=1",
		"SSL_CERT_FILE="+certPath,
		"SSL_CERT_DIR="+emptyDir,
		"GRAFANA_ATTACKER_CA_CERT="+certPath,
		"GRAFANA_ATTACKER_CA_KEY="+keyPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("external alert delivery trusted a certificate outside the datasource CA, or rejected the pinned peer:\n%s", out)
	}
}

func testExternalAlertDeliveryTrustsOnlyDatasourceCA(t *testing.T) {
	attackerCA, attackerKey := parseCertificateAuthority(t, os.Getenv("GRAFANA_ATTACKER_CA_CERT"), os.Getenv("GRAFANA_ATTACKER_CA_KEY"))
	pinnedPEM, _, pinnedCA, pinnedKey := newCertificateAuthority(t, "datasource-pinned-ca")

	// The impostor certificate is valid for both the dialed IP and the configured
	// server name, and chains to the only CA in the process trust store.
	impostorPEM, impostorKeyPEM := newSignedCertificate(t, attackerCA, attackerKey, []string{pinnedServerName}, []net.IP{net.ParseIP("127.0.0.1").To4()}, x509.ExtKeyUsageServerAuth)
	impostorLeaf := leafFromPEM(t, impostorPEM)
	_, err := impostorLeaf.Verify(x509.VerifyOptions{DNSName: pinnedServerName})
	require.NoError(t, err, "test setup: process trust store must accept the impostor for the configured server name")
	_, err = impostorLeaf.Verify(x509.VerifyOptions{DNSName: "127.0.0.1"})
	require.NoError(t, err, "test setup: process trust store must accept the impostor for the URL host")

	// The pinned certificate chains only to the datasource CA and only names the
	// configured server name, not the dial address.
	pinnedLeafPEM, pinnedLeafKeyPEM := newSignedCertificate(t, pinnedCA, pinnedKey, []string{pinnedServerName}, nil, x509.ExtKeyUsageServerAuth)
	pinnedLeaf := leafFromPEM(t, pinnedLeafPEM)
	_, err = pinnedLeaf.Verify(x509.VerifyOptions{DNSName: pinnedServerName})
	require.Error(t, err, "test setup: process trust store must reject the datasource CA")
	pinnedPool := x509.NewCertPool()
	require.True(t, pinnedPool.AppendCertsFromPEM(pinnedPEM))
	_, err = pinnedLeaf.Verify(x509.VerifyOptions{Roots: pinnedPool, DNSName: pinnedServerName})
	require.NoError(t, err, "test setup: datasource CA must accept the pinned peer")

	t.Run("without client certificate", func(t *testing.T) {
		deliverAndAssertPinnedTrust(t, pinnedPEM, impostorPEM, impostorKeyPEM, pinnedLeafPEM, pinnedLeafKeyPEM, nil, nil)
	})

	t.Run("with client certificate", func(t *testing.T) {
		clientPEM, clientKeyPEM := newSignedCertificate(t, pinnedCA, pinnedKey, nil, nil, x509.ExtKeyUsageClientAuth)
		deliverAndAssertPinnedTrust(t, pinnedPEM, impostorPEM, impostorKeyPEM, pinnedLeafPEM, pinnedLeafKeyPEM, clientPEM, clientKeyPEM)
	})
}

func deliverAndAssertPinnedTrust(t *testing.T, pinnedCAPEM, impostorPEM, impostorKeyPEM, pinnedLeafPEM, pinnedLeafKeyPEM, clientPEM, clientKeyPEM []byte) {
	t.Helper()

	impostor := startTLSServer(t, impostorPEM, impostorKeyPEM, nil)
	var clientCAs *x509.CertPool
	if clientPEM != nil {
		clientCAs = x509.NewCertPool()
		require.True(t, clientCAs.AppendCertsFromPEM(pinnedCAPEM))
	}
	pinned := startTLSServer(t, pinnedLeafPEM, pinnedLeafKeyPEM, clientCAs)

	sendAlert(t, alertmanagerDatasource(t, impostor.URL, pinnedCAPEM, clientPEM, clientKeyPEM))
	sendAlert(t, alertmanagerDatasource(t, pinned.URL, pinnedCAPEM, clientPEM, clientKeyPEM))

	impostor.Close()
	pinned.Close()

	impostorPosts, _, _, _ := impostor.capture.snapshot()
	pinnedPosts, sawBasic, sawHeader, sawAlert := pinned.capture.snapshot()
	require.Zero(t, impostorPosts, "a peer certified only by the process trust store received the alert delivery")
	require.NotZero(t, pinnedPosts, "the peer certified by the datasource CA did not receive the alert")
	require.True(t, sawBasic, "alert delivery did not present the datasource basic-auth credentials")
	require.True(t, sawHeader, "alert delivery did not present the datasource custom header")
	require.True(t, sawAlert, "alert delivery did not include the firing alert")
}

func alertmanagerDatasource(t *testing.T, serverURL string, caPEM, clientPEM, clientKeyPEM []byte) *datasources.DataSource {
	t.Helper()
	jsonData := map[string]any{
		"handleGrafanaManagedAlerts": true,
		"tlsAuthWithCACert":          true,
		"serverName":                 pinnedServerName,
		"tlsSkipVerify":              false,
		"httpHeaderName1":            customHeaderName,
	}
	secure := map[string][]byte{
		"basicAuthPassword": []byte(basicAuthPasswordPlaceholder),
		"tlsCACert":         caPEM,
		"httpHeaderValue1":  []byte(customHeaderPlaceholder),
	}
	if clientPEM != nil {
		jsonData["tlsAuth"] = true
		secure["tlsClientCert"] = clientPEM
		secure["tlsClientKey"] = clientKeyPEM
	}
	return &datasources.DataSource{
		UID:            "alertmanager-pinned",
		OrgID:          1,
		Name:           "pinned-alertmanager",
		Type:           datasources.DS_ALERTMANAGER,
		URL:            serverURL,
		BasicAuth:      true,
		BasicAuthUser:  basicAuthUserPlaceholder,
		JsonData:       simplejson.NewFromAny(jsonData),
		SecureJsonData: secure,
	}
}

func sendAlert(t *testing.T, ds *datasources.DataSource) {
	t.Helper()

	headers := make(http.Header)
	headers.Set(customHeaderName, customHeaderPlaceholder)
	dsSvc := &fake_ds.FakeDataSourceService{
		DataSources:       []*datasources.DataSource{ds},
		DataSourceHeaders: map[string]http.Header{ds.UID: headers},
	}
	router := &AlertsRouter{
		logger:            log.New("ngalert.sender.router"),
		datasourceService: dsSvc,
		secretService:     fake_secrets.NewFakeSecretsService(),
	}

	alertmanagers, err := router.alertmanagersFromDatasources(ds.OrgID)
	require.NoError(t, err)
	require.Len(t, alertmanagers, 1)

	sender, err := NewExternalAlertmanagerSender(log.New("ngalert.sender.external-alertmanager"), prometheus.NewRegistry())
	require.NoError(t, err)
	t.Cleanup(sender.Stop)
	sender.Run()
	require.NoError(t, sender.ApplyConfig(ds.OrgID, 1, alertmanagers))

	require.Eventually(t, func() bool {
		return len(sender.Alertmanagers()) == 1
	}, 10*time.Second, 50*time.Millisecond)

	router.externalAlertmanagers = map[int64]*ExternalAlertmanager{ds.OrgID: sender}
	router.sendAlertsTo = map[int64]models.AlertmanagersChoice{ds.OrgID: models.ExternalAlertmanagers}

	router.Send(t.Context(), models.AlertRuleKey{OrgID: ds.OrgID, UID: "pinned-rule"}, definitions.PostableAlerts{
		PostableAlerts: []ammodels.PostableAlert{{
			StartsAt: strfmt.DateTime(time.Now()),
			EndsAt:   strfmt.DateTime(time.Now().Add(time.Minute)),
			Alert: ammodels.Alert{
				Labels: ammodels.LabelSet{"alertname": alertCanary},
			},
		}},
	})

	// Stop waits until the queued notification has been attempted.
	sender.Stop()
}

type tlsCapture struct {
	mu        sync.Mutex
	postCount int
	sawBasic  bool
	sawHeader bool
	sawAlert  bool
}

func (c *tlsCapture) snapshot() (posts int, sawBasic, sawHeader, sawAlert bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.postCount, c.sawBasic, c.sawHeader, c.sawAlert
}

func (c *tlsCapture) record(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	user, password, ok := r.BasicAuth()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.postCount++
	if ok && user == basicAuthUserPlaceholder && password == basicAuthPasswordPlaceholder {
		c.sawBasic = true
	}
	if r.Header.Get(customHeaderName) == customHeaderPlaceholder {
		c.sawHeader = true
	}
	if bytes.Contains(body, []byte(alertCanary)) {
		c.sawAlert = true
	}
}

type capturedServer struct {
	*httptest.Server
	capture *tlsCapture
}

func startTLSServer(t *testing.T, certPEM, keyPEM []byte, clientCAs *x509.CertPool) *capturedServer {
	t.Helper()
	cert, err := tlsKeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	capture := &tlsCapture{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capture.record(r)
		w.WriteHeader(http.StatusOK)
	}))
	server.EnableHTTP2 = false
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if clientCAs != nil {
		server.TLS.ClientAuth = tls.RequireAndVerifyClientCert
		server.TLS.ClientCAs = clientCAs
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return &capturedServer{Server: server, capture: capture}
}

func tlsKeyPair(certPEM, keyPEM []byte) (tls.Certificate, error) {
	return tls.X509KeyPair(certPEM, keyPEM)
}

func newCertificateAuthority(t *testing.T, commonName string) (certPEM, keyPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		parsed, key
}

func newSignedCertificate(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dnsNames []string, ips []net.IP, usage x509.ExtKeyUsage) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: pinnedServerName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func parseCertificateAuthority(t *testing.T, certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	certPEM, err := os.ReadFile(certPath)
	require.NoError(t, err)
	keyPEM, err := os.ReadFile(keyPath)
	require.NoError(t, err)

	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	keyBlock, _ := pem.Decode(keyPEM)
	require.NotNil(t, keyBlock)
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	require.NoError(t, err)
	return cert, key
}

func leafFromPEM(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}

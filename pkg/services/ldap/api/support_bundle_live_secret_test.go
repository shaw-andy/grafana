package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ldap"
	"github.com/grafana/grafana/pkg/services/ldap/service"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/ssosettings/ssosettingstests"
	"github.com/grafana/grafana/pkg/services/supportbundles/bundleregistry"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
)

// configuredBindSecret is an obvious placeholder standing in for the directory
// bind secret an operator stored in LDAP settings. It is not a real credential.
const configuredBindSecret = "placeholder-bind-secret"

// TestSupportBundleCollectorPreservesLiveLDAPSecrets runs the registered
// auth-ldap support-bundle collector, then performs the directory operations
// that reuse those server objects: login (admin bind), user search (bind),
// multi-user search (bind), and client-certificate dials for both the file
// key and the inline key.
func TestSupportBundleCollectorPreservesLiveLDAPSecrets(t *testing.T) {
	certPEM, keyPEM, certPath, keyPath := writeEphemeralClientCert(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	payloads := make(chan []byte, 16)
	go acceptLDAPPayloads(ln, payloads)

	_, portText, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portText)
	require.NoError(t, err)

	sso := ssosettingstests.NewFakeService()
	sso.ExpectedSSOSetting = &models.SSOSettings{
		Provider: "ldap",
		Settings: map[string]any{
			"enabled": true,
			"config": map[string]any{
				"servers": []any{
					ldapServerSettings(port, nil),
					ldapServerSettings(1, map[string]any{
						"client_cert": certPath,
						"client_key":  keyPath,
					}),
					ldapServerSettings(1, map[string]any{
						"client_cert_value": base64.StdEncoding.EncodeToString(certPEM),
						"client_key_value":  base64.StdEncoding.EncodeToString(keyPEM),
					}),
				},
			},
		},
	}

	cfg := setting.NewCfg()
	cfg.LDAPAuthEnabled = true
	ldapSvc := service.ProvideService(cfg, featuremgmt.WithFeatures(), sso)
	require.True(t, ldapSvc.Enabled())
	require.NotNil(t, ldapSvc.Client())
	require.Len(t, ldapSvc.Config().Servers, 3)

	// The certificate material must be usable before collection. Otherwise a
	// later dial failure would not show that collection destroyed it.
	requireClientCertDialReachesNetwork(t, ldapSvc)

	registry := bundleregistry.ProvideService()
	ProvideService(
		cfg,
		routing.NewRouteRegister(),
		acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		usertest.NewUserServiceFake(),
		&authinfotest.FakeService{},
		ldap.ProvideGroupsService(),
		&authntest.FakeService{},
		&orgtest.FakeOrgService{},
		ldapSvc,
		authtest.NewFakeUserAuthTokenService(),
		registry,
	)

	collector, ok := registry.Collectors()["auth-ldap"]
	require.True(t, ok, "LDAP auth must register the auth-ldap support-bundle collector")
	require.False(t, collector.IncludedByDefault)

	// Same selection bundle creation applies: the caller asks for this collector.
	_, err = collector.Fn(context.Background())
	require.NoError(t, err)

	_, _ = ldapSvc.Login(&login.LoginUserQuery{
		Username: "directory-user",
		Password: "placeholder-user-secret",
	})
	_, _ = ldapSvc.User("directory-user")
	_, _ = ldapSvc.Client().Users([]string{"directory-user"})

	assertClientCertDialReachesNetwork(t, ldapSvc)

	got := countPayloadsContaining(payloads, configuredBindSecret, 3, 5*time.Second)
	if got != 3 {
		t.Errorf("login, user search, and multi-user search presented the configured directory secret %d times, want 3", got)
	}
	require.False(t, t.Failed())
}

func ldapServerSettings(port int, extra map[string]any) map[string]any {
	server := map[string]any{
		"host":            "127.0.0.1",
		"port":            port,
		"timeout":         1,
		"bind_dn":         "cn=placeholder,dc=example,dc=org",
		"bind_password":   configuredBindSecret,
		"search_filter":   "(uid=%s)",
		"search_base_dns": []any{"dc=example,dc=org"},
		"attributes":      map[string]any{"username": "uid"},
	}
	for key, value := range extra {
		server[key] = value
	}
	return server
}

// requireClientCertDialReachesNetwork checks the two servers that configure a
// client certificate. Dial loads that material before it opens a socket, so a
// network error means the configured key is still the one the client uses.
func requireClientCertDialReachesNetwork(t *testing.T, ldapSvc *service.LDAPImpl) {
	t.Helper()
	assertClientCertDialReachesNetwork(t, ldapSvc)
	require.False(t, t.Failed())
}

func assertClientCertDialReachesNetwork(t *testing.T, ldapSvc *service.LDAPImpl) {
	t.Helper()

	statuses, err := ldapSvc.Client().Ping()
	require.NoError(t, err)
	require.Len(t, statuses, 3)

	for i, status := range statuses[1:] {
		var opErr *net.OpError
		if status.Error == nil || !errors.As(status.Error, &opErr) {
			t.Errorf("client certificate dial for server %d did not reach the network: %v", i+1, status.Error)
		}
	}
}

func countPayloadsContaining(payloads <-chan []byte, secret string, want int, wait time.Duration) int {
	deadline := time.After(wait)
	found := 0
	for found < want {
		select {
		case payload := <-payloads:
			if bytes.Contains(payload, []byte(secret)) {
				found++
			}
		case <-deadline:
			return found
		}
	}
	return found
}

func acceptLDAPPayloads(ln net.Listener, payloads chan<- []byte) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			var buf bytes.Buffer
			tmp := make([]byte, 4096)
			for {
				n, readErr := conn.Read(tmp)
				if n > 0 {
					buf.Write(tmp[:n])
				}
				if readErr != nil {
					break
				}
			}
			if buf.Len() > 0 {
				payloads <- buf.Bytes()
			}
		}(conn)
	}
}

func writeEphemeralClientCert(t *testing.T) (certPEM, keyPEM []byte, certPath, keyPath string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "placeholder-ldap-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	rawKey, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: rawKey})

	dir := t.TempDir()
	certPath = filepath.Join(dir, "client.crt")
	keyPath = filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	return certPEM, keyPEM, certPath, keyPath
}

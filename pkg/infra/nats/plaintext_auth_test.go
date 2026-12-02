package nats

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	authnlib "github.com/grafana/authlib/authn"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/setting"
)

// These tests are the spec for network NATS authentication. They fail while a
// publisher or subscriber will present a token, a credentials file, a minted
// access token, or userinfo from client_urls on a TCP connection whose TLS
// flag is off. They pass once that dial is refused before any of those values
// is written, while an in-process embedded hop and a TLS connection still work.
//
// The recorder is a TCP splice, not a stand-in for the broker. The broker is
// nats-server v2.14.6 and the client is nats.go v1.53.1, the versions this
// package builds against. nats.go writes the CONNECT line, including
// auth_token, jwt, user, and pass, from connectProto after it has read INFO,
// and only after checkForSecure has wrapped the socket when TLS is on.

const (
	placeholderNATSToken     = "placeholder-nats-token"
	placeholderAccessToken   = "placeholder-access-token"
	placeholderBootstrap     = "placeholder-bootstrap"
	placeholderPublisherJWT  = "placeholder-publisher-jwt"
	placeholderSubscriberJWT = "placeholder-subscriber-jwt"
	placeholderURLToken      = "placeholder-url-token"
	placeholderURLUser       = "placeholder-user"
	placeholderURLPassword   = "placeholder-url-password"
)

func TestNetworkNATSAuthRefusedWithoutTLS(t *testing.T) {
	t.Run("token publisher", func(t *testing.T) {
		srv := startTCPNATS(t, tcpNATSOptions{token: placeholderNATSToken})
		proxy := startCaptureProxy(t, srv.Addr().String())
		cfg := externalNATSSettings("nats://"+proxy.addr, setting.NATSAuthSettings{
			Mode:  setting.NATSAuthModeToken,
			Token: placeholderNATSToken,
		}, setting.NATSTLSSettings{})

		err := publishOnce(t, cfg)
		requirePlaintextAuthRejected(t, proxy.snapshot(), err, placeholderNATSToken)
	})

	t.Run("token subscriber", func(t *testing.T) {
		srv := startTCPNATS(t, tcpNATSOptions{token: placeholderNATSToken})
		proxy := startCaptureProxy(t, srv.Addr().String())
		cfg := externalNATSSettings("nats://"+proxy.addr, setting.NATSAuthSettings{
			Mode:  setting.NATSAuthModeToken,
			Token: placeholderNATSToken,
		}, setting.NATSTLSSettings{})

		err := subscribeOnce(t, cfg)
		requirePlaintextAuthRejected(t, proxy.snapshot(), err, placeholderNATSToken)
	})

	t.Run("credentials publisher", func(t *testing.T) {
		srv := startTCPNATS(t, tcpNATSOptions{})
		proxy := startCaptureProxy(t, srv.Addr().String())
		pubFile, pubSeed := writeUserCreds(t, placeholderPublisherJWT)
		subFile, _ := writeUserCreds(t, placeholderSubscriberJWT)
		cfg := externalNATSSettings("nats://"+proxy.addr, setting.NATSAuthSettings{
			Mode:                      setting.NATSAuthModeCredentials,
			PublisherCredentialsFile:  pubFile,
			SubscriberCredentialsFile: subFile,
		}, setting.NATSTLSSettings{})

		err := publishOnce(t, cfg)
		requireSeedAbsent(t, proxy.snapshot(), pubSeed)
		requirePlaintextAuthRejected(t, proxy.snapshot(), err, placeholderPublisherJWT)
	})

	t.Run("credentials subscriber", func(t *testing.T) {
		srv := startTCPNATS(t, tcpNATSOptions{})
		proxy := startCaptureProxy(t, srv.Addr().String())
		pubFile, _ := writeUserCreds(t, placeholderPublisherJWT)
		subFile, subSeed := writeUserCreds(t, placeholderSubscriberJWT)
		cfg := externalNATSSettings("nats://"+proxy.addr, setting.NATSAuthSettings{
			Mode:                      setting.NATSAuthModeCredentials,
			PublisherCredentialsFile:  pubFile,
			SubscriberCredentialsFile: subFile,
		}, setting.NATSTLSSettings{})

		err := subscribeOnce(t, cfg)
		requireSeedAbsent(t, proxy.snapshot(), subSeed)
		requirePlaintextAuthRejected(t, proxy.snapshot(), err, placeholderSubscriberJWT)
	})

	t.Run("token exchange publisher", func(t *testing.T) {
		srv := startTCPNATS(t, tcpNATSOptions{token: placeholderAccessToken})
		proxy := startCaptureProxy(t, srv.Addr().String())
		signer := startAccessTokenSigner(t, placeholderAccessToken)
		cfg := externalNATSSettings("nats://"+proxy.addr, tokenExchangeAuth(signer.URL), setting.NATSTLSSettings{})

		err := publishOnce(t, cfg)
		requirePlaintextAuthRejected(t, proxy.snapshot(), err, placeholderAccessToken, placeholderBootstrap)
	})

	t.Run("token exchange subscriber", func(t *testing.T) {
		srv := startTCPNATS(t, tcpNATSOptions{token: placeholderAccessToken})
		proxy := startCaptureProxy(t, srv.Addr().String())
		signer := startAccessTokenSigner(t, placeholderAccessToken)
		cfg := externalNATSSettings("nats://"+proxy.addr, tokenExchangeAuth(signer.URL), setting.NATSTLSSettings{})

		err := subscribeOnce(t, cfg)
		requirePlaintextAuthRejected(t, proxy.snapshot(), err, placeholderAccessToken, placeholderBootstrap)
	})

	// client_urls are passed through to nats.go unchanged. A username with no
	// password is sent as auth_token, and a username and password are sent as
	// user and pass, on the same CONNECT line as the configured auth modes.
	t.Run("token in client url", func(t *testing.T) {
		srv := startTCPNATS(t, tcpNATSOptions{token: placeholderURLToken})
		proxy := startCaptureProxy(t, srv.Addr().String())
		rawURL := "nats://" + placeholderURLToken + "@" + proxy.addr
		cfg := externalNATSSettings(rawURL, setting.NATSAuthSettings{Mode: setting.NATSAuthModeNone}, setting.NATSTLSSettings{})

		err := publishOnce(t, cfg)
		requirePlaintextAuthRejected(t, proxy.snapshot(), err, placeholderURLToken)
	})

	t.Run("user password in client url", func(t *testing.T) {
		srv := startTCPNATS(t, tcpNATSOptions{username: placeholderURLUser, password: placeholderURLPassword})
		proxy := startCaptureProxy(t, srv.Addr().String())
		rawURL := "nats://" + placeholderURLUser + ":" + placeholderURLPassword + "@" + proxy.addr
		cfg := externalNATSSettings(rawURL, setting.NATSAuthSettings{Mode: setting.NATSAuthModeNone}, setting.NATSTLSSettings{})

		err := publishOnce(t, cfg)
		requirePlaintextAuthRejected(t, proxy.snapshot(), err, placeholderURLPassword)
	})

	// Mode embedded is not itself an exemption. With no in-process server, the
	// client dials client_urls over TCP and must not send the token.
	t.Run("embedded mode without in-process server", func(t *testing.T) {
		srv := startTCPNATS(t, tcpNATSOptions{token: placeholderNATSToken})
		proxy := startCaptureProxy(t, srv.Addr().String())
		cfg := externalNATSSettings("nats://"+proxy.addr, setting.NATSAuthSettings{
			Mode:  setting.NATSAuthModeToken,
			Token: placeholderNATSToken,
		}, setting.NATSTLSSettings{})
		cfg.Mode = setting.NATSModeEmbedded

		err := publishOnce(t, cfg)
		requirePlaintextAuthRejected(t, proxy.snapshot(), err, placeholderNATSToken)
	})
}

func TestNetworkNATSAuthAllowedWithTLS(t *testing.T) {
	cert := testServerCert(t)
	srv := startTCPNATS(t, tcpNATSOptions{
		token: placeholderNATSToken,
		tlsConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
	})
	proxy := startCaptureProxy(t, srv.Addr().String())
	cfg := externalNATSSettings("nats://"+proxy.addr, setting.NATSAuthSettings{
		Mode:  setting.NATSAuthModeToken,
		Token: placeholderNATSToken,
	}, setting.NATSTLSSettings{Enabled: true, InsecureSkipVerify: true})

	err := publishOnce(t, cfg)
	require.NoError(t, err)
	require.NotContains(t, string(proxy.snapshot()), placeholderNATSToken)
}

func TestEmbeddedNATSAuthAllowedInProcess(t *testing.T) {
	embedded, err := natsserver.NewServer(&natsserver.Options{
		DontListen:      true,
		NoLog:           true,
		NoSigs:          true,
		JetStream:       false,
		NoSystemAccount: true,
		Authorization:   placeholderNATSToken,
	})
	require.NoError(t, err)
	embedded.Start()
	require.True(t, embedded.ReadyForConnections(5*time.Second))
	t.Cleanup(embedded.Shutdown)

	decoy := startDecoyListener(t)
	cfg := setting.NATSSettings{
		Enabled:    true,
		Mode:       setting.NATSModeEmbedded,
		ClientURLs: []string{"nats://" + decoy.addr},
		Auth: setting.NATSAuthSettings{
			Mode:  setting.NATSAuthModeToken,
			Token: placeholderNATSToken,
		},
	}
	config := newTestConfig(embedded, cfg)

	require.NoError(t, publishOnceWithConfig(t, config))
	require.NoError(t, subscribeOnceWithConfig(t, config))
	require.Zero(t, decoy.conns(), "in-process hop must not dial client_urls")
	require.NotContains(t, string(decoy.snapshot()), placeholderNATSToken)
}

func requirePlaintextAuthRejected(t *testing.T, captured []byte, err error, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(captured, []byte(secret)) {
			t.Fatalf("authentication material was written to the plaintext NATS socket\n%s", captured)
		}
	}
	require.Error(t, err)
}

func requireSeedAbsent(t *testing.T, captured []byte, seed string) {
	t.Helper()
	if seed != "" && bytes.Contains(captured, []byte(seed)) {
		t.Fatal("credentials file seed was written to the plaintext NATS socket")
	}
}

func externalNATSSettings(clientURL string, auth setting.NATSAuthSettings, tlsCfg setting.NATSTLSSettings) setting.NATSSettings {
	return setting.NATSSettings{
		Enabled:    true,
		Mode:       setting.NATSModeExternal,
		ClientURLs: []string{clientURL},
		Auth:       auth,
		TLS:        tlsCfg,
	}
}

func tokenExchangeAuth(signerURL string) setting.NATSAuthSettings {
	return setting.NATSAuthSettings{
		Mode:                   setting.NATSAuthModeTokenExchange,
		TokenExchangeAudiences: []string{"grafana-api", "us-nats"},
		TokenExchangeURL:       signerURL,
		TokenExchangeToken:     placeholderBootstrap,
		TokenExchangeNamespace: "stacks-1",
	}
}

func publishOnce(t *testing.T, cfg setting.NATSSettings) error {
	t.Helper()
	return publishOnceWithConfig(t, newConfig(cfg, &Server{}))
}

func publishOnceWithConfig(t *testing.T, config *Config) error {
	t.Helper()
	p := newPublisher(log.NewNopLogger(), newPublisherMetrics(), config)
	t.Cleanup(p.close)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return p.Publish(ctx, "grafana.bus", []byte("signal"))
}

func subscribeOnce(t *testing.T, cfg setting.NATSSettings) error {
	t.Helper()
	return subscribeOnceWithConfig(t, newConfig(cfg, &Server{}))
}

func subscribeOnceWithConfig(t *testing.T, config *Config) error {
	t.Helper()
	s := newSubscriber(log.NewNopLogger(), newSubscriberMetrics(), config)
	t.Cleanup(s.close)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	sub, err := s.Subscribe(ctx, "grafana.bus", func(string, []byte) {})
	if err != nil {
		return err
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	return nil
}

type tcpNATSOptions struct {
	token     string
	username  string
	password  string
	tlsConfig *tls.Config
}

func startTCPNATS(t *testing.T, o tcpNATSOptions) *natsserver.Server {
	t.Helper()
	srv, err := natsserver.NewServer(&natsserver.Options{
		Host:            "127.0.0.1",
		Port:            -1,
		NoLog:           true,
		NoSigs:          true,
		JetStream:       false,
		NoSystemAccount: true,
		Authorization:   o.token,
		Username:        o.username,
		Password:        o.password,
		TLSConfig:       o.tlsConfig,
	})
	require.NoError(t, err)
	srv.Start()
	require.True(t, srv.ReadyForConnections(5*time.Second))
	t.Cleanup(srv.Shutdown)
	require.NotNil(t, srv.Addr())
	return srv
}

type captureProxy struct {
	addr string
	mu   sync.Mutex
	buf  []byte
}

func (p *captureProxy) snapshot() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]byte(nil), p.buf...)
}

func (p *captureProxy) record(b []byte) {
	p.mu.Lock()
	p.buf = append(p.buf, b...)
	p.mu.Unlock()
}

func startCaptureProxy(t *testing.T, upstream string) *captureProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	proxy := &captureProxy{addr: ln.Addr().String()}
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go proxy.splice(client, upstream)
		}
	}()
	return proxy
}

func (p *captureProxy) splice(client net.Conn, upstream string) {
	defer client.Close()
	up, err := net.Dial("tcp", upstream)
	if err != nil {
		return
	}
	defer up.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, &recordingReader{r: client, record: p.record})
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, up)
	}()
	wg.Wait()
}

// recordingReader records bytes as the client writes them, before they are
// forwarded. io.Copy pulls them once, so the snapshot matches the TCP payload.
type recordingReader struct {
	r      io.Reader
	record func([]byte)
}

func (r *recordingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.record(p[:n])
	}
	return n, err
}

type decoyListener struct {
	addr string
	mu   sync.Mutex
	buf  []byte
	n    int
}

func (d *decoyListener) snapshot() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.buf...)
}

func (d *decoyListener) conns() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n
}

func startDecoyListener(t *testing.T) *decoyListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	d := &decoyListener{addr: ln.Addr().String()}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			d.n++
			d.mu.Unlock()
			go func() {
				defer conn.Close()
				buf, _ := io.ReadAll(conn)
				d.mu.Lock()
				d.buf = append(d.buf, buf...)
				d.mu.Unlock()
			}()
		}
	}()
	return d
}

type accessTokenSigner struct {
	*httptest.Server
}

func startAccessTokenSigner(t *testing.T, accessToken string) *accessTokenSigner {
	t.Helper()
	signer := &accessTokenSigner{}
	signer.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var req authnlib.TokenExchangeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Namespace == "" || len(req.Audiences) == 0 {
			http.Error(w, "missing exchange claims", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// Shape read from authlib authn.tokenExchangeResponse.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data":   map[string]string{"token": accessToken},
		})
	}))
	t.Cleanup(signer.Close)
	return signer
}

func writeUserCreds(t *testing.T, jwt string) (string, string) {
	t.Helper()
	kp, err := nkeys.CreateUser()
	require.NoError(t, err)
	seed, err := kp.Seed()
	require.NoError(t, err)
	// Decorated form parsed by nkeys.ParseDecoratedJWT and ParseDecoratedNKey.
	body := fmt.Sprintf("-----BEGIN NATS USER JWT-----\n%s\n------END NATS USER JWT------\n-----BEGIN USER NKEY SEED-----\n%s\n------END USER NKEY SEED------\n", jwt, seed)
	path := filepath.Join(t.TempDir(), "user.creds")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path, string(seed)
}

func testServerCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

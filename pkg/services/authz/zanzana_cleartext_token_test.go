package authz

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	authnlib "github.com/grafana/authlib/authn"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/grafana/grafana/pkg/infra/tracing"
	authzextv1 "github.com/grafana/grafana/pkg/services/authz/proto/v1"
	"github.com/grafana/grafana/pkg/services/authz/zanzana"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
)

// placeholderBootstrapToken is the client credential presented to the token
// exchange endpoint. It is an obvious placeholder, not a deployed secret.
const placeholderBootstrapToken = "placeholder-client-token"

// TestRemoteZanzanaDoesNotSendAccessTokenInCleartext exercises the client
// entry points that dial Zanzana, or the remote RBAC client that shares the
// same per-call credential helper, with the shipped default of an empty TLS
// certificate. The exchanged access token must not be readable on a connection
// that never negotiates TLS.
func TestRemoteZanzanaDoesNotSendAccessTokenInCleartext(t *testing.T) {
	signed := signAuthzAccessToken(t, "default", []string{zanzana.TokenPermissionUpdate})
	exchange := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data":   map[string]string{"token": signed},
		}))
	}))
	t.Cleanup(exchange.Close)

	capture := newPlaintextCapture(t)

	cfg := loadClientModeConfig(t, capture.addr, exchange.URL)
	if cfg == nil {
		return
	}
	require.Empty(t, cfg.ZanzanaClient.ServerCertFile)
	require.Equal(t, setting.ZanzanaModeClient, cfg.ZanzanaClient.Mode)

	features := featuremgmt.WithFeatures(featuremgmt.FlagZanzana)
	reg := prometheus.NewRegistry()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if client, err := ProvideZanzanaClient(cfg, nil, nil, features, reg); err == nil {
		_ = exerciseZanzanaClient(ctx, client)
	}
	if standalone, err := ProvideStandaloneZanzanaClient(cfg, features, prometheus.NewRegistry()); err == nil {
		_ = exerciseZanzanaClient(ctx, standalone)
	}

	// The remote RBAC client is a second dial that attaches the same credential helper.
	authCfg := &authzClientSettings{
		remoteAddress:    capture.addr,
		token:            placeholderBootstrapToken,
		tokenExchangeURL: exchange.URL,
		tokenNamespace:   "default",
	}
	if rbacClient, err := newRemoteRBACClient(authCfg, tracing.NewNoopTracerService(), prometheus.NewRegistry()); err == nil {
		caller := authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: types.NewTypeID(types.TypeAccessPolicy, "grafana")},
			Rest: authnlib.AccessTokenClaims{
				Namespace:   "default",
				Permissions: []string{"authz.grafana.app/userpermissions:get"},
			},
		})
		_, _ = rbacClient.GetUserPermissions(ctx, caller, types.GetUserPermissionsRequest{
			Namespace: "default",
			SkipCache: true,
		})
	}

	methods := capture.methodsWithToken(signed)
	if len(methods) > 0 || capture.bytesContain(signed) {
		t.Fatalf("exchanged access token was readable on a connection that did not use TLS (rpcs=%v, http2 preface=%v)", methods, capture.sawHTTP2Preface())
	}
}

func exerciseZanzanaClient(ctx context.Context, client zanzana.Client) error {
	// An on-behalf-of user makes Check, Compile, and BatchCheck call the server.
	// A service identity is answered locally and never puts the token on the wire.
	caller := authnlib.NewIDTokenAuthInfo(
		authnlib.Claims[authnlib.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: types.NewTypeID(types.TypeAccessPolicy, "grafana")},
			Rest: authnlib.AccessTokenClaims{
				Namespace:            "default",
				DelegatedPermissions: []string{"dashboard.grafana.app/dashboards:get"},
			},
		},
		&authnlib.Claims[authnlib.IDTokenClaims]{
			Claims: jwt.Claims{Subject: "user:1"},
			Rest: authnlib.IDTokenClaims{
				Identifier: "1",
				Type:       types.TypeUser,
				Namespace:  "default",
			},
		},
	)
	check := types.CheckRequest{
		Verb:      "get",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
		Namespace: "default",
		Name:      "1",
	}
	_, _ = client.Check(ctx, caller, check, "1")
	_, _, _ = client.Compile(ctx, caller, types.ListRequest{
		Group:     check.Group,
		Resource:  check.Resource,
		Verb:      check.Verb,
		Namespace: check.Namespace,
	})
	_, _ = client.BatchCheck(ctx, caller, types.BatchCheckRequest{
		Namespace: "default",
		Checks: []types.BatchCheckItem{{
			CorrelationID: "dashboards-get",
			Verb:          check.Verb,
			Group:         check.Group,
			Resource:      check.Resource,
			Name:          check.Name,
			Folder:        "1",
		}},
	})
	_, _ = client.List(ctx, &authzv1.ListRequest{
		Subject:   "user:1",
		Group:     check.Group,
		Verb:      check.Verb,
		Resource:  check.Resource,
		Namespace: "default",
	})
	_, readErr := client.Read(ctx, &authzextv1.ReadRequest{Namespace: "default"})
	_ = client.Write(ctx, &authzextv1.WriteRequest{Namespace: "default"})
	_ = client.Mutate(ctx, &authzextv1.MutateRequest{Namespace: "default"})
	_, _ = client.Query(ctx, &authzextv1.QueryRequest{Namespace: "default"})
	return readErr
}

func loadClientModeConfig(t *testing.T, address, exchangeURL string) *setting.Cfg {
	t.Helper()
	dir := t.TempDir()
	custom := filepath.Join(dir, "custom.ini")
	body := "" +
		"app_mode = production\n\n" +
		"[zanzana.client]\n" +
		"mode = client\n" +
		"address = " + address + "\n\n" +
		"[grpc_client_authentication]\n" +
		"token = " + placeholderBootstrapToken + "\n" +
		"token_exchange_url = " + exchangeURL + "\n" +
		"token_namespace = default\n"
	require.NoError(t, os.WriteFile(custom, []byte(body), 0o600))

	cfg := setting.NewCfg()
	err := cfg.Load(setting.CommandLineArgs{
		HomePath: filepath.Join("..", "..", ".."),
		Config:   custom,
	})
	if err != nil {
		// Rejecting this configuration before a dial is a secure outcome.
		return nil
	}
	return cfg
}

func signAuthzAccessToken(t *testing.T, namespace string, permissions []string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{
			"kid": "test-key",
			"typ": authnlib.TokenTypeAccess,
		},
	})
	require.NoError(t, err)
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Subject:  types.NewTypeID(types.TypeAccessPolicy, "grafana"),
		Audience: jwt.Audience{AuthzServiceAudience},
		Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(time.Now()),
	}).Claims(authnlib.AccessTokenClaims{
		Namespace:   namespace,
		Permissions: permissions,
	}).Serialize()
	require.NoError(t, err)
	return token
}

type plaintextCapture struct {
	addr string
	mu   sync.Mutex
	raw  []byte
	hits []string
}

func newPlaintextCapture(t *testing.T) *plaintextCapture {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	cap := &plaintextCapture{addr: lis.Addr().String()}
	wrapped := &captureListener{Listener: lis, dst: cap}
	srv := grpc.NewServer(
		grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
			method, _ := grpc.MethodFromServerStream(stream)
			cap.observe(stream.Context(), method)
			return status.Error(codes.Unimplemented, "captured")
		}),
	)
	go func() { _ = srv.Serve(wrapped) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})
	return cap
}

func (c *plaintextCapture) observe(ctx context.Context, method string) {
	md, _ := metadata.FromIncomingContext(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hits = append(c.hits, method+"\x00"+metadataText(md))
}

func (c *plaintextCapture) methodsWithToken(token string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var methods []string
	for _, hit := range c.hits {
		if token != "" && strings.Contains(hit, token) {
			method, _, _ := strings.Cut(hit, "\x00")
			methods = append(methods, method)
		}
	}
	return methods
}

func (c *plaintextCapture) bytesContain(token string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return token != "" && bytes.Contains(c.raw, []byte(token))
}

func (c *plaintextCapture) sawHTTP2Preface() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Contains(c.raw, []byte("PRI * HTTP/2.0"))
}

type captureListener struct {
	net.Listener
	dst *plaintextCapture
}

func (l *captureListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &captureConn{Conn: conn, dst: l.dst}, nil
}

type captureConn struct {
	net.Conn
	dst *plaintextCapture
}

func (c *captureConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.dst.mu.Lock()
		c.dst.raw = append(c.dst.raw, b[:n]...)
		c.dst.mu.Unlock()
	}
	return n, err
}

func metadataText(md metadata.MD) string {
	var out string
	for key, values := range md {
		for _, value := range values {
			out += key + "=" + value + "\n"
		}
	}
	return out
}

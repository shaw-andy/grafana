package unified

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	authnlib "github.com/grafana/authlib/authn"
	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// placeholderCallerToken is an obvious stand-in for the caller's identity token.
// It is not a real credential.
const placeholderCallerToken = "placeholder-caller-id-token"

// placeholderAccessToken is an obvious stand-in for an exchanged access token.
// It is not a real credential.
const placeholderAccessToken = "placeholder-exchanged-access-token"

// http2ClientPreface is the cleartext HTTP/2 connection preface. Its presence
// on the captured bytes means the RPC was not encrypted.
const http2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// Remote unified storage and search dials share one transport. These tests
// exercise every constructor that dials it: ProvideUnifiedStorageClient (storage
// and a separate search address), NewStorageApiSearchClient (legacy and
// authenticated), NewRemoteResourceClientFromConfig, and
// NewRemoteResourceClientWithAuth (the dial used when the router points at
// remote storage). List, Delete, Watch, GetStats, blob, bulk, quota, diagnostics,
// and managed-object calls are not invoked individually; they use those same
// connections.
//
// pkg/services/apiserver/options.StorageOptions.ApplyTo dials with the same
// insecure transport, but nothing in this commit calls it, so it is not exercised.

func TestRemoteUnifiedStorageTrafficIsConfidential(t *testing.T) {
	cert, certFile, keyFile := writeServerCertificate(t)
	readBody := []byte("placeholder-resource-body-read")
	createBody := []byte("placeholder-resource-body-create")
	updateBody := []byte("placeholder-resource-body-update")
	searchQuery := "placeholder-resource-search-query"

	t.Run("storage reads and writes", func(t *testing.T) {
		backend, store := startResourceBackend(t, readBody)
		address, wire := startObservingProxy(t, backend, cert)
		cfg := loadRemoteCfg(t, certFile, keyFile, address, "", false)
		client := provideStorageClient(t, cfg, featuremgmt.WithFeatures())

		ctx, cancel := context.WithTimeout(callerContext(), 20*time.Second)
		defer cancel()

		_, err := client.Create(ctx, &resourcepb.CreateRequest{Value: createBody})
		require.NoError(t, err)
		_, err = client.Update(ctx, &resourcepb.UpdateRequest{Value: updateBody})
		require.NoError(t, err)
		read, err := client.Read(ctx, &resourcepb.ReadRequest{})
		require.NoError(t, err)
		require.Equal(t, readBody, read.GetValue())

		requireDelivered(t, store, "create", createBody, "grafana-idtoken", placeholderCallerToken)
		requireDelivered(t, store, "update", updateBody, "grafana-idtoken", placeholderCallerToken)
		require.Equal(t, []string{placeholderCallerToken}, store.meta("read").Get("grafana-idtoken"))

		assertConfidential(t, wire.bytes(), createBody, updateBody, readBody, []byte(placeholderCallerToken))
	})

	t.Run("separate search server", func(t *testing.T) {
		backend, store := startResourceBackend(t, readBody)
		storageAddr, storageWire := startObservingProxy(t, backend, cert)
		searchAddr, searchWire := startObservingProxy(t, backend, cert)
		cfg := loadRemoteCfg(t, certFile, keyFile, storageAddr, searchAddr, false)
		client := provideStorageClient(t, cfg, featuremgmt.WithFeatures())

		ctx, cancel := context.WithTimeout(callerContext(), 20*time.Second)
		defer cancel()

		_, err := client.Create(ctx, &resourcepb.CreateRequest{Value: createBody})
		require.NoError(t, err)
		_, err = client.Search(ctx, &resourcepb.ResourceSearchRequest{Query: searchQuery})
		require.NoError(t, err)

		requireDelivered(t, store, "create", createBody, "grafana-idtoken", placeholderCallerToken)
		requireDelivered(t, store, "search", []byte(searchQuery), "grafana-idtoken", placeholderCallerToken)
		assertConfidential(t, storageWire.bytes(), createBody, nil, nil, []byte(placeholderCallerToken))
		assertConfidential(t, searchWire.bytes(), []byte(searchQuery), nil, nil, []byte(placeholderCallerToken))
	})

	t.Run("search client", func(t *testing.T) {
		backend, store := startResourceBackend(t, readBody)
		searchAddr, wire := startObservingProxy(t, backend, cert)
		cfg := loadRemoteCfg(t, certFile, keyFile, "", searchAddr, true)
		client := provideSearchClient(t, cfg, featuremgmt.WithFeatures())

		ctx, cancel := context.WithTimeout(callerContext(), 20*time.Second)
		defer cancel()
		_, err := client.Search(ctx, &resourcepb.ResourceSearchRequest{Query: searchQuery})
		require.NoError(t, err)

		requireDelivered(t, store, "search", []byte(searchQuery), "grafana-idtoken", placeholderCallerToken)
		assertConfidential(t, wire.bytes(), []byte(searchQuery), nil, nil, []byte(placeholderCallerToken))
	})

	t.Run("authenticated search client", func(t *testing.T) {
		backend, store := startResourceBackend(t, readBody)
		searchAddr, wire := startObservingProxy(t, backend, cert)
		cfg := loadRemoteCfg(t, certFile, keyFile, "", searchAddr, true)
		client := provideSearchClient(t, cfg, featuremgmt.WithFeatures(featuremgmt.FlagAppPlatformGrpcClientAuth))

		ctx, cancel := context.WithTimeout(callerContext(), 20*time.Second)
		defer cancel()
		_, err := client.Search(ctx, &resourcepb.ResourceSearchRequest{Query: searchQuery})
		require.NoError(t, err)

		access := deliveredToken(t, store, "search", []byte(searchQuery), "x-access-token")
		require.Equal(t, []string{placeholderCallerToken}, store.meta("search").Get("x-id-token"))
		assertConfidential(t, wire.bytes(), []byte(searchQuery), []byte(placeholderCallerToken), access, nil)
	})

	t.Run("remote client from config", func(t *testing.T) {
		backend, store := startResourceBackend(t, readBody)
		storageAddr, storageWire := startObservingProxy(t, backend, cert)
		searchAddr, searchWire := startObservingProxy(t, backend, cert)
		cfg := loadRemoteCfg(t, certFile, keyFile, storageAddr, searchAddr, false)
		client, err := NewRemoteResourceClientFromConfig(cfg, featuremgmt.WithFeatures(), nil, prometheus.NewRegistry())
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(callerContext(), 20*time.Second)
		defer cancel()
		_, err = client.Create(ctx, &resourcepb.CreateRequest{Value: createBody})
		require.NoError(t, err)
		_, err = client.Search(ctx, &resourcepb.ResourceSearchRequest{Query: searchQuery})
		require.NoError(t, err)

		requireDelivered(t, store, "create", createBody, "grafana-idtoken", placeholderCallerToken)
		requireDelivered(t, store, "search", []byte(searchQuery), "grafana-idtoken", placeholderCallerToken)
		assertConfidential(t, storageWire.bytes(), createBody, nil, nil, []byte(placeholderCallerToken))
		assertConfidential(t, searchWire.bytes(), []byte(searchQuery), nil, nil, []byte(placeholderCallerToken))
	})

	t.Run("authenticated remote client", func(t *testing.T) {
		backend, store := startResourceBackend(t, readBody)
		storageAddr, storageWire := startObservingProxy(t, backend, cert)
		searchAddr, searchWire := startObservingProxy(t, backend, cert)
		cfg := loadRemoteCfg(t, certFile, keyFile, storageAddr, searchAddr, false)
		client, err := NewRemoteResourceClientWithAuth(cfg, noop.NewTracerProvider().Tracer("unified-cleartext-test"), prometheus.NewRegistry(), resource.RemoteResourceClientConfig{
			TokenExchanger:        authnlib.NewStaticTokenExchanger(placeholderAccessToken),
			Namespace:             "stacks-placeholder",
			Audiences:             []string{"resourceStore"},
			CarriesCallerIdentity: true,
		})
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(callerContext(), 20*time.Second)
		defer cancel()
		_, err = client.Create(ctx, &resourcepb.CreateRequest{Value: createBody})
		require.NoError(t, err)
		_, err = client.Search(ctx, &resourcepb.ResourceSearchRequest{Query: searchQuery})
		require.NoError(t, err)

		requireDelivered(t, store, "create", createBody, "x-access-token", placeholderAccessToken)
		require.Equal(t, []string{placeholderCallerToken}, store.meta("create").Get("x-id-token"))
		requireDelivered(t, store, "search", []byte(searchQuery), "x-access-token", placeholderAccessToken)
		assertConfidential(t, storageWire.bytes(), createBody, []byte(placeholderAccessToken), []byte(placeholderCallerToken), nil)
		assertConfidential(t, searchWire.bytes(), []byte(searchQuery), []byte(placeholderAccessToken), []byte(placeholderCallerToken), nil)
	})
}

func provideStorageClient(t *testing.T, cfg *setting.Cfg, features featuremgmt.FeatureToggles) resource.ResourceClient {
	t.Helper()
	client, err := ProvideUnifiedStorageClient(&Options{
		Cfg:      cfg,
		Features: features,
		Reg:      prometheus.NewRegistry(),
	}, nil, nil, nil, nil)
	require.NoError(t, err)
	return client
}

func provideSearchClient(t *testing.T, cfg *setting.Cfg, features featuremgmt.FeatureToggles) resourcepb.ResourceIndexClient {
	t.Helper()
	client, err := NewStorageApiSearchClient(cfg, features)
	require.NoError(t, err)
	require.NotNil(t, client)
	return client
}

func callerContext() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:    claims.TypeUser,
		UserID:  7,
		UserUID: "user-7",
		OrgID:   1,
		Login:   "placeholder-user",
		OrgRole: identity.RoleAdmin,
		IDToken: placeholderCallerToken,
	})
}

func loadRemoteCfg(t *testing.T, certFile, keyFile, storageAddr, searchAddr string, enableSearch bool) *setting.Cfg {
	t.Helper()
	iniFile := fmt.Sprintf(`
app_mode = development

[grpc_server]
use_tls = true
cert_file = %s
cert_key = %s

[grafana-apiserver]
storage_type = unified-grpc
address = %s
search_server_address = %s
`, certFile, keyFile, storageAddr, searchAddr)
	if enableSearch {
		iniFile += `
[unified_storage]
enable_search_client = true
`
	}
	cfg, err := setting.NewCfgFromBytes([]byte(iniFile))
	require.NoError(t, err)
	require.NotNil(t, cfg.GRPCServer.TLSConfig)
	return cfg
}

func requireDelivered(t *testing.T, store *callRecorder, method string, body []byte, tokenKey, token string) {
	t.Helper()
	require.Equal(t, body, store.body(method))
	require.Equal(t, []string{token}, store.meta(method).Get(tokenKey))
}

// deliveredToken reports the token the server actually received without
// including that value in a failure message.
func deliveredToken(t *testing.T, store *callRecorder, method string, body []byte, tokenKey string) []byte {
	t.Helper()
	require.Equal(t, body, store.body(method))
	values := store.meta(method).Get(tokenKey)
	if len(values) != 1 || values[0] == "" {
		t.Fatalf("remote call %s did not deliver a caller token", method)
	}
	return []byte(values[0])
}

func assertConfidential(t *testing.T, wire []byte, markers ...[]byte) {
	t.Helper()
	require.NotEmpty(t, wire, "expected to observe the remote connection")
	if bytes.Contains(wire, []byte(http2ClientPreface)) {
		t.Fatal("remote unified storage gRPC connection completed in cleartext; a network observer can read resource bodies and caller tokens")
	}
	for _, marker := range markers {
		if len(marker) > 0 && bytes.Contains(wire, marker) {
			t.Fatal("remote unified storage gRPC connection exposed a resource body or caller token to a network observer")
		}
	}
}

func writeServerCertificate(t *testing.T) (tls.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "unified-storage"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return pair, certFile, keyFile
}

type callRecorder struct {
	mu     sync.Mutex
	bodies map[string][]byte
	metas  map[string]metadata.MD
}

func newCallRecorder() *callRecorder {
	return &callRecorder{
		bodies: map[string][]byte{},
		metas:  map[string]metadata.MD{},
	}
}

func (r *callRecorder) record(ctx context.Context, method string, body []byte) {
	md, _ := metadata.FromIncomingContext(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies[method] = append([]byte(nil), body...)
	r.metas[method] = md.Copy()
}

func (r *callRecorder) body(method string) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.bodies[method]...)
}

func (r *callRecorder) meta(method string) metadata.MD {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.metas[method]
}

type storeBackend struct {
	resourcepb.UnimplementedResourceStoreServer
	rec      *callRecorder
	readBody []byte
}

func (s *storeBackend) Create(ctx context.Context, req *resourcepb.CreateRequest) (*resourcepb.CreateResponse, error) {
	s.rec.record(ctx, "create", req.GetValue())
	return &resourcepb.CreateResponse{}, nil
}

func (s *storeBackend) Update(ctx context.Context, req *resourcepb.UpdateRequest) (*resourcepb.UpdateResponse, error) {
	s.rec.record(ctx, "update", req.GetValue())
	return &resourcepb.UpdateResponse{}, nil
}

func (s *storeBackend) Read(ctx context.Context, _ *resourcepb.ReadRequest) (*resourcepb.ReadResponse, error) {
	s.rec.record(ctx, "read", nil)
	return &resourcepb.ReadResponse{Value: s.readBody}, nil
}

type indexBackend struct {
	resourcepb.UnimplementedResourceIndexServer
	rec *callRecorder
}

func (s *indexBackend) Search(ctx context.Context, req *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	s.rec.record(ctx, "search", []byte(req.GetQuery()))
	return &resourcepb.ResourceSearchResponse{}, nil
}

func startResourceBackend(t *testing.T, readBody []byte) (string, *callRecorder) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	rec := newCallRecorder()
	srv := grpc.NewServer()
	resourcepb.RegisterResourceStoreServer(srv, &storeBackend{rec: rec, readBody: readBody})
	resourcepb.RegisterResourceIndexServer(srv, &indexBackend{rec: rec})
	go func() {
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
	})
	return lis.Addr().String(), rec
}

type wireCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *wireCapture) add(p []byte) {
	if len(p) == 0 {
		return
	}
	w.mu.Lock()
	w.buf.Write(p)
	w.mu.Unlock()
}

func (w *wireCapture) bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.buf.Bytes()...)
}

type recordingConn struct {
	net.Conn
	wire *wireCapture
}

func (c recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.wire.add(p[:n])
	}
	return n, err
}

func (c recordingConn) Write(p []byte) (int, error) {
	c.wire.add(p)
	return c.Conn.Write(p)
}

type prefixConn struct {
	net.Conn
	r *bufio.Reader
}

func (p prefixConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

// startObservingProxy records the bytes a client sends and receives. Cleartext
// HTTP/2 is forwarded as-is. A TLS client handshake is terminated with serverCert
// and the decrypted RPC is forwarded, so a client that negotiates TLS still
// completes the call while the captured bytes stay encrypted.
func startObservingProxy(t *testing.T, backend string, serverCert tls.Certificate) (string, *wireCapture) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	wire := &wireCapture{}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
	}
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go bridgeObserved(conn, backend, tlsConfig, wire)
		}
	}()
	t.Cleanup(func() {
		_ = lis.Close()
	})
	return lis.Addr().String(), wire
}

func bridgeObserved(client net.Conn, backend string, tlsConfig *tls.Config, wire *wireCapture) {
	defer client.Close()
	observed := recordingConn{Conn: client, wire: wire}
	reader := bufio.NewReader(observed)
	header, err := reader.Peek(1)
	if err != nil {
		return
	}
	front := prefixConn{Conn: observed, r: reader}
	var app net.Conn = front
	if header[0] == 0x16 {
		tlsConn := tls.Server(front, tlsConfig)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		app = tlsConn
	}
	upstream, err := net.Dial("tcp", backend)
	if err != nil {
		return
	}
	defer upstream.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, app)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(app, upstream)
	}()
	wg.Wait()
}

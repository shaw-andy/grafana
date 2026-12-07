package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/grafana/dskit/kv"
	"github.com/grafana/dskit/ring"
	"github.com/grafana/dskit/services"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/grpcserver"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

const (
	// Obvious placeholders. These stand in for authorization metadata the distributor copies
	// onto the ring connection; they are not real credentials.
	searchRingAuthTokenPlaceholder     = "placeholder-grafana-id-token"
	searchRingAuthorizationPlaceholder = "Bearer placeholder-authorization-value"

	searchRingNamespace = "stack-1"
)

// TestSearchRingClientRequiresTLS is the spec for the search ring client.
//
// With unified storage sharding on, initSearchServerRing must dial search servers with TLS,
// verify the peer certificate against cfg.CACertPath, and refuse every other peer. Queries,
// index documents, and authorization metadata must not be readable on the wire. HttpsSkipVerify
// does not waive that check. These assertions fail while the pool is built from an empty
// grpc client config.
func TestSearchRingClientRequiresTLS(t *testing.T) {
	t.Run("plaintext peer is refused and carries nothing in the clear", func(t *testing.T) {
		peer := startSearchPeer(t, nil)
		index, managed := startShardedDistributor(t, peer.addr, "")
		errs := callSearchRing(t, index, managed)
		require.NotEmpty(t, peer.conns(), "search ring client never dialed the peer")
		require.Empty(t, peer.leaked(searchRingCleartextMarkers()), "search ring connection exposed query, index data, or authorization metadata")
		require.False(t, peer.wroteHTTP2Preface(), "ring client opened an unencrypted HTTP/2 connection")
		require.Error(t, errs, "plaintext search server must be refused")
	})

	t.Run("trusted certificate carries the call and nothing in the clear", func(t *testing.T) {
		cert := newSearchRingCert(t)
		peer := startSearchPeer(t, cert.serverTLS())
		index, managed := startShardedDistributor(t, peer.addr, cert.caPath)
		errs := callSearchRing(t, index, managed)
		require.NotEmpty(t, peer.conns(), "search ring client never dialed the peer")
		require.False(t, peer.wroteHTTP2Preface(), "ring client opened an unencrypted HTTP/2 connection")
		require.NoError(t, errs)
		require.Empty(t, peer.leaked(searchRingCleartextMarkers()))
		peer.requireReceived(t)
	})

	t.Run("untrusted certificate is refused even when https skip verify is set", func(t *testing.T) {
		trusted := newSearchRingCert(t)
		untrusted := newSearchRingCert(t)
		peer := startSearchPeer(t, untrusted.serverTLS())
		cfg := &setting.Cfg{
			EnableSharding:              true,
			SearchRingReplicationFactor: 1,
			CACertPath:                  trusted.caPath,
			HttpsSkipVerify:             true,
		}
		index, managed := startShardedDistributorWithCfg(t, peer.addr, cfg)
		errs := callSearchRing(t, index, managed)
		require.NotEmpty(t, peer.conns(), "search ring client never dialed the peer")
		require.False(t, peer.wroteHTTP2Preface(), "ring client opened an unencrypted HTTP/2 connection")
		require.Error(t, errs, "untrusted search server certificate must be refused")
		require.Empty(t, peer.leaked(searchRingCleartextMarkers()))
		require.Empty(t, peer.receivedRequests(), "untrusted peer must not see the forwarded request")
	})
}

func searchRingCleartextMarkers() []string {
	markers := []string{
		searchRingAuthTokenPlaceholder,
		searchRingAuthorizationPlaceholder,
	}
	for _, op := range searchRingOps {
		markers = append(markers, op.request, op.response)
	}
	return markers
}

type searchRingOp struct {
	name     string
	request  string
	response string
	invoke   func(ctx context.Context, index resourcepb.ResourceIndexServer, managed resourcepb.ManagedObjectIndexServer) (string, error)
}

var searchRingOps = []searchRingOp{
	{
		name:     "Search",
		request:  "search-query-marker",
		response: "search-index-document-marker",
		invoke: func(ctx context.Context, index resourcepb.ResourceIndexServer, _ resourcepb.ManagedObjectIndexServer) (string, error) {
			resp, err := index.Search(ctx, &resourcepb.ResourceSearchRequest{
				Options: &resourcepb.ListOptions{Key: &resourcepb.ResourceKey{Namespace: searchRingNamespace}},
				Query:   "search-query-marker",
			})
			if err != nil {
				return "", err
			}
			return resp.GetError().GetMessage(), nil
		},
	},
	{
		name:     "GetStats",
		request:  "stats-kind-marker",
		response: "stats-index-document-marker",
		invoke: func(ctx context.Context, index resourcepb.ResourceIndexServer, _ resourcepb.ManagedObjectIndexServer) (string, error) {
			resp, err := index.GetStats(ctx, &resourcepb.ResourceStatsRequest{
				Namespace: searchRingNamespace,
				Kinds:     []string{"stats-kind-marker"},
			})
			if err != nil {
				return "", err
			}
			if len(resp.GetStats()) == 0 {
				return "", nil
			}
			return resp.GetStats()[0].GetResource(), nil
		},
	},
	{
		name:     "VectorSearch",
		request:  "vector-query-marker",
		response: "vector-index-document-marker",
		invoke: func(ctx context.Context, index resourcepb.ResourceIndexServer, _ resourcepb.ManagedObjectIndexServer) (string, error) {
			resp, err := index.VectorSearch(ctx, &resourcepb.VectorSearchRequest{
				Key:   &resourcepb.ResourceKey{Namespace: searchRingNamespace},
				Query: "vector-query-marker",
			})
			if err != nil {
				return "", err
			}
			if len(resp.GetResults()) == 0 {
				return "", nil
			}
			return resp.GetResults()[0].GetContent(), nil
		},
	},
	{
		name:     "HybridSearch",
		request:  "hybrid-query-marker",
		response: "hybrid-index-document-marker",
		invoke: func(ctx context.Context, index resourcepb.ResourceIndexServer, _ resourcepb.ManagedObjectIndexServer) (string, error) {
			resp, err := index.HybridSearch(ctx, &resourcepb.HybridSearchRequest{
				Key:   &resourcepb.ResourceKey{Namespace: searchRingNamespace},
				Query: "hybrid-query-marker",
			})
			if err != nil {
				return "", err
			}
			if len(resp.GetResults()) == 0 {
				return "", nil
			}
			return resp.GetResults()[0].GetTitle(), nil
		},
	},
	{
		name:     "RebuildIndexes",
		request:  "rebuild-key-marker",
		response: "rebuild-index-document-marker",
		invoke: func(ctx context.Context, index resourcepb.ResourceIndexServer, _ resourcepb.ManagedObjectIndexServer) (string, error) {
			resp, err := index.RebuildIndexes(ctx, &resourcepb.RebuildIndexesRequest{
				Namespace: searchRingNamespace,
				Keys:      []*resourcepb.ResourceKey{{Namespace: searchRingNamespace, Name: "rebuild-key-marker"}},
			})
			if err != nil {
				return "", err
			}
			return resp.GetDetails(), nil
		},
	},
	{
		name:     "CountManagedObjects",
		request:  "count-kind-marker",
		response: "count-index-document-marker",
		invoke: func(ctx context.Context, _ resourcepb.ResourceIndexServer, managed resourcepb.ManagedObjectIndexServer) (string, error) {
			resp, err := managed.CountManagedObjects(ctx, &resourcepb.CountManagedObjectsRequest{
				Namespace: searchRingNamespace,
				Kind:      "count-kind-marker",
			})
			if err != nil {
				return "", err
			}
			if len(resp.GetItems()) == 0 {
				return "", nil
			}
			return resp.GetItems()[0].GetGroup(), nil
		},
	},
	{
		name:     "ListManagedObjects",
		request:  "list-kind-marker",
		response: "list-index-document-marker",
		invoke: func(ctx context.Context, _ resourcepb.ResourceIndexServer, managed resourcepb.ManagedObjectIndexServer) (string, error) {
			resp, err := managed.ListManagedObjects(ctx, &resourcepb.ListManagedObjectsRequest{
				Namespace: searchRingNamespace,
				Kind:      "list-kind-marker",
			})
			if err != nil {
				return "", err
			}
			if len(resp.GetItems()) == 0 {
				return "", nil
			}
			return resp.GetItems()[0].GetTitle(), nil
		},
	},
}

func callSearchRing(t *testing.T, index resourcepb.ResourceIndexServer, managed resourcepb.ManagedObjectIndexServer) error {
	t.Helper()
	var errs []error
	for _, op := range searchRingOps {
		ctx, cancel := context.WithTimeout(searchRingIncomingCtx(), 5*time.Second)
		got, err := op.invoke(ctx, index, managed)
		cancel()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if got != op.response {
			errs = append(errs, &searchRingResponseError{op: op.name, got: got})
		}
	}
	return errorsJoin(errs)
}

type searchRingResponseError struct {
	op  string
	got string
}

func (e *searchRingResponseError) Error() string {
	return e.op + " returned " + e.got
}

func errorsJoin(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	return &searchRingCallErrors{errs: errs}
}

type searchRingCallErrors struct {
	errs []error
}

func (e *searchRingCallErrors) Error() string {
	parts := make([]string, len(e.errs))
	for i, err := range e.errs {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; ")
}

func (e *searchRingCallErrors) Unwrap() []error {
	return e.errs
}

func searchRingIncomingCtx() context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"grafana-idtoken", searchRingAuthTokenPlaceholder,
		"authorization", searchRingAuthorizationPlaceholder,
	))
}

func startShardedDistributor(t *testing.T, peerAddr, caPath string) (resourcepb.ResourceIndexServer, resourcepb.ManagedObjectIndexServer) {
	t.Helper()
	return startShardedDistributorWithCfg(t, peerAddr, &setting.Cfg{
		EnableSharding:              true,
		SearchRingReplicationFactor: 1,
		CACertPath:                  caPath,
	})
}

func startShardedDistributorWithCfg(t *testing.T, peerAddr string, cfg *setting.Cfg) (resourcepb.ResourceIndexServer, resourcepb.ManagedObjectIndexServer) {
	t.Helper()
	reg := prometheus.NewRegistry()
	logger := log.New("search-ring-tls-test")
	ms := &ModuleServer{
		cfg:              cfg,
		registerer:       reg,
		httpServerRouter: mux.NewRouter(),
		MemberlistKVConfig: kv.Config{
			Store: "inmemory",
		},
	}
	ringSvc, err := ms.initSearchServerRing()
	require.NoError(t, err)
	require.NotNil(t, ringSvc, "sharding must build the search ring client")
	require.NotNil(t, ms.searchServerRingClientPool)

	store, err := kv.NewClient(ms.MemberlistKVConfig, ring.GetCodec(), reg, logger)
	require.NoError(t, err)
	desc := ring.NewDesc()
	desc.AddIngester("search-1", peerAddr, "", []uint32{1}, ring.ACTIVE, time.Now(), false, time.Time{}, nil)
	err = store.CAS(t.Context(), resource.RingKey, func(any) (any, bool, error) {
		return desc, false, nil
	})
	require.NoError(t, err)

	require.NoError(t, services.StartAndAwaitRunning(t.Context(), ringSvc))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if ms.searchServerRing != nil {
			_ = services.StopAndAwaitTerminated(ctx, ms.searchServerRing)
		}
		if ms.searchServerRingClientPool != nil {
			_ = services.StopAndAwaitTerminated(ctx, ms.searchServerRingClientPool)
		}
	})

	provider := searchRingTestGRPCProvider{srv: grpc.NewServer()}
	svc, err := resource.ProvideSearchDistributorServer(
		noop.NewTracerProvider().Tracer("search-ring-tls-test"),
		cfg,
		ms.searchServerRing,
		ms.searchServerRingClientPool,
		provider,
	)
	require.NoError(t, err)
	index, ok := svc.(resourcepb.ResourceIndexServer)
	require.True(t, ok)
	managed, ok := svc.(resourcepb.ManagedObjectIndexServer)
	require.True(t, ok)
	return index, managed
}

type searchRingTestGRPCProvider struct {
	srv *grpc.Server
}

func (p searchRingTestGRPCProvider) Run(context.Context) error { return nil }
func (p searchRingTestGRPCProvider) IsDisabled() bool          { return false }
func (p searchRingTestGRPCProvider) GetServer() *grpc.Server   { return p.srv }
func (p searchRingTestGRPCProvider) GetAddress() string        { return "" }

var _ grpcserver.Provider = searchRingTestGRPCProvider{}

type searchPeer struct {
	addr string
	srv  *grpc.Server
	ln   *captureListener
	rec  *recordingSearchServer
}

func startSearchPeer(t *testing.T, tlsCfg *tls.Config) *searchPeer {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln := &captureListener{Listener: raw}
	// grpc.Creds performs the TLS handshake on the accepted socket, so the
	// capture listener still records the bytes that were on the wire.
	var opts []grpc.ServerOption
	if tlsCfg != nil {
		opts = append(opts, grpc.Creds(credentials.NewTLS(tlsCfg)))
	}
	srv := grpc.NewServer(opts...)
	rec := newRecordingSearchServer()
	resourcepb.RegisterResourceIndexServer(srv, rec)
	resourcepb.RegisterManagedObjectIndexServer(srv, rec)
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		srv.Stop()
		_ = raw.Close()
	})
	return &searchPeer{addr: raw.Addr().String(), srv: srv, ln: ln, rec: rec}
}

func (p *searchPeer) conns() []*captureConn {
	return p.ln.snapshot()
}

func (p *searchPeer) wroteHTTP2Preface() bool {
	preface := []byte(http2.ClientPreface)
	for _, conn := range p.conns() {
		client, _ := conn.snapshot()
		if bytes.HasPrefix(client, preface) {
			return true
		}
	}
	return false
}

func (p *searchPeer) leaked(markers []string) []string {
	var leaked []string
	seen := map[string]bool{}
	for _, conn := range p.conns() {
		client, server := conn.snapshot()
		text := string(client) + "\n" + string(server) + "\n" + decodeHTTP2(client, true) + "\n" + decodeHTTP2(server, false)
		for _, marker := range markers {
			if !seen[marker] && strings.Contains(text, marker) {
				seen[marker] = true
				leaked = append(leaked, marker)
			}
		}
	}
	return leaked
}

func (p *searchPeer) receivedRequests() map[string]string {
	return p.rec.requests()
}

func (p *searchPeer) requireReceived(t *testing.T) {
	t.Helper()
	got := p.rec.requests()
	md := p.rec.metadata()
	for _, op := range searchRingOps {
		require.Equal(t, op.request, got[op.name], op.name)
		require.Equal(t, []string{searchRingAuthTokenPlaceholder}, md[op.name].Get("grafana-idtoken"), op.name)
		require.Equal(t, []string{searchRingAuthorizationPlaceholder}, md[op.name].Get("authorization"), op.name)
	}
}

type captureListener struct {
	net.Listener
	mu    sync.Mutex
	conns []*captureConn
}

func (l *captureListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	wrapped := &captureConn{Conn: conn}
	l.mu.Lock()
	l.conns = append(l.conns, wrapped)
	l.mu.Unlock()
	return wrapped, nil
}

func (l *captureListener) snapshot() []*captureConn {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*captureConn, len(l.conns))
	copy(out, l.conns)
	return out
}

type captureConn struct {
	net.Conn
	mu             sync.Mutex
	clientToServer bytes.Buffer
	serverToClient bytes.Buffer
}

func (c *captureConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		_, _ = c.clientToServer.Write(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

func (c *captureConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.mu.Lock()
		_, _ = c.serverToClient.Write(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

func (c *captureConn) snapshot() (clientToServer, serverToClient []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.clientToServer.Bytes()), bytes.Clone(c.serverToClient.Bytes())
}

func decodeHTTP2(raw []byte, client bool) string {
	if len(raw) == 0 {
		return ""
	}
	if client {
		preface := []byte(http2.ClientPreface)
		if !bytes.HasPrefix(raw, preface) {
			return ""
		}
		raw = raw[len(preface):]
	}
	framer := http2.NewFramer(nil, bytes.NewReader(raw))
	framer.SetMaxReadFrameSize(1 << 20)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var b strings.Builder
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return b.String()
		}
		switch typed := frame.(type) {
		case *http2.MetaHeadersFrame:
			for _, field := range typed.Fields {
				b.WriteString(field.Name)
				b.WriteByte('=')
				b.WriteString(field.Value)
				b.WriteByte('\n')
			}
		case *http2.DataFrame:
			_, _ = b.Write(typed.Data())
			b.WriteByte('\n')
		}
	}
}

type recordingSearchServer struct {
	resourcepb.UnimplementedResourceIndexServer
	resourcepb.UnimplementedManagedObjectIndexServer
	mu  sync.Mutex
	got map[string]recordedSearchCall
}

type recordedSearchCall struct {
	request string
	md      metadata.MD
}

func newRecordingSearchServer() *recordingSearchServer {
	return &recordingSearchServer{got: map[string]recordedSearchCall{}}
}

func (s *recordingSearchServer) record(method, request string, ctx context.Context) {
	md, _ := metadata.FromIncomingContext(ctx)
	s.mu.Lock()
	s.got[method] = recordedSearchCall{request: request, md: md.Copy()}
	s.mu.Unlock()
}

func (s *recordingSearchServer) requests() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.got))
	for name, call := range s.got {
		out[name] = call.request
	}
	return out
}

func (s *recordingSearchServer) metadata() map[string]metadata.MD {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]metadata.MD, len(s.got))
	for name, call := range s.got {
		out[name] = call.md
	}
	return out
}

func (s *recordingSearchServer) Search(ctx context.Context, r *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	s.record("Search", r.GetQuery(), ctx)
	return &resourcepb.ResourceSearchResponse{Error: &resourcepb.ErrorResult{Message: "search-index-document-marker"}}, nil
}

func (s *recordingSearchServer) GetStats(ctx context.Context, r *resourcepb.ResourceStatsRequest) (*resourcepb.ResourceStatsResponse, error) {
	kind := ""
	if len(r.GetKinds()) > 0 {
		kind = r.GetKinds()[0]
	}
	s.record("GetStats", kind, ctx)
	return &resourcepb.ResourceStatsResponse{Stats: []*resourcepb.ResourceStatsResponse_Stats{{Resource: "stats-index-document-marker"}}}, nil
}

func (s *recordingSearchServer) VectorSearch(ctx context.Context, r *resourcepb.VectorSearchRequest) (*resourcepb.VectorSearchResponse, error) {
	s.record("VectorSearch", r.GetQuery(), ctx)
	return &resourcepb.VectorSearchResponse{Results: []*resourcepb.VectorSearchResult{{Content: "vector-index-document-marker"}}}, nil
}

func (s *recordingSearchServer) HybridSearch(ctx context.Context, r *resourcepb.HybridSearchRequest) (*resourcepb.HybridSearchResponse, error) {
	s.record("HybridSearch", r.GetQuery(), ctx)
	return &resourcepb.HybridSearchResponse{Results: []*resourcepb.HybridSearchResult{{Title: "hybrid-index-document-marker"}}}, nil
}

func (s *recordingSearchServer) RebuildIndexes(ctx context.Context, r *resourcepb.RebuildIndexesRequest) (*resourcepb.RebuildIndexesResponse, error) {
	name := ""
	if len(r.GetKeys()) > 0 {
		name = r.GetKeys()[0].GetName()
	}
	s.record("RebuildIndexes", name, ctx)
	return &resourcepb.RebuildIndexesResponse{Details: "rebuild-index-document-marker"}, nil
}

func (s *recordingSearchServer) CountManagedObjects(ctx context.Context, r *resourcepb.CountManagedObjectsRequest) (*resourcepb.CountManagedObjectsResponse, error) {
	s.record("CountManagedObjects", r.GetKind(), ctx)
	return &resourcepb.CountManagedObjectsResponse{Items: []*resourcepb.CountManagedObjectsResponse_ResourceCount{{Group: "count-index-document-marker"}}}, nil
}

func (s *recordingSearchServer) ListManagedObjects(ctx context.Context, r *resourcepb.ListManagedObjectsRequest) (*resourcepb.ListManagedObjectsResponse, error) {
	s.record("ListManagedObjects", r.GetKind(), ctx)
	return &resourcepb.ListManagedObjectsResponse{Items: []*resourcepb.ListManagedObjectsResponse_Item{{Title: "list-index-document-marker"}}}, nil
}

type searchRingCert struct {
	certPEM []byte
	keyPEM  []byte
	caPEM   []byte
	caPath  string
}

func (c searchRingCert) serverTLS() *tls.Config {
	pair, err := tls.X509KeyPair(c.certPEM, c.keyPEM)
	if err != nil {
		panic(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
}

func newSearchRingCert(t *testing.T) searchRingCert {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "search-ring-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverKey.PublicKey, caKey)
	require.NoError(t, err)
	serverKeyDER, err := x509.MarshalECPrivateKey(serverKey)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: serverKeyDER})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(caPath, caPEM, 0o600))
	return searchRingCert{certPEM: certPEM, keyPEM: keyPEM, caPEM: caPEM, caPath: caPath}
}

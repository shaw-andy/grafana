package unified

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

	claims "github.com/grafana/authlib/types"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

func TestRemoteClientsUseGRPCServerTLS(t *testing.T) {
	certFile, keyFile := writeTestServerCertificate(t)
	body := []byte("placeholder-resource-body")
	query := "placeholder-search-query"

	t.Run("storage client", func(t *testing.T) {
		backend := startTLSResourceServer(t, certFile, keyFile)
		storageAddr, storageWire := startRecordingProxy(t, backend.addr)
		searchAddr, searchWire := startRecordingProxy(t, backend.addr)
		cfg := tlsTestCfg(t, certFile, keyFile, storageAddr, searchAddr)

		client, err := ProvideUnifiedStorageClient(&Options{Cfg: cfg, Features: featuremgmt.WithFeatures(), Reg: prometheus.NewRegistry()}, nil, nil, nil, nil)
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(tlsTestCaller(), 10*time.Second)
		defer cancel()
		_, err = client.Create(ctx, &resourcepb.CreateRequest{Value: body})
		require.NoError(t, err)
		_, err = client.Search(ctx, &resourcepb.ResourceSearchRequest{Query: query})
		require.NoError(t, err)

		require.Equal(t, body, backend.lastBody())
		require.Equal(t, query, backend.lastQuery())
		requireEncrypted(t, storageWire.get(), body)
		requireEncrypted(t, searchWire.get(), []byte(query))
	})

	t.Run("remote client from config", func(t *testing.T) {
		backend := startTLSResourceServer(t, certFile, keyFile)
		addr, wire := startRecordingProxy(t, backend.addr)
		cfg := tlsTestCfg(t, certFile, keyFile, addr, "")

		client, err := NewRemoteResourceClientFromConfig(cfg, featuremgmt.WithFeatures(), nil, prometheus.NewRegistry())
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(tlsTestCaller(), 10*time.Second)
		defer cancel()
		_, err = client.Create(ctx, &resourcepb.CreateRequest{Value: body})
		require.NoError(t, err)

		require.Equal(t, body, backend.lastBody())
		requireEncrypted(t, wire.get(), body)
	})

	t.Run("search client", func(t *testing.T) {
		backend := startTLSResourceServer(t, certFile, keyFile)
		addr, wire := startRecordingProxy(t, backend.addr)
		cfg := tlsTestCfg(t, certFile, keyFile, "", addr)

		client, err := NewSearchClient(cfg, featuremgmt.WithFeatures())
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(tlsTestCaller(), 10*time.Second)
		defer cancel()
		_, err = client.Search(ctx, &resourcepb.ResourceSearchRequest{Query: query})
		require.NoError(t, err)

		require.Equal(t, query, backend.lastQuery())
		requireEncrypted(t, wire.get(), []byte(query))
	})

	t.Run("server with an untrusted certificate is refused", func(t *testing.T) {
		otherCert, otherKey := writeTestServerCertificate(t)
		backend := startTLSResourceServer(t, otherCert, otherKey)
		cfg := tlsTestCfg(t, certFile, keyFile, backend.addr, "")

		client, err := NewRemoteResourceClientFromConfig(cfg, featuremgmt.WithFeatures(), nil, prometheus.NewRegistry())
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(tlsTestCaller(), 5*time.Second)
		defer cancel()
		_, err = client.Create(ctx, &resourcepb.CreateRequest{Value: body})
		require.Error(t, err)
		require.Nil(t, backend.lastBody())
	})
}

func tlsTestCaller() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:    claims.TypeUser,
		UserID:  1,
		UserUID: "user-1",
		OrgID:   1,
		Login:   "placeholder-user",
		OrgRole: identity.RoleAdmin,
		IDToken: "placeholder-id-token",
	})
}

func tlsTestCfg(t *testing.T, certFile, keyFile, storageAddr, searchAddr string) *setting.Cfg {
	t.Helper()
	cfg, err := setting.NewCfgFromBytes([]byte(fmt.Sprintf(`
[grpc_server]
use_tls = true
cert_file = %s
cert_key = %s

[grafana-apiserver]
storage_type = unified-grpc
address = %s
search_server_address = %s
`, certFile, keyFile, storageAddr, searchAddr)))
	require.NoError(t, err)
	return cfg
}

func requireEncrypted(t *testing.T, wire []byte, payload []byte) {
	t.Helper()
	require.NotEmpty(t, wire)
	require.False(t, bytes.Contains(wire, []byte("PRI * HTTP/2.0")), "connection used cleartext HTTP/2")
	require.False(t, bytes.Contains(wire, payload), "payload visible on the wire")
}

func writeTestServerCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "unified-storage-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certFile, keyFile
}

type tlsResourceServer struct {
	resourcepb.UnimplementedResourceStoreServer
	resourcepb.UnimplementedResourceIndexServer
	addr  string
	mu    sync.Mutex
	body  []byte
	query string
}

func (s *tlsResourceServer) Create(_ context.Context, req *resourcepb.CreateRequest) (*resourcepb.CreateResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body = req.GetValue()
	return &resourcepb.CreateResponse{}, nil
}

func (s *tlsResourceServer) Search(_ context.Context, req *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.query = req.GetQuery()
	return &resourcepb.ResourceSearchResponse{}, nil
}

func (s *tlsResourceServer) lastBody() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body
}

func (s *tlsResourceServer) lastQuery() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.query
}

// startTLSResourceServer serves TLS the same way pkg/services/grpcserver does
// when [grpc_server] use_tls is enabled.
func startTLSResourceServer(t *testing.T, certFile, keyFile string) *tlsResourceServer {
	t.Helper()
	cfg := tlsTestCfg(t, certFile, keyFile, "", "")
	require.NotNil(t, cfg.GRPCServer.TLSConfig)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &tlsResourceServer{addr: lis.Addr().String()}
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg.GRPCServer.TLSConfig)))
	resourcepb.RegisterResourceStoreServer(gs, srv)
	resourcepb.RegisterResourceIndexServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	return srv
}

type wireRecorder struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *wireRecorder) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *wireRecorder) get() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.buf.Bytes()...)
}

// startRecordingProxy forwards TCP traffic unchanged and records every byte, as
// a passive network observer would see it.
func startRecordingProxy(t *testing.T, backend string) (string, *wireRecorder) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	wire := &wireRecorder{}
	go func() {
		for {
			client, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = client.Close() }()
				upstream, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer func() { _ = upstream.Close() }()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(io.MultiWriter(upstream, wire), client); done <- struct{}{} }()
				go func() { _, _ = io.Copy(io.MultiWriter(client, wire), upstream); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	t.Cleanup(func() { _ = lis.Close() })
	return lis.Addr().String(), wire
}

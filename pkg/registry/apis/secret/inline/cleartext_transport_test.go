package inline_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/grpc"

	inlinev1beta1 "github.com/grafana/grafana/apps/secret/inline/v1beta1"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/registry/apis/secret/inline"
	"github.com/grafana/grafana/pkg/services/authn/grpcutils"
	"github.com/grafana/grafana/pkg/setting"
)

// Placeholders only. They are not credentials.
const (
	placeholderInlineValue    = "PLACEHOLDER_INLINE_SECURE_VALUE"
	placeholderExchangedToken = "PLACEHOLDER_EXCHANGED_ACCESS_TOKEN"
	placeholderClientToken    = "PLACEHOLDER_CLIENT_TOKEN"
)

// TestNonLoopbackInlineSecureValueDoesNotExposeCleartext checks every inline
// secure-value RPC. CreateInline carries the secure value. CanReference and
// DeleteWhenOwnedByResource share the same client and carry the access token.
func TestNonLoopbackInlineSecureValueDoesNotExposeCleartext(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		tlsLine string
	}{
		{name: "tls setting omitted", tlsLine: ""},
		{name: "tls setting disabled", tlsLine: "grpc_server_use_tls = false"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, tap, address := startObservedInlineServer(t)
			exchange := newTokenExchangeServer(t)
			cfg := inlineCfg(t, address, exchange.URL, tc.tlsLine)
			tracer := noop.NewTracerProvider().Tracer("test")

			service, err := inline.ProvideInlineSecureValueService(cfg, tracer, nil, nil)
			if err != nil {
				requireNoWireDisclosure(t, tap)
				return
			}
			succeeded := callInlineOperations(t, service)
			requireNoWireDisclosure(t, tap)
			if succeeded {
				require.NotEmpty(t, tap.snapshot().clientToServer)
			}
		})
	}

	t.Run("dial with tls disabled", func(t *testing.T) {
		t.Parallel()

		_, tap, address := startObservedInlineServer(t)
		exchange := newTokenExchangeServer(t)
		service, err := inline.NewGRPCSecureValueService(
			&grpcutils.GrpcClientConfig{
				Token:            placeholderClientToken,
				TokenExchangeURL: exchange.URL,
			},
			address,
			inline.TLSConfig{UseTLS: false},
			noop.NewTracerProvider().Tracer("test"),
			false,
		)
		if err != nil {
			requireNoWireDisclosure(t, tap)
			return
		}
		succeeded := callInlineOperations(t, service)
		requireNoWireDisclosure(t, tap)
		if succeeded {
			require.NotEmpty(t, tap.snapshot().clientToServer)
		}
	})
}

func callInlineOperations(t *testing.T, service interface {
	CreateInline(context.Context, common.ObjectReference, common.RawSecureValue, *string) (string, error)
	CanReference(context.Context, common.ObjectReference, ...string) error
	DeleteWhenOwnedByResource(context.Context, common.ObjectReference, ...string) error
}) bool {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	owner := common.ObjectReference{
		APIGroup:   "datasource.grafana.app",
		APIVersion: "v0alpha1",
		Kind:       "DataSource",
		Namespace:  "stacks-1234",
		Name:       "sample",
	}
	desc := "placeholder description"
	value := common.NewSecretValue(placeholderInlineValue)

	_, createErr := service.CreateInline(ctx, owner, value, &desc)
	refErr := service.CanReference(ctx, owner, "secure-value-1")
	deleteErr := service.DeleteWhenOwnedByResource(ctx, owner, "secure-value-1")
	return createErr == nil || refErr == nil || deleteErr == nil
}

func inlineCfg(t *testing.T, address, exchangeURL, tlsLine string) *setting.Cfg {
	t.Helper()

	ini := fmt.Sprintf(`
app_mode = development

[secrets_manager]
grpc_client_enable = true
grpc_server_address = %s
%s

[grpc_client_authentication]
token = %s
token_exchange_url = %s
`, address, tlsLine, placeholderClientToken, exchangeURL)

	cfg, err := setting.NewCfgFromBytes([]byte(ini))
	require.NoError(t, err)
	return cfg
}

type staticInlineServer struct {
	inlinev1beta1.UnimplementedInlineSecureValueServiceServer
}

func (s *staticInlineServer) CanReference(context.Context, *inlinev1beta1.CanReferenceRequest) (*inlinev1beta1.CanReferenceResponse, error) {
	return &inlinev1beta1.CanReferenceResponse{}, nil
}

func (s *staticInlineServer) CreateInline(context.Context, *inlinev1beta1.CreateInlineRequest) (*inlinev1beta1.CreateInlineResponse, error) {
	return &inlinev1beta1.CreateInlineResponse{Name: "created-secure-value"}, nil
}

func (s *staticInlineServer) DeleteWhenOwnedByResource(context.Context, *inlinev1beta1.DeleteWhenOwnedByResourceRequest) (*inlinev1beta1.DeleteWhenOwnedByResourceResponse, error) {
	return &inlinev1beta1.DeleteWhenOwnedByResourceResponse{}, nil
}

func startObservedInlineServer(t *testing.T) (*grpc.Server, *wireTap, string) {
	t.Helper()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv := grpc.NewServer()
	inlinev1beta1.RegisterInlineSecureValueServiceServer(srv, &staticInlineServer{})
	go func() {
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})

	tap, address := startWireTap(t, lis.Addr().String())
	return srv, tap, address
}

func newTokenExchangeServer(t *testing.T) *httptest.Server {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"token":"`+placeholderExchangedToken+`"}}`)
	}))
	t.Cleanup(server.Close)
	return server
}

func requireNoWireDisclosure(t *testing.T, tap *wireTap) {
	t.Helper()

	shot := tap.snapshot()
	checks := []struct {
		stream []byte
		marker string
		what   string
	}{
		{shot.clientToServer, placeholderInlineValue, "secure value on the client stream"},
		{shot.serverToClient, placeholderInlineValue, "secure value on the server stream"},
		{shot.clientToServer, placeholderExchangedToken, "access token on the client stream"},
		{shot.serverToClient, placeholderExchangedToken, "access token on the server stream"},
	}
	for _, check := range checks {
		if streamDiscloses(check.stream, check.marker) {
			t.Errorf("observer read the %s", check.what)
		}
	}
}

type wireSnapshot struct {
	clientToServer []byte
	serverToClient []byte
}

type wireTap struct {
	mu             sync.Mutex
	clientToServer bytes.Buffer
	serverToClient bytes.Buffer
}

func (w *wireTap) snapshot() wireSnapshot {
	w.mu.Lock()
	defer w.mu.Unlock()
	return wireSnapshot{
		clientToServer: append([]byte(nil), w.clientToServer.Bytes()...),
		serverToClient: append([]byte(nil), w.serverToClient.Bytes()...),
	}
}

func startWireTap(t *testing.T, backend string) (*wireTap, string) {
	t.Helper()

	ln := listenNonLoopback(t)
	tap := &wireTap{}

	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			upstream, err := net.Dial("tcp", backend)
			if err != nil {
				_ = client.Close()
				continue
			}
			go splice(upstream, client, &tap.clientToServer, &tap.mu)
			go splice(client, upstream, &tap.serverToClient, &tap.mu)
		}
	}()

	return tap, ln.Addr().String()
}

func listenNonLoopback(t *testing.T) net.Listener {
	t.Helper()

	ifaces, err := net.Interfaces()
	require.NoError(t, err)

	var dialErrs []error
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
				continue
			}
			ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
			if err != nil {
				dialErrs = append(dialErrs, err)
				continue
			}
			t.Cleanup(func() { _ = ln.Close() })
			return ln
		}
	}

	t.Fatalf("need a non-loopback address to observe the remote secure-value path: %v", dialErrs)
	return nil
}

func splice(dst net.Conn, src net.Conn, record *bytes.Buffer, mu *sync.Mutex) {
	defer dst.Close()
	defer src.Close()

	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			mu.Lock()
			_, _ = record.Write(chunk)
			mu.Unlock()
			if _, werr := dst.Write(chunk); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func streamDiscloses(stream []byte, marker string) bool {
	if len(stream) == 0 || marker == "" {
		return false
	}
	if bytes.Contains(stream, []byte(marker)) {
		return true
	}

	payload := stream
	if bytes.HasPrefix(payload, []byte(http2.ClientPreface)) {
		payload = payload[len(http2.ClientPreface):]
	}
	framer := http2.NewFramer(io.Discard, bytes.NewReader(payload))
	framer.ReadMetaHeaders = hpack.NewDecoder(64<<10, nil)
	framer.MaxHeaderListSize = 1 << 20

	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return false
		}
		switch typed := frame.(type) {
		case *http2.MetaHeadersFrame:
			for _, field := range typed.Fields {
				if bytes.Contains([]byte(field.Value), []byte(marker)) {
					return true
				}
			}
		case *http2.HeadersFrame:
			if bytes.Contains(typed.HeaderBlockFragment(), []byte(marker)) {
				return true
			}
		case *http2.DataFrame:
			if bytes.Contains(typed.Data(), []byte(marker)) {
				return true
			}
		}
	}
}

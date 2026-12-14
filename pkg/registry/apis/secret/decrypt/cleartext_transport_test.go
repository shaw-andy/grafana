package decrypt_test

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

	authnlib "github.com/grafana/authlib/authn"
	"github.com/grafana/authlib/types"
	decryptv1beta1 "github.com/grafana/grafana/apps/secret/decrypt/v1beta1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/registry/apis/secret/decrypt"
	"github.com/grafana/grafana/pkg/setting"
)

// Placeholders only. They are not credentials.
const (
	placeholderDecryptedValue = "PLACEHOLDER_DECRYPTED_SECURE_VALUE"
	placeholderExchangedToken = "PLACEHOLDER_EXCHANGED_ACCESS_TOKEN"
	placeholderClientToken    = "PLACEHOLDER_CLIENT_TOKEN"
	placeholderSubjectToken   = "PLACEHOLDER_SUBJECT_ACCESS_TOKEN"
)

// TestNonLoopbackRemoteDecryptDoesNotExposeCleartext checks that a decrypt call
// to a non-loopback secrets server does not put the decrypted value or the
// access token on a connection an observer can read.
func TestNonLoopbackRemoteDecryptDoesNotExposeCleartext(t *testing.T) {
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

			_, tap, address := startObservedDecryptServer(t)
			exchange := newTokenExchangeServer(t)
			cfg := decryptCfg(t, address, exchange.URL, tc.tlsLine)
			tracer := noop.NewTracerProvider().Tracer("test")

			service, err := decrypt.ProvideDecryptService(cfg, tracer, nil)
			if err != nil {
				requireNoWireDisclosure(t, tap)
				return
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ctx = types.WithAuthInfo(ctx, &identity.StaticRequester{
				Type:        types.TypeAccessPolicy,
				AccessToken: placeholderSubjectToken,
			})

			_, callErr := service.Decrypt(ctx, "datasource.grafana.app", "stacks-1234", "secure-value-1")
			requireNoWireDisclosure(t, tap)
			if callErr == nil {
				require.NotEmpty(t, tap.snapshot().clientToServer)
			}
		})
	}

	t.Run("dial with tls disabled", func(t *testing.T) {
		t.Parallel()

		_, tap, address := startObservedDecryptServer(t)
		exchange := newTokenExchangeServer(t)
		exchanger, err := authnlib.NewTokenExchangeClient(authnlib.TokenExchangeConfig{
			Token:            placeholderClientToken,
			TokenExchangeURL: exchange.URL,
		})
		require.NoError(t, err)

		client, err := decrypt.NewGRPCDecryptClientWithTLS(
			exchanger,
			noop.NewTracerProvider().Tracer("test"),
			address,
			decrypt.TLSConfig{UseTLS: false},
			false,
		)
		if err != nil {
			requireNoWireDisclosure(t, tap)
			return
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, callErr := client.Decrypt(ctx, "datasource.grafana.app", "stacks-1234", "secure-value-1")
		requireNoWireDisclosure(t, tap)
		if callErr == nil {
			require.NotEmpty(t, tap.snapshot().clientToServer)
		}
	})
}

func decryptCfg(t *testing.T, address, exchangeURL, tlsLine string) *setting.Cfg {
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

type staticDecryptServer struct {
	decryptv1beta1.UnimplementedSecureValueDecrypterServer
}

func (s *staticDecryptServer) DecryptSecureValues(_ context.Context, req *decryptv1beta1.SecureValueDecryptRequest) (*decryptv1beta1.SecureValueDecryptResponseCollection, error) {
	values := make(map[string]*decryptv1beta1.Result, len(req.GetNames()))
	for _, name := range req.GetNames() {
		values[name] = &decryptv1beta1.Result{
			Result: &decryptv1beta1.Result_Value{Value: placeholderDecryptedValue},
		}
	}
	return &decryptv1beta1.SecureValueDecryptResponseCollection{DecryptedValues: values}, nil
}

func startObservedDecryptServer(t *testing.T) (*grpc.Server, *wireTap, string) {
	t.Helper()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv := grpc.NewServer()
	decryptv1beta1.RegisterSecureValueDecrypterServer(srv, &staticDecryptServer{})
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
		{shot.clientToServer, placeholderDecryptedValue, "decrypted value on the client stream"},
		{shot.serverToClient, placeholderDecryptedValue, "decrypted value on the server stream"},
		{shot.clientToServer, placeholderExchangedToken, "access token on the client stream"},
		{shot.serverToClient, placeholderExchangedToken, "access token on the server stream"},
		{shot.clientToServer, placeholderSubjectToken, "subject access token on the client stream"},
		{shot.serverToClient, placeholderSubjectToken, "subject access token on the server stream"},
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

	t.Fatalf("need a non-loopback address to observe the remote decrypt path: %v", dialErrs)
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

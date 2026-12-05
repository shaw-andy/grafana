package secretscan

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	sentHash   = "sent-hash"
	unsentHash = "unsent-hash"
)

// batchToken is the service-account token whose hash is uploaded.
// The id is a stand-in, not a credential.
func batchToken() apikey.APIKey {
	serviceAccountID := int64(42)
	return apikey.APIKey{
		ID:               11,
		OrgID:            3,
		Name:             "batch-token",
		Key:              sentHash,
		ServiceAccountId: &serviceAccountID,
	}
}

type recordingRetriever struct {
	mu      sync.Mutex
	lists   [][]apikey.APIKey
	revokes [][3]int64
}

func (r *recordingRetriever) ListTokens(context.Context, *serviceaccounts.GetSATokensQuery) ([]apikey.APIKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lists) == 0 {
		return nil, nil
	}
	tokens := r.lists[0]
	if len(r.lists) > 1 {
		r.lists = r.lists[1:]
	}
	return tokens, nil
}

func (r *recordingRetriever) RevokeServiceAccountToken(_ context.Context, orgID, serviceAccountID, tokenID int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revokes = append(r.revokes, [3]int64{orgID, serviceAccountID, tokenID})
	return nil
}

func (r *recordingRetriever) revokeCalls() [][3]int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][3]int64, len(r.revokes))
	copy(out, r.revokes)
	return out
}

type scanServer struct {
	server   *httptest.Server
	mu       sync.Mutex
	posted   [][]string
	webhooks int
}

func (s *scanServer) postedHashes() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]string, len(s.posted))
	copy(out, s.posted)
	return out
}

func (s *scanServer) webhookCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.webhooks
}

func newScanServer(t *testing.T, response string) *scanServer {
	t.Helper()
	srv := &scanServer{}
	srv.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/tokens":
			var req secretscanRequest
			if err := json.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			srv.mu.Lock()
			srv.posted = append(srv.posted, append([]string(nil), req.KeyHashes...))
			srv.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(response))
		case "/oncall":
			srv.mu.Lock()
			srv.webhooks++
			srv.mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.server.Close)
	return srv
}

func newProductionService(t *testing.T, retriever SATokenRetriever, srv *scanServer, revoke, webhook bool) *Service {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.Env = setting.Prod
	section := cfg.Raw.Section("secretscan")
	section.Key("base_url").SetValue(srv.server.URL)
	section.Key("revoke").SetValue("false")
	if revoke {
		section.Key("revoke").SetValue("true")
	}
	if webhook {
		section.Key("oncall_url").SetValue(srv.server.URL + "/oncall")
	}

	svc, err := NewService(retriever, cfg)
	require.NoError(t, err)
	trustScanServer(t, svc, srv.server)
	return svc
}

func trustScanServer(t *testing.T, svc *Service, server *httptest.Server) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	client, ok := svc.client.(*client)
	require.True(t, ok)
	transport := client.httpClient.Transport.(*http.Transport)
	transport.TLSClientConfig.RootCAs = pool
	transport.Proxy = nil

	if svc.webHookClient != nil {
		hook, ok := svc.webHookClient.(*webHookClient)
		require.True(t, ok)
		hookTransport := hook.httpClient.Transport.(*http.Transport)
		hookTransport.TLSClientConfig.RootCAs = pool
		hookTransport.Proxy = nil
	}
}

func TestCheckTokens_UnknownHashIsBadResponse(t *testing.T) {
	response := `[{"type":"grafana_service_account_token","hash":"` + unsentHash + `","url":"https://example.invalid/leak","reported_at":"2020-01-02T03:04:05Z"}]`

	t.Run("revoke and webhook", func(t *testing.T) {
		assertUnknownHashRejected(t, true, true, response)
	})

	t.Run("webhook without revoke", func(t *testing.T) {
		assertUnknownHashRejected(t, false, true, response)
	})

	t.Run("log only", func(t *testing.T) {
		assertUnknownHashRejected(t, false, false, response)
	})

	t.Run("empty hash", func(t *testing.T) {
		assertUnknownHashRejected(t, true, true, `[{"type":"grafana_service_account_token","hash":"","url":"https://example.invalid/leak","reported_at":"2020-01-02T03:04:05Z"}]`)
	})
}

func assertUnknownHashRejected(t *testing.T, revoke, webhook bool, response string) {
	t.Helper()
	retriever := &recordingRetriever{lists: [][]apikey.APIKey{{batchToken()}}}
	srv := newScanServer(t, response)
	svc := newProductionService(t, retriever, srv, revoke, webhook)

	var err error
	require.NotPanics(t, func() {
		err = svc.CheckTokens(context.Background())
	})
	require.Error(t, err)
	require.Equal(t, [][]string{{sentHash}}, srv.postedHashes())
	require.Empty(t, retriever.revokeCalls())
	require.Zero(t, srv.webhookCalls())
}

func TestCheckTokens_NilServiceAccountIDIsNotDereferenced(t *testing.T) {
	token := batchToken()
	token.ServiceAccountId = nil
	retriever := &recordingRetriever{lists: [][]apikey.APIKey{{token}}}
	response := `[{"type":"grafana_service_account_token","hash":"` + sentHash + `","url":"https://example.invalid/leak","reported_at":"2020-01-02T03:04:05Z"}]`
	srv := newScanServer(t, response)
	svc := newProductionService(t, retriever, srv, true, true)

	require.NotPanics(t, func() {
		_ = svc.CheckTokens(context.Background())
	})
	require.Empty(t, retriever.revokeCalls())
}

func TestCheckTokens_KnownHashStillRevokesUploadedToken(t *testing.T) {
	retriever := &recordingRetriever{lists: [][]apikey.APIKey{{batchToken()}}}
	response := `[{"type":"grafana_service_account_token","hash":"` + sentHash + `","url":"https://example.invalid/leak","reported_at":"2020-01-02T03:04:05Z"}]`
	srv := newScanServer(t, response)
	svc := newProductionService(t, retriever, srv, true, true)

	require.NotPanics(t, func() {
		require.NoError(t, svc.CheckTokens(context.Background()))
	})
	require.Equal(t, [][]string{{sentHash}}, srv.postedHashes())
	require.Equal(t, [][3]int64{{3, 42, 11}}, retriever.revokeCalls())
	require.Equal(t, 1, srv.webhookCalls())
}

func TestCheckTokens_UnknownHashBeforeKnownHashHasNoSideEffects(t *testing.T) {
	retriever := &recordingRetriever{lists: [][]apikey.APIKey{{batchToken()}}}
	response := `[
		{"type":"grafana_service_account_token","hash":"` + unsentHash + `","url":"https://example.invalid/unknown","reported_at":"2020-01-02T03:04:05Z"},
		{"type":"grafana_service_account_token","hash":"` + sentHash + `","url":"https://example.invalid/leak","reported_at":"2020-01-02T03:04:05Z"}
	]`
	srv := newScanServer(t, response)
	svc := newProductionService(t, retriever, srv, true, true)

	var err error
	require.NotPanics(t, func() {
		err = svc.CheckTokens(context.Background())
	})
	require.Error(t, err)
	require.Empty(t, retriever.revokeCalls())
	require.Zero(t, srv.webhookCalls())
}

func TestCheckTokens_RevokeUsesTokenFromUploadedBatch(t *testing.T) {
	replacementID := int64(77)
	replacement := apikey.APIKey{
		ID:               99,
		OrgID:            8,
		Name:             "replaced-token",
		Key:              sentHash,
		ServiceAccountId: &replacementID,
	}
	retriever := &recordingRetriever{lists: [][]apikey.APIKey{{batchToken()}, {replacement}}}
	response := `[{"type":"grafana_service_account_token","hash":"` + sentHash + `","url":"https://example.invalid/leak","reported_at":"2020-01-02T03:04:05Z"}]`
	srv := newScanServer(t, response)
	svc := newProductionService(t, retriever, srv, true, false)

	require.NotPanics(t, func() {
		require.NoError(t, svc.CheckTokens(context.Background()))
	})
	require.Equal(t, [][3]int64{{3, 42, 11}}, retriever.revokeCalls())
}

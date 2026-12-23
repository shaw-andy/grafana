package ofrep

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/middleware/csrf"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	publicValueMarker  = "upstream-public-value"
	privateValueMarker = "upstream-private-value"
	evalErrorMarker    = "upstream-eval-error-detail"
	missingMarker      = "upstream-missing-detail"
	garbageMarker      = "upstream-garbage-detail"
	bulkError400Marker = "bulk-error-detail-400"
	bulkError500Marker = "bulk-error-detail-500"
	bulkGarbageMarker  = "bulk-garbage-detail"
	bulkPrivateFlagKey = "private-bulk-flag"
	bulkPublicFlagKey  = "public-bulk-flag"
)

// TestUnauthenticatedFlagEvaluationDoesNotDisclosePrivateErrors checks that a
// caller who is not signed in cannot use a non-success upstream response to
// tell a private flag from a flag the feature service does not know, and
// cannot read the upstream error body. A public evaluation still succeeds,
// and a signed-in caller still receives the upstream error.
func TestUnauthenticatedFlagEvaluationDoesNotDisclosePrivateErrors(t *testing.T) {
	providers := []string{string(setting.OFREPProviderType), string(setting.FeaturesServiceProviderType)}
	for _, provider := range providers {
		t.Run(provider, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(disclosureUpstream))
			t.Cleanup(upstream.Close)

			anon := newOFREPServer(t, provider, upstream.URL, false)
			signedIn := newOFREPServer(t, provider, upstream.URL, true)

			publicStatus, publicBody := postJSON(t, anon, "/ofrep/v1/evaluate/flags/public-ok", `{}`)
			require.Equal(t, http.StatusOK, publicStatus, "cookieless POST must reach the proxy and return a public evaluation, body: %s", publicBody)
			require.Contains(t, publicBody, publicValueMarker)

			hidden := map[string]string{
				"private-ok":            "/ofrep/v1/evaluate/flags/private-ok",
				"private-eval-error":    "/ofrep/v1/evaluate/flags/private-eval-error",
				"missing-flag":          "/ofrep/v1/evaluate/flags/missing-flag",
				"private-undecodable":   "/ofrep/v1/evaluate/flags/private-undecodable",
				"deprecated-path-error": "/apis/features.grafana.app/v0alpha1/namespaces/stacks-1/ofrep/v1/evaluate/flags/private-eval-error",
			}
			type outcome struct {
				status int
				body   string
			}
			got := map[string]outcome{}
			for name, path := range hidden {
				status, body := postJSON(t, anon, path, `{}`)
				got[name] = outcome{status: status, body: body}
			}

			reference := got["private-ok"]
			for name, result := range got {
				assert.Equal(t, reference.status, result.status, "unauthenticated %s status must match a hidden private flag", name)
				assert.Equal(t, normalizeFlagBody(reference.body, "private-ok"), normalizeFlagBody(result.body, flagKeyFromName(name)),
					"unauthenticated %s body must be indistinguishable from a hidden private flag", name)
				for _, marker := range []string{privateValueMarker, evalErrorMarker, missingMarker, garbageMarker} {
					assert.NotContains(t, result.body, marker, "unauthenticated %s leaked upstream content", name)
				}
			}

			authedStatus, authedBody := postJSON(t, signedIn, "/ofrep/v1/evaluate/flags/private-eval-error", `{}`)
			assert.Equal(t, http.StatusBadRequest, authedStatus)
			assert.Contains(t, authedBody, evalErrorMarker, "a signed-in caller still receives the upstream evaluation error")

			bulkBodies := []struct {
				name string
				body string
			}{
				{name: "bulk-400", body: `{"context":{"slug":"bulk-400"}}`},
				{name: "bulk-500", body: `{"context":{"slug":"bulk-500"}}`},
				{name: "bulk-garbage", body: `{"context":{"slug":"bulk-garbage"}}`},
			}
			var bulkRef outcome
			for i, bulk := range bulkBodies {
				status, respBody := postJSON(t, anon, "/ofrep/v1/evaluate/flags", bulk.body)
				if i == 0 {
					bulkRef = outcome{status: status, body: respBody}
				}
				name := bulk.name
				assert.Equal(t, bulkRef.status, status, "unauthenticated bulk %s status must match other non-public bulk outcomes", name)
				assert.Equal(t, strings.TrimSpace(bulkRef.body), strings.TrimSpace(respBody),
					"unauthenticated bulk %s body must match other non-public bulk outcomes", name)
				for _, marker := range []string{bulkError400Marker, bulkError500Marker, bulkGarbageMarker, bulkPrivateFlagKey} {
					assert.NotContains(t, respBody, marker, "unauthenticated bulk %s leaked upstream content", name)
				}
			}

			okStatus, okBody := postJSON(t, anon, "/ofrep/v1/evaluate/flags", `{"context":{"slug":"bulk-ok"}}`)
			require.Equal(t, http.StatusOK, okStatus, "public bulk evaluation must still succeed, body: %s", okBody)
			assert.Contains(t, okBody, bulkPublicFlagKey)
			assert.NotContains(t, okBody, bulkPrivateFlagKey)

			authedBulkStatus, authedBulkBody := postJSON(t, signedIn, "/ofrep/v1/evaluate/flags", `{"context":{"slug":"bulk-500"}}`)
			assert.Equal(t, http.StatusInternalServerError, authedBulkStatus)
			assert.Contains(t, authedBulkBody, bulkError500Marker, "a signed-in caller still receives a non-200 bulk body")
		})
	}
}

func flagKeyFromName(name string) string {
	switch name {
	case "deprecated-path-error":
		return "private-eval-error"
	default:
		return name
	}
}

func normalizeFlagBody(body, flagKey string) string {
	return strings.TrimSpace(strings.ReplaceAll(body, flagKey, "FLAGKEY"))
}

func disclosureUpstream(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	payload := string(body)

	switch {
	case strings.HasSuffix(r.URL.Path, "/public-ok"):
		writeUpstream(w, http.StatusOK, `{"key":"public-ok","value":"`+publicValueMarker+`","reason":"STATIC","metadata":{"public":true}}`)
	case strings.HasSuffix(r.URL.Path, "/private-ok"):
		writeUpstream(w, http.StatusOK, `{"key":"private-ok","value":"`+privateValueMarker+`","reason":"STATIC","metadata":{"public":false}}`)
	case strings.HasSuffix(r.URL.Path, "/private-eval-error"):
		writeUpstream(w, http.StatusBadRequest, `{"key":"private-eval-error","errorCode":"TARGETING_KEY_MISSING","errorDetails":"`+evalErrorMarker+`"}`)
	case strings.HasSuffix(r.URL.Path, "/missing-flag"):
		writeUpstream(w, http.StatusNotFound, `{"key":"missing-flag","errorCode":"FLAG_NOT_FOUND","errorDetails":"`+missingMarker+`"}`)
	case strings.HasSuffix(r.URL.Path, "/private-undecodable"):
		writeUpstream(w, http.StatusOK, garbageMarker)
	case strings.Contains(payload, `"slug":"bulk-400"`):
		writeUpstream(w, http.StatusBadRequest, `{"errorCode":"TARGETING_KEY_MISSING","errorDetails":"`+bulkError400Marker+`","flags":["`+bulkPrivateFlagKey+`"]}`)
	case strings.Contains(payload, `"slug":"bulk-500"`):
		writeUpstream(w, http.StatusInternalServerError, `{"errorCode":"GENERAL","errorDetails":"`+bulkError500Marker+`","flags":["`+bulkPrivateFlagKey+`"]}`)
	case strings.Contains(payload, `"slug":"bulk-garbage"`):
		writeUpstream(w, http.StatusOK, bulkGarbageMarker)
	case strings.Contains(payload, `"slug":"bulk-ok"`):
		writeUpstream(w, http.StatusOK, `{"flags":[{"key":"`+bulkPublicFlagKey+`","value":true,"metadata":{"public":true}},{"key":"`+bulkPrivateFlagKey+`","value":true,"metadata":{"public":false}}]}`)
	default:
		writeUpstream(w, http.StatusOK, `{"flags":[]}`)
	}
}

func writeUpstream(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func newOFREPServer(t *testing.T, provider, upstreamURL string, signedIn bool) *httptest.Server {
	t.Helper()

	cfg, err := setting.NewCfgFromBytes([]byte(fmt.Sprintf(`
app_mode = development

[feature_toggles.openfeature]
provider = %s
url = %s
`, provider, upstreamURL)))
	require.NoError(t, err)

	authenticator := authn.Authenticator(&authntest.FakeService{ExpectedErr: errors.New("not signed in")})
	if signedIn {
		authenticator = &authntest.FakeService{ExpectedIdentity: &authn.Identity{
			ID:        "7",
			Type:      claims.TypeUser,
			Namespace: "stacks-1",
			Login:     "tester",
		}}
	}

	rr := routing.ProvideRegister()
	_, err = ProvideService(cfg, rr)
	require.NoError(t, err)

	m := web.New()
	m.UseMiddleware(csrf.ProvideCSRFFilter(cfg).Middleware())
	m.UseMiddleware(contexthandler.ProvideService(cfg, authenticator, featuremgmt.WithFeatures()).Middleware)
	rr.Register(m)

	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return srv
}

func postJSON(t *testing.T, srv *httptest.Server, path, body string) (int, string) {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(respBody)
}

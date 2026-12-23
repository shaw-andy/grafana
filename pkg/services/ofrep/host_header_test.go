package ofrep

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	k8smux "k8s.io/apiserver/pkg/server/mux"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/middleware/csrf"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	attackerVirtualHost = "other.internal"
	successVirtualHost  = "success.internal"
	otherVhostMarker    = "other-vhost-non-success-response"
	successVhostMarker  = "other-vhost-success-response"
	callerProbe         = "caller-probe"
)

// TestFeatureFlagProxyIgnoresCallerHost confirms an evaluation request cannot
// choose which name-based host on the configured OpenFeature address receives
// the POST, or read that host's response.
//
// The configured URL is the only address the proxy may dial. A caller-supplied
// Host header must not select a different virtual host at that address, for
// either evaluation route, either non-default provider, or a signed-in caller.
func TestFeatureFlagProxyIgnoresCallerHost(t *testing.T) {
	upstream, observed := newNameBasedUpstream(t)
	target, err := url.Parse(upstream.URL)
	require.NoError(t, err)

	client := &http.Client{
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	body := `{"context":{},"` + callerProbe + `":true}`

	t.Run("grafana routes", func(t *testing.T) {
		cases := []struct {
			name         string
			provider     string
			signedIn     bool
			path         string
			callerHost   string
			wantPath     string
			rejectedBody string
		}{
			{
				name:         "unauthenticated bulk evaluation",
				provider:     "ofrep",
				path:         "/ofrep/v1/evaluate/flags?probe=1",
				callerHost:   attackerVirtualHost,
				wantPath:     "/ofrep/v1/evaluate/flags",
				rejectedBody: otherVhostMarker,
			},
			{
				name:         "unauthenticated single flag",
				provider:     "ofrep",
				path:         "/ofrep/v1/evaluate/flags/myflag?probe=1",
				callerHost:   attackerVirtualHost,
				wantPath:     "/ofrep/v1/evaluate/flags/myflag",
				rejectedBody: otherVhostMarker,
			},
			{
				name:         "features-service provider",
				provider:     "features-service",
				path:         "/ofrep/v1/evaluate/flags?probe=1",
				callerHost:   attackerVirtualHost,
				wantPath:     "/ofrep/v1/evaluate/flags",
				rejectedBody: otherVhostMarker,
			},
			{
				name:         "signed-in caller receives success responses",
				provider:     "ofrep",
				signedIn:     true,
				path:         "/ofrep/v1/evaluate/flags/myflag?probe=1",
				callerHost:   successVirtualHost,
				wantPath:     "/ofrep/v1/evaluate/flags/myflag",
				rejectedBody: successVhostMarker,
			},
			{
				name:         "deprecated namespace route",
				provider:     "ofrep",
				path:         "/apis/features.grafana.app/v0alpha1/namespaces/stacks-1/ofrep/v1/evaluate/flags?probe=1",
				callerHost:   attackerVirtualHost,
				wantPath:     "/ofrep/v1/evaluate/flags",
				rejectedBody: otherVhostMarker,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				grafana := newGrafanaOFREPServer(t, tc.provider, upstream.URL, tc.signedIn)
				status, respBody := postOFREP(t, client, grafana.URL+tc.path, tc.callerHost, body)
				got := observed.snapshot()

				require.NotContainsf(t, respBody, tc.rejectedBody,
					"caller received virtual host %q response status %d body %q", tc.callerHost, status, respBody)
				require.NotEqual(t, http.StatusTeapot, status)
				require.Truef(t, hostMatchesConfiguredTarget(got.host, target),
					"outbound host %q must be the configured target %q, not the caller host %q",
					got.host, target.Host, tc.callerHost)
				require.Equal(t, http.MethodPost, got.method)
				require.Equal(t, tc.wantPath, got.path)
				require.Equal(t, "probe=1", got.rawQuery)
				require.Contains(t, got.body, callerProbe)
			})
		}
	})

	t.Run("standalone apiserver mux", func(t *testing.T) {
		b := builderFromOpenFeatureConfig(t, "ofrep", upstream.URL)
		mux := k8smux.NewPathRecorderMux("ofrep-host-test")
		b.Setup(mux)
		server := httptest.NewServer(mux)
		t.Cleanup(server.Close)

		status, respBody := postOFREP(t, client, server.URL+"/ofrep/v1/evaluate/flags/myflag?probe=1", attackerVirtualHost, body)
		got := observed.snapshot()

		require.NotContainsf(t, respBody, otherVhostMarker,
			"caller received virtual host %q response status %d body %q", attackerVirtualHost, status, respBody)
		require.NotEqual(t, http.StatusTeapot, status)
		require.Truef(t, hostMatchesConfiguredTarget(got.host, target),
			"outbound host %q must be the configured target %q, not the caller host %q",
			got.host, target.Host, attackerVirtualHost)
		require.Equal(t, "/ofrep/v1/evaluate/flags/myflag", got.path)
		require.Contains(t, got.body, callerProbe)
	})
}

func TestProxySendsConfiguredHost(t *testing.T) {
	var gotHost, gotForwardedHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotForwardedHost = r.Header.Get("X-Forwarded-Host")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"flags":[]}`)
	}))
	t.Cleanup(upstream.Close)
	target, err := url.Parse(upstream.URL)
	require.NoError(t, err)

	cases := []struct {
		name          string
		callerHost    string
		forwardedHost string
	}{
		{name: "other virtual host", callerHost: attackerVirtualHost},
		{name: "other virtual host with port", callerHost: attackerVirtualHost + ":8080"},
		{name: "configured hostname with another port", callerHost: target.Hostname() + ":1"},
		{name: "forwarded host header", callerHost: target.Host, forwardedHost: attackerVirtualHost},
	}

	send := map[string]func(b *APIBuilder, w http.ResponseWriter, r *http.Request){
		"single flag": func(b *APIBuilder, w http.ResponseWriter, r *http.Request) {
			b.proxyFlagReq(r.Context(), "myflag", true, "stacks-1", w, r)
		},
		"all flags": func(b *APIBuilder, w http.ResponseWriter, r *http.Request) {
			b.proxyAllFlagReq(r.Context(), true, "stacks-1", w, r)
		},
	}

	for route, do := range send {
		for _, tc := range cases {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				gotHost, gotForwardedHost = "", ""
				b := newTestBuilder(t, upstream.URL)
				r := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags", strings.NewReader(`{}`))
				r.Host = tc.callerHost
				if tc.forwardedHost != "" {
					r.Header.Set("X-Forwarded-Host", tc.forwardedHost)
				}
				w := httptest.NewRecorder()

				do(b, w, r)

				require.Equal(t, http.StatusOK, w.Code)
				require.Equal(t, target.Host, gotHost)
				require.Empty(t, gotForwardedHost)
			})
		}
	}
}

type upstreamObservation struct {
	host     string
	method   string
	path     string
	rawQuery string
	body     string
}

type observationLog struct {
	mu   sync.Mutex
	last upstreamObservation
}

func (o *observationLog) record(got upstreamObservation) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.last = got
}

func (o *observationLog) snapshot() upstreamObservation {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.last
}

// newNameBasedUpstream is one listener that dispatches on the Host header,
// the way a shared reverse proxy in front of the configured feature-flag
// address would. The configured target is this server's own host. Any other
// Host is a different virtual host and returns a body the caller must not see.
func newNameBasedUpstream(t *testing.T) (*httptest.Server, *observationLog) {
	t.Helper()
	observed := &observationLog{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		observed.record(upstreamObservation{
			host:     r.Host,
			method:   r.Method,
			path:     r.URL.Path,
			rawQuery: r.URL.RawQuery,
			body:     string(payload),
		})

		switch r.Host {
		case attackerVirtualHost:
			w.WriteHeader(http.StatusTeapot)
			_, _ = io.WriteString(w, otherVhostMarker)
		case successVirtualHost:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"key":"myflag","value":true,"reason":"STATIC","metadata":{"public":false},"marker":"`+successVhostMarker+`"}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/flags/") && !strings.HasSuffix(r.URL.Path, "/flags/") && !strings.HasSuffix(r.URL.Path, "/flags") {
				_, _ = io.WriteString(w, `{"key":"myflag","value":false,"reason":"STATIC","metadata":{"public":true}}`)
				return
			}
			_, _ = io.WriteString(w, `{"flags":[]}`)
		}
	}))
	t.Cleanup(server.Close)
	return server, observed
}

func newGrafanaOFREPServer(t *testing.T, provider, upstreamURL string, signedIn bool) *httptest.Server {
	t.Helper()

	cfg := openFeatureCfg(t, provider, upstreamURL)
	cfg.LoginCookieName = "grafana_session"
	require.False(t, cfg.EnforceDomain, "default host enforcement must stay off so this test matches conf/defaults.ini")

	rr := routing.ProvideRegister()
	_, err := ProvideService(cfg, rr)
	require.NoError(t, err)

	m := web.New()
	m.UseMiddleware(csrf.ProvideCSRFFilter(cfg).Middleware())
	m.Use(func(c *web.Context) {
		reqCtx := &contextmodel.ReqContext{
			Context:      c,
			Logger:       log.New("ofrep-host-test"),
			SignedInUser: &user.SignedInUser{},
			IsSignedIn:   false,
		}
		if signedIn {
			reqCtx.SignedInUser = &user.SignedInUser{UserID: 1}
			reqCtx.IsSignedIn = true
		}
		c.Req = c.Req.WithContext(ctxkey.Set(c.Req.Context(), reqCtx))
	})
	rr.Register(m)

	server := httptest.NewServer(m)
	t.Cleanup(server.Close)
	return server
}

func builderFromOpenFeatureConfig(t *testing.T, provider, upstreamURL string) *APIBuilder {
	t.Helper()
	cfg := openFeatureCfg(t, provider, upstreamURL)
	b, err := NewAPIBuilder(cfg.OpenFeature.ProviderType, cfg.OpenFeature.URL, true, "", nil)
	require.NoError(t, err)
	return b
}

func openFeatureCfg(t *testing.T, provider, upstreamURL string) *setting.Cfg {
	t.Helper()
	ini := "[feature_toggles.openfeature]\nenable_api = true\nprovider = " + provider + "\nurl = " + upstreamURL + "\n"
	cfg, err := setting.NewCfgFromBytes([]byte(ini))
	require.NoError(t, err)
	require.NotNil(t, cfg.OpenFeature.URL)
	require.Equal(t, upstreamURL, cfg.OpenFeature.URL.String())
	return cfg
}

func postOFREP(t *testing.T, client *http.Client, rawURL, callerHost, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(body))
	require.NoError(t, err)
	req.Host = callerHost
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(payload)
}

// hostMatchesConfiguredTarget accepts the configured URL host, with or without
// its port. Either form names the operator-configured target. The caller's
// virtual host does not.
func hostMatchesConfiguredTarget(got string, target *url.URL) bool {
	if got == target.Host || got == target.Hostname() {
		return true
	}
	host, _, err := net.SplitHostPort(got)
	if err != nil {
		return false
	}
	return host == target.Hostname()
}

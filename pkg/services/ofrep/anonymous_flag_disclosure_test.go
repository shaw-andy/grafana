package ofrep_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	goffmodel "github.com/thomaspoignant/go-feature-flag/cmd/relayproxy/model"
	"go.opentelemetry.io/otel"

	"github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db/dbtest"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/middleware/csrf"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	"github.com/grafana/grafana/pkg/services/anonymous/anonimpl"
	"github.com/grafana/grafana/pkg/services/anonymous/validator"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	authsync "github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/ofrep"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	publicFlagKey    = "publicFlag"
	privateFlagKey   = "privateFlag"
	publicFlagValue  = "visible-to-anonymous"
	privateFlagValue = "hidden-from-anonymous"
)

// TestAnonymousCallerDoesNotReceivePrivateFlags checks that a request with no
// credentials, authenticated only because anonymous access is enabled, cannot
// read flag values the remote provider marks as not public.
func TestAnonymousCallerDoesNotReceivePrivateFlags(t *testing.T) {
	for _, provider := range []setting.OpenFeatureProviderType{
		setting.OFREPProviderType,
		setting.FeaturesServiceProviderType,
	} {
		t.Run(string(provider), func(t *testing.T) {
			env := newEvalEnv(t, provider, true)

			t.Run("bulk evaluation", func(t *testing.T) {
				before := env.upstream.hits()
				status, body := env.post(t, "/ofrep/v1/evaluate/flags", `{}`)
				require.Greater(t, env.upstream.hits(), before, "bulk evaluation did not reach the remote provider")
				require.Equal(t, http.StatusOK, status, "body: %s", body)
				require.Contains(t, body, publicFlagValue)
				assert.NotContains(t, body, privateFlagValue)
				assert.NotContains(t, body, `"`+privateFlagKey+`"`)
			})

			t.Run("single public flag", func(t *testing.T) {
				before := env.upstream.hits()
				status, body := env.post(t, "/ofrep/v1/evaluate/flags/"+publicFlagKey, `{}`)
				require.Greater(t, env.upstream.hits(), before, "public flag evaluation did not reach the remote provider")
				require.Equal(t, http.StatusOK, status, "body: %s", body)
				assert.Contains(t, body, publicFlagValue)
				assert.NotContains(t, body, privateFlagValue)
			})

			t.Run("single private flag", func(t *testing.T) {
				before := env.upstream.hits()
				status, body := env.post(t, "/ofrep/v1/evaluate/flags/"+privateFlagKey, `{}`)
				require.Greater(t, env.upstream.hits(), before, "private flag evaluation did not reach the remote provider")
				assert.NotEqual(t, http.StatusOK, status, "anonymous caller received a successful evaluation of a private flag: %s", body)
				assert.NotContains(t, body, privateFlagValue)
			})

			t.Run("deprecated namespace path", func(t *testing.T) {
				ns := namespaceFromUserAgent(env.upstream.userAgent())
				require.NotEmpty(t, ns, "anonymous evaluation did not forward the anonymous organization namespace, last User-Agent %q", env.upstream.userAgent())

				target := "/apis/features.grafana.app/v0alpha1/namespaces/" + ns + "/ofrep/v1/evaluate/flags/" + privateFlagKey
				before := env.upstream.hits()
				status, body := env.post(t, target, `{}`)
				require.Greater(t, env.upstream.hits(), before, "deprecated-path evaluation did not reach the remote provider")
				assert.NotEqual(t, http.StatusOK, status, "anonymous caller received a successful evaluation of a private flag: %s", body)
				assert.NotContains(t, body, privateFlagValue)
			})
		})
	}
}

// TestSignedInCallerReceivesPrivateFlags guards the other side of the same
// endpoints: a signed-in caller still receives private evaluations when bulk
// filtering is off.
func TestSignedInCallerReceivesPrivateFlags(t *testing.T) {
	env := newSignedInEvalEnv(t, setting.OFREPProviderType)

	status, body := env.post(t, "/ofrep/v1/evaluate/flags/"+privateFlagKey, `{}`)
	require.Equal(t, http.StatusOK, status, "body: %s", body)
	assert.Contains(t, body, privateFlagValue)

	status, body = env.post(t, "/ofrep/v1/evaluate/flags", `{}`)
	require.Equal(t, http.StatusOK, status, "body: %s", body)
	assert.Contains(t, body, privateFlagValue)
	assert.Contains(t, body, publicFlagValue)
}

// TestCallerWithoutAnonymousAccessDoesNotReceivePrivateFlags checks the filter
// for a request that carries no identity at all.
func TestCallerWithoutAnonymousAccessDoesNotReceivePrivateFlags(t *testing.T) {
	env := newEvalEnv(t, setting.OFREPProviderType, false)

	before := env.upstream.hits()
	status, body := env.post(t, "/ofrep/v1/evaluate/flags/"+privateFlagKey, `{}`)
	require.Greater(t, env.upstream.hits(), before, "private flag evaluation did not reach the remote provider")
	assert.NotEqual(t, http.StatusOK, status, "body: %s", body)
	assert.NotContains(t, body, privateFlagValue)

	status, body = env.post(t, "/ofrep/v1/evaluate/flags", `{}`)
	require.Equal(t, http.StatusOK, status, "body: %s", body)
	assert.Contains(t, body, publicFlagValue)
	assert.NotContains(t, body, privateFlagValue)
}

type evalEnv struct {
	server   *httptest.Server
	client   *http.Client
	upstream *flagUpstream
}

func (e evalEnv) post(t *testing.T, path, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.server.URL+path, bytes.NewBufferString(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(raw)
}

func newEvalEnv(t *testing.T, provider setting.OpenFeatureProviderType, anonymousEnabled bool) evalEnv {
	t.Helper()

	upstream := newFlagUpstream()
	remote := httptest.NewServer(upstream)
	t.Cleanup(remote.Close)

	cfg := anonymousTestCfg(anonymousEnabled)
	authnSvc := newAnonymousAuthn(t, cfg, anonymousEnabled)
	return serveOFREP(t, cfg, authnSvc, provider, remote.URL, upstream)
}

func newSignedInEvalEnv(t *testing.T, provider setting.OpenFeatureProviderType) evalEnv {
	t.Helper()

	upstream := newFlagUpstream()
	remote := httptest.NewServer(upstream)
	t.Cleanup(remote.Close)

	cfg := anonymousTestCfg(false)
	signedIn := &authn.Identity{
		ID:        "1",
		Type:      types.TypeUser,
		OrgID:     1,
		Namespace: "org-1",
	}
	authenticator := &authntest.FakeService{ExpectedIdentity: signedIn}
	return serveOFREP(t, cfg, authenticator, provider, remote.URL, upstream)
}

func serveOFREP(t *testing.T, cfg *setting.Cfg, authenticator authn.Authenticator, provider setting.OpenFeatureProviderType, remoteURL string, upstream *flagUpstream) evalEnv {
	t.Helper()

	remote, err := url.Parse(remoteURL)
	require.NoError(t, err)

	builder, err := ofrep.NewAPIBuilder(provider, remote, true, "", nil)
	require.NoError(t, err)

	rr := routing.ProvideRegister()
	builder.RegisterHTTPRoutes(rr)

	m := web.New()
	m.UseMiddleware(csrf.ProvideCSRFFilter(cfg).Middleware())
	m.UseMiddleware(contexthandler.ProvideService(cfg, authenticator, featuremgmt.WithFeatures()).Middleware)
	rr.Register(m)

	server := httptest.NewServer(m)
	t.Cleanup(server.Close)

	return evalEnv{
		server:   server,
		client:   server.Client(),
		upstream: upstream,
	}
}

func anonymousTestCfg(anonymousEnabled bool) *setting.Cfg {
	cfg := setting.NewCfg()
	cfg.LoginCookieName = "grafana_session"
	cfg.Anonymous.Enabled = anonymousEnabled
	cfg.Anonymous.OrgName = "Main Org."
	cfg.Anonymous.OrgRole = "Viewer"
	return cfg
}

func newAnonymousAuthn(t *testing.T, cfg *setting.Cfg, anonymousEnabled bool) authn.Authenticator {
	t.Helper()

	tracer := tracing.InitializeTracerForTest()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)

	authnSvc := authnimpl.ProvideService(
		cfg,
		tracer,
		&authtest.FakeUserAuthTokenService{},
		&usagestats.NoopUsageStats{},
		prometheus.NewRegistry(),
		&authinfotest.FakeService{},
	)

	// A session cookie client is registered ahead of anonymous access, matching
	// production priority. A request with no cookie must fall through.
	authnSvc.RegisterClient(clients.ProvideSession(
		cfgProvider,
		&authtest.FakeUserAuthTokenService{},
		&authinfotest.FakeService{},
		otel.Tracer("ofrep-anonymous-disclosure-test"),
	))

	orgs := orgtest.NewOrgServiceFake()
	orgs.ExpectedOrg = &org.Org{ID: 1, Name: cfg.Anonymous.OrgName}

	anonimpl.ProvideAnonymousDeviceService(
		&usagestats.NoopUsageStats{},
		authnSvc,
		dbtest.NewFakeDB(),
		cfg,
		orgs,
		&serverlock.ServerLockService{},
		actest.FakeAccessControl{},
		routing.NewRouteRegister(),
		validator.FakeAnonUserLimitValidator{},
	)

	if anonymousEnabled {
		require.True(t, authnSvc.IsClientEnabled(t.Context(), authn.ClientAnonymous))
	} else {
		require.False(t, authnSvc.IsClientEnabled(t.Context(), authn.ClientAnonymous))
	}

	authnSvc.RegisterPostAuthHook(authsync.ProvideOrgSync(nil, orgs, nil, cfg, tracer).SyncOrgRolesHook, 40)
	authnSvc.RegisterPostAuthHook(authsync.ProvideGroupsClaimSync(cfg).SyncGroupsClaimHook, 115)
	authnSvc.RegisterPostAuthHook(authsync.ProvideRBACSync(cfg, actest.FakeService{}, tracer, permreg.ProvidePermissionRegistry()).SyncPermissionsHook, 120)
	authnSvc.RegisterPostAuthHook(authsync.ProvideNamespaceSync(cfg).SyncNamespace, 150)
	authnSvc.RegisterPostAuthHook(authsync.AccessClaimsHook, 160)

	return authnSvc
}

type flagUpstream struct {
	mu     sync.Mutex
	hitN   int
	lastUA string
}

func newFlagUpstream() *flagUpstream {
	return &flagUpstream{}
}

func (u *flagUpstream) hits() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hitN
}

func (u *flagUpstream) userAgent() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.lastUA
}

func (u *flagUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.hitN++
	u.lastUA = r.Header.Get("User-Agent")
	u.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	switch {
	case strings.HasSuffix(r.URL.Path, "/"+publicFlagKey):
		_ = json.NewEncoder(w).Encode(goffmodel.OFREPEvaluateSuccessResponse{
			Key: publicFlagKey, Value: publicFlagValue, Reason: "STATIC",
			Metadata: map[string]any{"public": true},
		})
	case strings.HasSuffix(r.URL.Path, "/"+privateFlagKey):
		_ = json.NewEncoder(w).Encode(goffmodel.OFREPEvaluateSuccessResponse{
			Key: privateFlagKey, Value: privateFlagValue, Reason: "STATIC",
			Metadata: map[string]any{"public": false},
		})
	default:
		_ = json.NewEncoder(w).Encode(goffmodel.OFREPBulkEvaluateSuccessResponse{
			Flags: []goffmodel.OFREPFlagBulkEvaluateSuccessResponse{
				{OFREPEvaluateSuccessResponse: goffmodel.OFREPEvaluateSuccessResponse{
					Key: publicFlagKey, Value: publicFlagValue, Reason: "STATIC",
					Metadata: map[string]any{"public": true},
				}},
				{OFREPEvaluateSuccessResponse: goffmodel.OFREPEvaluateSuccessResponse{
					Key: privateFlagKey, Value: privateFlagValue, Reason: "STATIC",
					Metadata: map[string]any{"public": false},
				}},
			},
		})
	}
}

func namespaceFromUserAgent(ua string) string {
	const marker = " ns/"
	i := strings.LastIndex(ua, marker)
	if i < 0 {
		return ""
	}
	return ua[i+len(marker):]
}

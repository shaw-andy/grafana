package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasourceproxy"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

const (
	silenceProxyPlaceholderUser     = "placeholder-user"
	silenceProxyPlaceholderPassword = "placeholder-password"
	silenceProxyVictimBody          = "outside-silence-resource"
)

// TestExternalAlertmanagerSilenceIDStaysOnAuthorizedResource checks that a signed-in
// user who can read or delete one external silence cannot make the datasource proxy
// send that request, with the datasource credentials, to any other path on the
// datasource host. GET and DELETE are the operations that copy the silence id into
// the upstream path.
func TestExternalAlertmanagerSilenceIDStaysOnAuthorizedResource(t *testing.T) {
	routes := alertmanagerPluginRoutes(t)
	expectedAuth := util.GetBasicAuthHeader(silenceProxyPlaceholderUser, silenceProxyPlaceholderPassword)

	cases := []struct {
		name           string
		method         string
		implementation string
		silencePrefix  string
		relativeID     string
		traverse       bool
	}{
		{
			name:           "prometheus delete",
			method:         http.MethodDelete,
			implementation: "prometheus",
			silencePrefix:  "/api/v2/silence/",
			relativeID:     "../../v1/alerts",
			traverse:       true,
		},
		{
			name:           "prometheus get",
			method:         http.MethodGet,
			implementation: "prometheus",
			silencePrefix:  "/api/v2/silence/",
			relativeID:     "../../v1/alerts",
			traverse:       true,
		},
		{
			name:           "cortex delete",
			method:         http.MethodDelete,
			implementation: "cortex",
			silencePrefix:  "/alertmanager/api/v2/silence/",
			relativeID:     "../../../../api/v1/alerts",
			traverse:       true,
		},
		{
			name:           "cortex get",
			method:         http.MethodGet,
			implementation: "cortex",
			silencePrefix:  "/alertmanager/api/v2/silence/",
			relativeID:     "../../../../api/v1/alerts",
			traverse:       true,
		},
		{
			name:           "mimir delete",
			method:         http.MethodDelete,
			implementation: "mimir",
			silencePrefix:  "/alertmanager/api/v2/silence/",
			relativeID:     "../../../../api/v1/alerts",
			traverse:       true,
		},
		{
			name:           "prometheus delete ordinary id",
			method:         http.MethodDelete,
			implementation: "prometheus",
			silencePrefix:  "/api/v2/silence/",
		},
		{
			name:           "prometheus get ordinary id",
			method:         http.MethodGet,
			implementation: "prometheus",
			silencePrefix:  "/api/v2/silence/",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []upstreamCapture

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, upstreamCapture{
					method: r.Method,
					uri:    r.RequestURI,
					path:   r.URL.Path,
					auth:   r.Header.Get("Authorization"),
				})
				mu.Unlock()

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if requestConfinedToSilence(r.URL.Path, tc.silencePrefix) && requestConfinedToSilence(r.RequestURI, tc.silencePrefix) {
					_, _ = w.Write([]byte(`{"id":"ordinary-silence"}`))
					return
				}
				_, _ = fmt.Fprintf(w, `{"id":%q}`, silenceProxyVictimBody)
			}))
			t.Cleanup(upstream.Close)

			const dsUID = "amdsuid001"
			const orgID int64 = 1
			signedIn := silenceProxyCaller(orgID)
			require.False(t, signedIn.HasRole(org.RoleAdmin))
			require.True(t, accesscontrol.EvalPermission(accesscontrol.ActionAlertingInstancesExternalRead, datasources.ScopeAll).Evaluate(signedIn.GetPermissions()))
			require.True(t, accesscontrol.EvalPermission(accesscontrol.ActionAlertingInstancesExternalWrite, datasources.ScopeAll).Evaluate(signedIn.GetPermissions()))
			require.False(t, accesscontrol.EvalPermission(accesscontrol.ActionAlertingNotificationsExternalWrite, datasources.ScopeAll).Evaluate(signedIn.GetPermissions()))

			ds := &datasources.DataSource{
				UID:           dsUID,
				OrgID:         orgID,
				Name:          "external-alertmanager",
				Type:          datasources.DS_ALERTMANAGER,
				URL:           upstream.URL,
				BasicAuth:     true,
				BasicAuthUser: silenceProxyPlaceholderUser,
				JsonData:      simplejson.NewFromAny(map[string]any{"implementation": tc.implementation}),
			}
			cache := fakeCacheService{datasource: ds}
			proxySvc := datasourceproxy.ProvideService(
				cache,
				&validations.OSSDataSourceRequestValidator{},
				pluginstore.NewFakePluginStore(pluginstore.Plugin{JSONData: routes}),
				setting.NewCfg(),
				httpclient.NewProvider(),
				&oauthtoken.Service{},
				stubSilenceProxyDSService{FakeDataSourceService: &dsfakes.FakeDataSourceService{}},
				tracing.InitializeTracerForTest(),
				nil,
				featuremgmt.WithFeatures(),
			)
			handler := NewForkingAM(cache, NewLotexAM(&AlertingProxy{DataProxy: proxySvc}, log.NewNopLogger()), nil)

			wireID := "ordinarysilence"
			if tc.traverse {
				// Two encodings: the HTTP server and the router each decode once,
				// leaving a segment that still contains encoded separators.
				wireID = percentEncodeAll(percentEncodeAll(tc.relativeID))
			}
			req := readGrafanaRequest(t, tc.method, fmt.Sprintf("/api/alertmanager/%s/api/v2/silence/%s", dsUID, wireID))
			params := matchSilenceRoute(t, req)
			require.Equal(t, dsUID, params[":DatasourceUID"])
			require.NotEmpty(t, params[":SilenceId"])
			req = web.SetURLParams(req, params)
			req = req.WithContext(identity.WithRequester(req.Context(), signedIn))

			ctx := &contextmodel.ReqContext{
				Context:      &web.Context{Req: req},
				SignedInUser: signedIn,
				IsSignedIn:   true,
			}

			var res responseStatus
			switch tc.method {
			case http.MethodDelete:
				res = handler.RouteDeleteSilence(ctx)
			case http.MethodGet:
				res = handler.RouteGetSilence(ctx)
			default:
				t.Fatalf("unsupported method %s", tc.method)
			}

			mu.Lock()
			captured := append([]upstreamCapture(nil), seen...)
			mu.Unlock()

			for _, got := range captured {
				confined := requestConfinedToSilence(got.uri, tc.silencePrefix) && requestConfinedToSilence(got.path, tc.silencePrefix)
				if !confined {
					require.Equal(t, expectedAuth, got.auth)
					t.Fatalf("datasource proxy sent %s %s (path %s) outside %s for silence id %q; caller status %d body %s",
						got.method, got.uri, got.path, tc.silencePrefix, params[":SilenceId"], res.Status(), res.Body())
				}
				require.Equal(t, expectedAuth, got.auth)
			}

			if tc.traverse {
				require.NotContains(t, string(res.Body()), silenceProxyVictimBody)
				return
			}

			require.Less(t, res.Status(), 400, "ordinary silence id should be proxied, body %s", res.Body())
			require.NotEmpty(t, captured)
		})
	}
}

type responseStatus interface {
	Status() int
	Body() []byte
}

type upstreamCapture struct {
	method string
	uri    string
	path   string
	auth   string
}

type stubSilenceProxyDSService struct {
	*dsfakes.FakeDataSourceService
}

func (s stubSilenceProxyDSService) DecryptedBasicAuthPassword(context.Context, *datasources.DataSource) (string, error) {
	return silenceProxyPlaceholderPassword, nil
}

func (s stubSilenceProxyDSService) DecryptedPassword(context.Context, *datasources.DataSource) (string, error) {
	return silenceProxyPlaceholderPassword, nil
}

func silenceProxyCaller(orgID int64) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  7,
		OrgID:   orgID,
		OrgRole: org.RoleEditor,
		Login:   "silence-writer",
		Permissions: map[int64]map[string][]string{
			orgID: {
				accesscontrol.ActionAlertingInstancesExternalRead:  {datasources.ScopeAll},
				accesscontrol.ActionAlertingInstancesExternalWrite: {datasources.ScopeAll},
			},
		},
	}
}

func alertmanagerPluginRoutes(t *testing.T) plugins.JSONData {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	pluginPath := filepath.Join(filepath.Dir(file), "../../../../public/app/plugins/datasource/alertmanager/plugin.json")
	raw, err := os.ReadFile(pluginPath)
	require.NoError(t, err)
	var data plugins.JSONData
	require.NoError(t, json.Unmarshal(raw, &data))
	require.NotEmpty(t, data.Routes)
	require.Equal(t, "alertmanager", data.ID)
	return data
}

func readGrafanaRequest(t *testing.T, method, urlPath string) *http.Request {
	t.Helper()
	raw := method + " " + urlPath + " HTTP/1.1\r\nHost: grafana.example\r\n\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	require.NoError(t, err)
	return req
}

func matchSilenceRoute(t *testing.T, req *http.Request) map[string]string {
	t.Helper()
	tree := web.NewTree()
	tree.Add("/api/alertmanager/:DatasourceUID/api/v2/silence/:SilenceId", nil)
	_, params, ok := tree.Match(req.URL.EscapedPath())
	require.True(t, ok, "route did not match %s", req.URL.EscapedPath())
	return params
}

func percentEncodeAll(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

// requestConfinedToSilence reports whether one percent-decode and a lexical
// clean of an upstream request target stays on a single silence id segment.
func requestConfinedToSilence(requestTarget, silencePrefix string) bool {
	target := requestTarget
	if i := strings.Index(target, "?"); i >= 0 {
		target = target[:i]
	}
	decoded, err := url.PathUnescape(target)
	if err != nil {
		return false
	}
	cleaned := path.Clean(decoded)
	prefix := strings.TrimSuffix(silencePrefix, "/")
	if cleaned != prefix && !strings.HasPrefix(cleaned, prefix+"/") {
		return false
	}
	rest := strings.TrimPrefix(cleaned, prefix+"/")
	if rest == "" || rest == cleaned || strings.Contains(rest, "/") {
		return false
	}
	return rest != "." && rest != ".."
}

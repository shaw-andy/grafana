package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/httpclient/httpclientprovider"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasourceproxy"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/secrets"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// hostileBodyBytes is large enough that retaining it is the unbounded-buffer
// failure mode, and larger than a few-megabyte cap plus a local socket buffer.
// maxRetainedUpstreamBytes is the most of that body the proxy may accept.
// It is not the cap a fix must use.
const (
	hostileBodyBytes         = 32 << 20
	maxRetainedUpstreamBytes = 8 << 20
	upstreamHandlerTimeout   = 20 * time.Second
)

func TestExternalAlertingProxyRejectsUnboundedUpstreamBody(t *testing.T) {
	// Default dataproxy.response_limit is 0, which disables the HTTP client cap.
	// Pin the test to that shipped default so a non-zero environment does not hide the bug.
	t.Setenv("GF_DATAPROXY_RESPONSE_LIMIT", "")

	h := newAlertingProxyHarness(t)

	t.Run("small ruler rules body is proxied", func(t *testing.T) {
		h.useDatasource(datasources.DS_PROMETHEUS)
		status, respBody, accepted := h.call(t, upstreamSpec{
			contentType: "application/yaml",
			body:        []byte("{}\n"),
		}, func(ctx *contextmodel.ReqContext) response.Response {
			return h.ruler.RouteGetRulesConfig(ctx)
		})
		require.Equal(t, http.StatusOK, status, "body: %s", respBody)
		require.Equal(t, int64(len("{}\n")), accepted)
	})

	t.Run("small alertmanager alerts body is proxied", func(t *testing.T) {
		h.useDatasource(datasources.DS_ALERTMANAGER)
		status, respBody, accepted := h.call(t, upstreamSpec{
			contentType: "application/json",
			body:        []byte("[]"),
		}, func(ctx *contextmodel.ReqContext) response.Response {
			return h.am.RouteGetAMAlerts(ctx)
		})
		require.Equal(t, http.StatusOK, status, "body: %s", respBody)
		require.Equal(t, int64(len("[]")), accepted)
	})

	t.Run("small prometheus rules body is proxied", func(t *testing.T) {
		h.useDatasource(datasources.DS_PROMETHEUS)
		body := []byte(`{"status":"success","data":{"groups":[]}}`)
		status, respBody, accepted := h.call(t, upstreamSpec{
			contentType: "application/json",
			body:        body,
		}, func(ctx *contextmodel.ReqContext) response.Response {
			return h.prom.RouteGetRuleStatuses(ctx)
		})
		require.Equal(t, http.StatusOK, status, "body: %s", respBody)
		require.Equal(t, int64(len(body)), accepted)
	})

	cases := []struct {
		name        string
		dsType      string
		contentType string
		call        func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response
	}{
		{
			name:        "ruler rules yaml",
			dsType:      datasources.DS_PROMETHEUS,
			contentType: "application/yaml",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.ruler.RouteGetRulesConfig(ctx)
			},
		},
		{
			name:        "ruler namespace yaml",
			dsType:      datasources.DS_PROMETHEUS,
			contentType: "application/yaml",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.ruler.RouteGetNamespaceRulesConfig(ctx, "ns")
			},
		},
		{
			name:        "ruler group yaml",
			dsType:      datasources.DS_LOKI,
			contentType: "application/yaml",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.ruler.RouteGetRulegGroupConfig(ctx, "ns", "group")
			},
		},
		{
			name:        "prometheus rule statuses json",
			dsType:      datasources.DS_PROMETHEUS,
			contentType: "application/json",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.prom.RouteGetRuleStatuses(ctx)
			},
		},
		{
			name:        "prometheus alert statuses json",
			dsType:      datasources.DS_PROMETHEUS,
			contentType: "application/json",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.prom.RouteGetAlertStatuses(ctx)
			},
		},
		{
			name:        "alertmanager config yaml",
			dsType:      datasources.DS_ALERTMANAGER,
			contentType: "application/yaml",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.am.RouteGetAlertingConfig(ctx)
			},
		},
		{
			name:        "alertmanager alerts json",
			dsType:      datasources.DS_ALERTMANAGER,
			contentType: "application/json",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.am.RouteGetAMAlerts(ctx)
			},
		},
		{
			name:        "alertmanager groups json",
			dsType:      datasources.DS_ALERTMANAGER,
			contentType: "application/json",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.am.RouteGetAMAlertGroups(ctx)
			},
		},
		{
			name:        "alertmanager status json",
			dsType:      datasources.DS_ALERTMANAGER,
			contentType: "application/json",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.am.RouteGetAMStatus(ctx)
			},
		},
		{
			name:        "alertmanager silences json",
			dsType:      datasources.DS_ALERTMANAGER,
			contentType: "application/json",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.am.RouteGetSilences(ctx)
			},
		},
		{
			name:        "alertmanager silence json",
			dsType:      datasources.DS_ALERTMANAGER,
			contentType: "application/json",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.am.RouteGetSilence(ctx, "silence-id")
			},
		},
		{
			name:        "alertmanager delete config message",
			dsType:      datasources.DS_ALERTMANAGER,
			contentType: "text/plain",
			call: func(h *alertingProxyHarness, ctx *contextmodel.ReqContext) response.Response {
				return h.am.RouteDeleteAlertingConfig(ctx)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.useDatasource(tc.dsType)
			status, respBody, accepted := h.call(t, upstreamSpec{
				contentType: tc.contentType,
				bodyLen:     hostileBodyBytes,
			}, func(ctx *contextmodel.ReqContext) response.Response {
				return tc.call(h, ctx)
			})
			require.Lessf(t, accepted, int64(maxRetainedUpstreamBytes),
				"status %d: alerting proxy accepted %d of %d upstream bytes",
				status, accepted, hostileBodyBytes)
			require.Lessf(t, len(respBody), maxRetainedUpstreamBytes,
				"status %d: caller received %d bytes from a %d byte upstream body",
				status, len(respBody), hostileBodyBytes)
			require.NotEqualf(t, http.StatusOK, status,
				"upstream body of %d bytes was served to the caller (%d bytes accepted)",
				hostileBodyBytes, accepted)
		})
	}
}

// Ruler writes are rejected by the datasource proxy before an upstream body is
// copied when the Prometheus and Loki plugins publish no allow-listed route.
// Those handlers still call withReq, but they are not part of this upstream-body
// test: RoutePostNameRulesConfig, RouteDeleteNamespaceRulesConfig, and
// RouteDeleteRuleGroupConfig.
// Alertmanager POST handlers that use the same extractors
// (RoutePostSilence, RoutePostAlertingConfig, RoutePostAMAlerts, RouteDeleteSilence)
// share RouteGet* / RouteDeleteAlertingConfig coverage above.

func TestViewerCanCallExternalAlertingReads(t *testing.T) {
	viewer := &user.SignedInUser{
		UserID:      1,
		OrgID:       1,
		OrgRole:     identity.RoleViewer,
		Permissions: map[int64]map[string][]string{1: viewerAlertingPermissions()},
	}
	api := &API{AccessControl: acimpl.ProvideAccessControlTest()}

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/ruler/{DatasourceUID}/api/v1/rules"},
		{http.MethodGet, "/api/ruler/{DatasourceUID}/api/v1/rules/{Namespace}"},
		{http.MethodGet, "/api/ruler/{DatasourceUID}/api/v1/rules/{Namespace}/{Groupname}"},
		{http.MethodGet, "/api/prometheus/{DatasourceUID}/api/v1/rules"},
		{http.MethodGet, "/api/prometheus/{DatasourceUID}/api/v1/alerts"},
		{http.MethodGet, "/api/alertmanager/{DatasourceUID}/config/api/v1/alerts"},
		{http.MethodGet, "/api/alertmanager/{DatasourceUID}/api/v2/alerts"},
		{http.MethodGet, "/api/alertmanager/{DatasourceUID}/api/v2/alerts/groups"},
		{http.MethodGet, "/api/alertmanager/{DatasourceUID}/api/v2/status"},
		{http.MethodGet, "/api/alertmanager/{DatasourceUID}/api/v2/silences"},
		{http.MethodGet, "/api/alertmanager/{DatasourceUID}/api/v2/silence/{SilenceId}"},
	}

	for _, route := range routes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			req := httptest.NewRequest(route.method, "/api/ruler/promds/api/v1/rules", nil)
			req = web.SetURLParams(req, map[string]string{
				":DatasourceUID": "promds",
				":Namespace":     "ns",
				":Groupname":     "group",
				":SilenceId":     "silence-id",
			})
			recorder := httptest.NewRecorder()
			ctx := &contextmodel.ReqContext{
				Context: &web.Context{
					Req:  req,
					Resp: web.NewResponseWriter(route.method, recorder),
				},
				SignedInUser: viewer,
				Logger:       log.NewNopLogger(),
			}

			handler, ok := api.authorize(route.method, route.path).(func(*contextmodel.ReqContext))
			require.True(t, ok)
			handler(ctx)

			require.NotEqual(t, http.StatusForbidden, recorder.Code, "body: %s", recorder.Body.String())
		})
	}
}

func viewerAlertingPermissions() map[string][]string {
	perms := map[string][]string{}
	for _, reg := range ngaccesscontrol.FixedRoleRegistrations() {
		if _, ok := accesscontrol.BuiltInRolesWithParents(reg.Grants)[string(org.RoleViewer)]; !ok {
			continue
		}
		for _, p := range reg.Role.Permissions {
			perms[p.Action] = append(perms[p.Action], p.Scope)
		}
	}
	return perms
}

func externalAlertingProxyPermissions() map[string][]string {
	perms := viewerAlertingPermissions()
	for _, action := range []string{
		accesscontrol.ActionAlertingNotificationsExternalWrite,
		accesscontrol.ActionAlertingInstancesExternalWrite,
		accesscontrol.ActionAlertingRuleExternalWrite,
	} {
		perms[action] = append(perms[action], datasources.ScopeAll)
	}
	return perms
}

type upstreamSpec struct {
	contentType string
	body        []byte
	bodyLen     int
}

type alertingProxyHarness struct {
	ds    *datasources.DataSource
	ruler *LotexRuler
	am    *LotexAM
	prom  *LotexProm
	user  *user.SignedInUser
}

func newAlertingProxyHarness(t *testing.T) *alertingProxyHarness {
	t.Helper()

	cfg := setting.NewCfg()
	// Match conf/defaults.ini [dataproxy] so the client provider does not
	// install a zero timeout while ResponseLimit stays unlimited.
	cfg.DataProxyTimeout = 30
	cfg.DataProxyDialTimeout = 10
	cfg.DataProxyKeepAlive = 30
	cfg.DataProxyTLSHandshakeTimeout = 10
	cfg.DataProxyExpectContinueTimeout = 1
	cfg.DataProxyMaxIdleConns = 100
	cfg.DataProxyIdleConnTimeout = 90
	cfg.ResponseLimit = 0

	amPlugin := plugins.JSONData{ID: datasources.DS_ALERTMANAGER}
	pluginPath := filepath.Join(grafanaRoot(t), "public/app/plugins/datasource/alertmanager/plugin.json")
	raw, err := os.ReadFile(pluginPath)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &amPlugin))

	pluginStore := &pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{
		{JSONData: plugins.JSONData{ID: datasources.DS_PROMETHEUS}},
		{JSONData: plugins.JSONData{ID: datasources.DS_LOKI}},
		{JSONData: plugins.JSONData{ID: datasources.DS_AMAZON_PROMETHEUS}},
		{JSONData: plugins.JSONData{ID: datasources.DS_AZURE_PROMETHEUS}},
		{JSONData: amPlugin},
	}}

	ds := &datasources.DataSource{
		ID:       1,
		UID:      "promds",
		Name:     "promds",
		OrgID:    1,
		Type:     datasources.DS_PROMETHEUS,
		URL:      "http://127.0.0.1",
		JsonData: simplejson.New(),
		Updated:  time.Now(),
	}

	provider := httpclientprovider.New(cfg, validations.ProvideURLValidator(), tracing.NewNoopTracerService())
	proxySvc := datasourceproxy.ProvideService(
		fakeCacheService{datasource: ds},
		&validations.OSSDataSourceRequestValidator{},
		pluginStore,
		cfg,
		provider,
		nil,
		&dsfakes.FakeDataSourceService{},
		tracing.NewNoopTracerService(),
		secrets.Service(nil),
		featuremgmt.WithFeatures(),
	)
	alertingProxy := &AlertingProxy{DataProxy: proxySvc}
	logger := log.NewNopLogger()

	return &alertingProxyHarness{
		ds:    ds,
		ruler: NewLotexRuler(alertingProxy, logger),
		am:    NewLotexAM(alertingProxy, logger),
		prom:  NewLotexProm(alertingProxy, logger),
		user: &user.SignedInUser{
			UserID:  1,
			OrgID:   1,
			OrgRole: identity.RoleViewer,
			Permissions: map[int64]map[string][]string{
				// Viewer read permissions, plus the external write actions used by
				// mutating extractors. Plugin routes check the action and skip the
				// org role when an action is set, so a Viewer holding the write
				// action reaches the same body buffer.
				1: externalAlertingProxyPermissions(),
			},
		},
	}
}

func (h *alertingProxyHarness) useDatasource(dsType string) {
	h.ds.Type = dsType
	h.ds.JsonData = simplejson.New()
}

func (h *alertingProxyHarness) call(t *testing.T, spec upstreamSpec, fn func(*contextmodel.ReqContext) response.Response) (int, []byte, int64) {
	t.Helper()

	acceptedCh := make(chan int64, 1)
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		w.Header().Set("Content-Type", spec.contentType)
		var accepted int64
		defer func() { acceptedCh <- accepted }()

		payloadLen := spec.bodyLen
		if spec.body != nil {
			payloadLen = len(spec.body)
		}
		w.Header().Set("Content-Length", itoa(payloadLen))
		w.WriteHeader(http.StatusOK)

		if spec.body != nil {
			n, _ := w.Write(spec.body)
			accepted = int64(n)
			return
		}

		chunk := make([]byte, 32*1024)
		for i := range chunk {
			chunk[i] = 'a'
		}
		remaining := spec.bodyLen
		for remaining > 0 {
			n := len(chunk)
			if remaining < n {
				n = remaining
			}
			nw, err := w.Write(chunk[:n])
			accepted += int64(nw)
			remaining -= nw
			if err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	h.ds.URL = srv.URL

	ctx, cancel := context.WithTimeout(context.Background(), upstreamHandlerTimeout)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "http://localhost/api/ruler/"+h.ds.UID+"/api/v1/rules", nil)
	req = req.WithContext(identity.WithRequester(ctx, h.user))
	req = web.SetURLParams(req, map[string]string{":DatasourceUID": h.ds.UID})
	rc := &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: h.user,
		Logger:       log.NewNopLogger(),
	}

	resp := fn(rc)
	require.NotNil(t, resp)

	var accepted int64
	select {
	case accepted = <-acceptedCh:
	case <-time.After(upstreamHandlerTimeout):
		select {
		case <-started:
			t.Fatal("upstream handler started but did not finish")
		default:
			accepted = 0
		}
	}
	return resp.Status(), resp.Body(), accepted
}

func grafanaRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

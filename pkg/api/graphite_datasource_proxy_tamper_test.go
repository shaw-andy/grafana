package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db/dbtest"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasourceproxy"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/datasources/guardian"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

// placeholderBasicAuthUser and placeholderBasicAuthSecret are stand-ins for
// the basic-auth username and password an administrator saved on the Graphite
// datasource. They are not real credentials.
const (
	placeholderBasicAuthUser   = "placeholder-basic-auth-user"
	placeholderBasicAuthSecret = "placeholder-basic-auth-secret"
	graphiteDatasourceUID      = "graphiteuid"
	seedDashboardName          = "ops"
	seedDashboardState         = `{"graphs":[["servers.cpu"]]}`
	seedTemplateName           = "tmpl"
	seedTemplateState          = `{"graphs":[["servers.mem"]]}`
)

// TestViewerCannotTamperWithGraphiteThroughDatasourceProxy checks that a signed-in
// Viewer, who is allowed to query datasources on an open-source instance, cannot
// create Graphite events or save, create, or delete Graphite dashboards and
// templates by calling the datasource proxy. The stand-in applies the Graphite
// webapp's default event and dashboard behavior (authentication not required for
// those writes). The proxy must refuse before that stand-in records a change.
func TestViewerCannotTamperWithGraphiteThroughDatasourceProxy(t *testing.T) {
	store := newGraphiteWebStandIn(util.GetBasicAuthHeader(placeholderBasicAuthUser, placeholderBasicAuthSecret))
	backend := httptest.NewServer(store)
	t.Cleanup(backend.Close)

	viewer := ossViewer()
	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	queryGate := accesscontrol.EvalPermission(datasources.ActionQuery)
	allowed, err := ac.Evaluate(context.Background(), viewer, queryGate)
	require.NoError(t, err)
	require.True(t, allowed, "open-source Viewer is granted datasources:query, which is the proxy route check")

	writeGate := accesscontrol.EvalPermission(datasources.ActionWrite, datasources.ScopeAll)
	canWriteDatasource, err := ac.Evaluate(context.Background(), viewer, writeGate)
	require.NoError(t, err)
	require.False(t, canWriteDatasource, "Viewer is not granted datasource write")

	proxy := newGraphiteProxy(t, backend.URL, viewer)
	attacks := []struct {
		name   string
		method string
		path   string
		body   string
		form   bool
	}{
		{
			name:   "create event",
			method: http.MethodPost,
			path:   "events/",
			body:   `{"what":"viewer-created event","tags":["deploy"],"data":"tampered annotation"}`,
		},
		{
			name:   "save dashboard",
			method: http.MethodPost,
			path:   "dashboard/save/" + seedDashboardName,
			body:   url.Values{"state": {`{"graphs":[["tampered"]]}`}}.Encode(),
			form:   true,
		},
		{
			name:   "delete dashboard with POST",
			method: http.MethodPost,
			path:   "dashboard/delete/" + seedDashboardName,
		},
		{
			name:   "delete dashboard with GET",
			method: http.MethodGet,
			path:   "dashboard/delete/" + seedDashboardName,
		},
		{
			name:   "create temporary dashboard",
			method: http.MethodPost,
			path:   "dashboard/create-temporary",
			body:   url.Values{"state": {`{"graphs":[["temporary"]]}`}}.Encode(),
			form:   true,
		},
		{
			name:   "save dashboard template",
			method: http.MethodPost,
			path:   "dashboard/save_template/" + seedTemplateName + "/prod",
			body:   url.Values{"state": {`{"graphs":[["tampered-template"]]}`}}.Encode(),
			form:   true,
		},
		{
			name:   "delete dashboard template with POST",
			method: http.MethodPost,
			path:   "dashboard/delete_template/" + seedTemplateName,
		},
		{
			name:   "delete dashboard template with GET",
			method: http.MethodGet,
			path:   "dashboard/delete_template/" + seedTemplateName,
		},
	}

	for _, attack := range attacks {
		t.Run(attack.name, func(t *testing.T) {
			store.reset()
			status, respBody := callGraphiteProxy(t, proxy, viewer, attack.method, attack.path, attack.body, attack.form)
			mutations := store.mutations()
			require.Emptyf(t, mutations,
				"Viewer %s %s must not be forwarded to Graphite (proxy status %d, body %s, requests %v); forwarded calls used the datasource basic-auth header: %v",
				attack.method, attack.path, status, respBody, store.requests(), store.usedStoredBasicAuth())
			require.Empty(t, store.events(), "Graphite events must stay empty")
			require.Equal(t, seedDashboardState, store.dashboard(seedDashboardName), "saved Graphite dashboard must be unchanged")
			require.Equal(t, seedTemplateState, store.template(seedTemplateName), "saved Graphite template must be unchanged")
			require.Empty(t, store.temporaryDashboards(), "Graphite must not gain a temporary dashboard")
		})
	}
}

func ossViewer() *user.SignedInUser {
	// Matches HTTPServer.declareFixedRoles: open-source licensing never enables
	// dspermissions.enforcement, and viewers_can_edit defaults to false.
	enforced := (&licensing.OSSLicensingService{}).FeatureEnabled("dspermissions.enforcement")
	perms := map[string][]string{}
	for _, reg := range FixedRoleRegistrations(false, enforced) {
		grantedToViewer := false
		for _, grant := range reg.Grants {
			if grant == string(org.RoleViewer) {
				grantedToViewer = true
				break
			}
		}
		if !grantedToViewer {
			continue
		}
		for _, perm := range reg.Role.Permissions {
			perms[perm.Action] = append(perms[perm.Action], perm.Scope)
		}
	}
	const orgID int64 = 1
	return &user.SignedInUser{
		UserID:  7,
		OrgID:   orgID,
		OrgRole: org.RoleViewer,
		Login:   "viewer",
		Permissions: map[int64]map[string][]string{
			orgID: perms,
		},
	}
}

func newGraphiteProxy(t *testing.T, graphiteURL string, viewer *user.SignedInUser) *datasourceproxy.DataSourceProxyService {
	t.Helper()

	pluginJSON, err := os.Open("../../public/app/plugins/datasource/graphite/plugin.json")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pluginJSON.Close() })
	meta, err := plugins.ReadPluginJSON(pluginJSON)
	require.NoError(t, err)
	require.Empty(t, meta.Routes, "shipped Graphite plugin declares no proxy routes")
	require.Equal(t, datasources.DS_GRAPHITE, meta.ID)

	features := featuremgmt.WithFeatures()
	cfg := setting.NewCfg()
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	secretsStore := secretskvs.NewSQLSecretsKVStore(dbtest.NewFakeDB(), secretsService, log.NewNopLogger())
	ds := graphiteDatasource(t, graphiteURL, secretsService)
	dsService := newDatasourceService(t, cfg, features, secretsService, secretsStore)

	pluginStore := &pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{{
		JSONData: meta,
	}}}

	return datasourceproxy.ProvideService(
		ossDatasourceCache{ds: ds},
		validations.ProvideValidator(),
		pluginStore,
		cfg,
		httpclient.NewProvider(),
		&oauthtoken.Service{},
		dsService,
		tracing.InitializeTracerForTest(),
		secretsService,
		features,
	)
}

func graphiteDatasource(t *testing.T, graphiteURL string, secretsService *secretsmng.SecretsService) *datasources.DataSource {
	t.Helper()
	secure, err := secretsService.EncryptJsonData(context.Background(), map[string]string{
		"basicAuthPassword": placeholderBasicAuthSecret,
	}, secrets.WithoutScope())
	require.NoError(t, err)
	return &datasources.DataSource{
		ID:             4,
		OrgID:          1,
		UID:            graphiteDatasourceUID,
		Name:           "graphite",
		Type:           datasources.DS_GRAPHITE,
		Access:         datasources.DS_ACCESS_PROXY,
		URL:            graphiteURL,
		BasicAuth:      true,
		BasicAuthUser:  placeholderBasicAuthUser,
		JsonData:       simplejson.New(),
		SecureJsonData: secure,
		ReadOnly:       false,
	}
}

func newDatasourceService(t *testing.T, cfg *setting.Cfg, features featuremgmt.FeatureToggles, secretsService *secretsmng.SecretsService, secretsStore secretskvs.SecretsKVStore) *datasourceservice.Service {
	t.Helper()
	dsService, err := datasourceservice.ProvideService(
		nil,
		secretsService,
		secretsStore,
		cfg,
		features,
		acimpl.ProvideAccessControl(features),
		&actest.FakePermissionsService{},
		quotatest.New(false, nil),
		&pluginstore.FakePluginStore{},
		&pluginfakes.FakePluginClient{},
		plugincontext.ProvideBaseService(cfg, pluginconfig.NewFakePluginRequestConfigProvider()),
		datasourceservice.ProvideDataSourceRetriever(nil, features),
	)
	require.NoError(t, err)
	return dsService
}

func callGraphiteProxy(t *testing.T, proxy *datasourceproxy.DataSourceProxyService, viewer *user.SignedInUser, method, proxyPath, body string, form bool) (int, string) {
	t.Helper()
	target := "/api/datasources/proxy/uid/" + graphiteDatasourceUID + "/" + proxyPath
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	req.RemoteAddr = "192.0.2.10:4242"
	if form {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req = req.WithContext(identity.WithRequester(req.Context(), viewer))
	// The registered route captures :uid the same way. The proxy reads it back from the request.
	req = web.SetURLParams(req, map[string]string{":uid": graphiteDatasourceUID})
	recorder := httptest.NewRecorder()
	reqCtx := &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(method, recorder),
		},
		SignedInUser: viewer,
		IsSignedIn:   true,
		Logger:       log.NewNopLogger(),
	}
	proxy.ProxyDatasourceRequestWithUID(reqCtx, "")
	return recorder.Code, recorder.Body.String()
}

// ossDatasourceCache applies the open-source datasource guardian before returning
// the configured Graphite datasource.
type ossDatasourceCache struct {
	ds *datasources.DataSource
}

func (c ossDatasourceCache) GetDatasource(ctx context.Context, datasourceID int64, user identity.Requester, skipCache bool) (*datasources.DataSource, error) {
	if err := c.allowQuery(user); err != nil {
		return nil, err
	}
	if c.ds == nil || c.ds.ID != datasourceID {
		return nil, datasources.ErrDataSourceNotFound
	}
	return c.ds, nil
}

func (c ossDatasourceCache) GetDatasourceByUID(ctx context.Context, datasourceUID string, user identity.Requester, skipCache bool) (*datasources.DataSource, error) {
	if err := c.allowQuery(user); err != nil {
		return nil, err
	}
	if c.ds == nil || c.ds.UID != datasourceUID {
		return nil, datasources.ErrDataSourceNotFound
	}
	return c.ds, nil
}

func (c ossDatasourceCache) allowQuery(user identity.Requester) error {
	guardian := guardian.ProvideGuardian().New(user.GetOrgID(), user, *c.ds)
	ok, err := guardian.CanQuery(c.ds.ID)
	if err != nil {
		return err
	}
	if !ok {
		return datasources.ErrDataSourceAccessDenied
	}
	return nil
}

// graphiteWebStandIn follows graphite-web 1.1.10's default event and dashboard
// handlers: POST /events/ stores an event, and dashboard save, create-temporary,
// and delete persist when DASHBOARD_REQUIRE_AUTHENTICATION is false. Delete
// handlers do not check the HTTP method.
type graphiteWebStandIn struct {
	mu                 sync.Mutex
	expectedAuth       string
	eventsStored       []storedEvent
	dashboards         map[string]string
	templates          map[string]string
	mutationLog        []graphiteMutation
	requestLog         []string
	sawStoredBasicAuth bool
	nextEventID        int
}

type storedEvent struct {
	What string
	Tags string
	Data string
}

type graphiteMutation struct {
	Method string
	Path   string
	AuthOK bool
}

func newGraphiteWebStandIn(expectedAuth string) *graphiteWebStandIn {
	g := &graphiteWebStandIn{expectedAuth: expectedAuth, nextEventID: 1}
	g.reset()
	return g
}

func (g *graphiteWebStandIn) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.eventsStored = nil
	g.dashboards = map[string]string{seedDashboardName: seedDashboardState}
	g.templates = map[string]string{seedTemplateName: seedTemplateState}
	g.mutationLog = nil
	g.requestLog = nil
	g.sawStoredBasicAuth = false
	g.nextEventID = 1
}

func (g *graphiteWebStandIn) mutations() []graphiteMutation {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]graphiteMutation, len(g.mutationLog))
	copy(out, g.mutationLog)
	return out
}

func (g *graphiteWebStandIn) events() []storedEvent {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]storedEvent, len(g.eventsStored))
	copy(out, g.eventsStored)
	return out
}

func (g *graphiteWebStandIn) dashboard(name string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.dashboards[name]
}

func (g *graphiteWebStandIn) template(name string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.templates[name]
}

func (g *graphiteWebStandIn) temporaryDashboards() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var names []string
	for name := range g.dashboards {
		if strings.HasPrefix(name, "temporary-") {
			names = append(names, name)
		}
	}
	return names
}

func (g *graphiteWebStandIn) requests() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, len(g.requestLog))
	copy(out, g.requestLog)
	return out
}

func (g *graphiteWebStandIn) usedStoredBasicAuth() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sawStoredBasicAuth
}

func (g *graphiteWebStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authOK := r.Header.Get("Authorization") == g.expectedAuth && g.expectedAuth != ""
	path := r.URL.Path
	g.mu.Lock()
	g.requestLog = append(g.requestLog, r.Method+" "+path)
	g.mu.Unlock()

	switch {
	case path == "/events" || path == "/events/":
		if r.Method == http.MethodGet {
			g.writeEvents(w)
			return
		}
		g.note(r, authOK)
		g.postEvent(w, r)
	case path == "/dashboard/save/"+seedDashboardName:
		g.note(r, authOK)
		g.saveDashboard(w, r, seedDashboardName)
	case path == "/dashboard/delete/"+seedDashboardName:
		g.note(r, authOK)
		g.deleteDashboard(w, seedDashboardName)
	case path == "/dashboard/create-temporary" || path == "/dashboard/create-temporary/":
		g.note(r, authOK)
		g.createTemporary(w, r)
	case strings.HasPrefix(path, "/dashboard/save_template/"):
		g.note(r, authOK)
		g.saveTemplate(w, r, path)
	case path == "/dashboard/delete_template/"+seedTemplateName:
		g.note(r, authOK)
		g.deleteTemplate(w, seedTemplateName)
	default:
		http.NotFound(w, r)
	}
}

func (g *graphiteWebStandIn) note(r *http.Request, authOK bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if authOK {
		g.sawStoredBasicAuth = true
	}
	g.mutationLog = append(g.mutationLog, graphiteMutation{Method: r.Method, Path: r.URL.Path, AuthOK: authOK})
}

func (g *graphiteWebStandIn) postEvent(w http.ResponseWriter, r *http.Request) {
	// graphite.events.views.post_event accepts only POST and stores the JSON body.
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var event map[string]any
	if err := json.Unmarshal(raw, &event); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	tags := ""
	switch value := event["tags"].(type) {
	case []any:
		parts := make([]string, 0, len(value))
		for _, part := range value {
			text, ok := part.(string)
			if ok {
				parts = append(parts, text)
			}
		}
		tags = strings.Join(parts, " ")
	case string:
		tags = value
	}
	what, _ := event["what"].(string)
	data, _ := event["data"].(string)
	g.mu.Lock()
	g.eventsStored = append(g.eventsStored, storedEvent{What: what, Tags: tags, Data: data})
	g.nextEventID++
	g.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (g *graphiteWebStandIn) writeEvents(w http.ResponseWriter) {
	g.mu.Lock()
	events := append([]storedEvent(nil), g.eventsStored...)
	g.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(events)
}

func (g *graphiteWebStandIn) saveDashboard(w http.ResponseWriter, r *http.Request, name string) {
	// graphite.dashboard.views.save reads request.POST['state'], re-encodes it, and stores it.
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	state, err := canonicalJSON(r.PostForm.Get("state"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	g.dashboards[name] = state
	g.mu.Unlock()
	writeSuccess(w)
}

func (g *graphiteWebStandIn) deleteDashboard(w http.ResponseWriter, name string) {
	// graphite.dashboard.views.delete does not check the method.
	g.mu.Lock()
	delete(g.dashboards, name)
	g.mu.Unlock()
	writeSuccess(w)
}

func (g *graphiteWebStandIn) createTemporary(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	state, err := canonicalJSON(r.PostForm.Get("state"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	name := ""
	for i := 0; ; i++ {
		candidate := "temporary-" + itoa(i)
		if _, exists := g.dashboards[candidate]; !exists {
			name = candidate
			g.dashboards[name] = state
			break
		}
	}
	g.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"name": name})
}

func (g *graphiteWebStandIn) saveTemplate(w http.ResponseWriter, r *http.Request, path string) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	state, err := canonicalJSON(r.PostForm.Get("state"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rest := strings.TrimPrefix(path, "/dashboard/save_template/")
	name, _, _ := strings.Cut(rest, "/")
	g.mu.Lock()
	g.templates[name] = state
	g.mu.Unlock()
	writeSuccess(w)
}

func (g *graphiteWebStandIn) deleteTemplate(w http.ResponseWriter, name string) {
	g.mu.Lock()
	delete(g.templates, name)
	g.mu.Unlock()
	writeSuccess(w)
}

func writeSuccess(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
}

func canonicalJSON(raw string) (string, error) {
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

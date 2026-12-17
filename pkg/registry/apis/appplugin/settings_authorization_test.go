package appplugin

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	apppluginV0 "github.com/grafana/grafana/pkg/apis/appplugin/v0alpha1"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/definition"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	grafanauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	pluginaccesscontrol "github.com/grafana/grafana/pkg/services/pluginsintegration/pluginaccesscontrol"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	psservice "github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings/service"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretsManager "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql/dualwrite"
	"github.com/grafana/grafana/pkg/tests/testsuite"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

// placeholderToken stands in for a secret an administrator already stored on the
// app plugin. It is not a real credential.
const placeholderToken = "placeholder-secret"

const (
	settingsPluginID = "sample-app"
	originalAPIURL   = "http://original.example/collect"
	viewerAPIURL     = "http://viewer-chosen.example/collect"
	settingsNS       = "default"
)

// TestAppPluginSettingsWriteMatchesLegacyPluginWrite is the security property for
// organization app-plugin settings served by the app plugin API server.
//
// A caller may create or update that settings object only when they could do the
// same through the legacy plugin settings endpoint: the request namespace is their
// own organization, and they hold plugins:write on that plugin. plugins.app:access,
// the permission granted to every Viewer, still authorizes health, resources, and
// proxy. A refused write must not change enabled, JSON configuration, or the
// stored secret, and a following plugin-proxy call must not deliver that secret
// to a host taken from the refused JSON.
func TestAppPluginSettingsWriteMatchesLegacyPluginWrite(t *testing.T) {
	h := newSettingsAuthzHarness(t)

	viewer := h.user(1, identity.RoleViewer, pluginPermissionsForRole(identity.RoleViewer))
	editor := h.user(2, identity.RoleEditor, pluginPermissionsForRole(identity.RoleEditor))
	admin := h.user(3, identity.RoleAdmin, pluginPermissionsForRole(identity.RoleAdmin))
	scopedWriter := h.user(4, identity.RoleViewer, map[string][]string{
		pluginaccesscontrol.ActionAppAccess: {pluginaccesscontrol.ScopeProvider.GetResourceScope(settingsPluginID)},
		pluginaccesscontrol.ActionWrite:     {pluginaccesscontrol.ScopeProvider.GetResourceScope(settingsPluginID)},
	})
	otherPluginWriter := h.user(5, identity.RoleViewer, map[string][]string{
		pluginaccesscontrol.ActionAppAccess: {pluginaccesscontrol.ScopeProvider.GetResourceAllScope()},
		pluginaccesscontrol.ActionWrite:     {pluginaccesscontrol.ScopeProvider.GetResourceScope("other-app")},
	})

	t.Run("viewer cannot disable the plugin", func(t *testing.T) {
		h.reset(t)
		h.applySettingsWrite(t, viewer, "update", false, originalAPIURL)
		h.requireStored(t, true, originalAPIURL)
	})

	t.Run("viewer cannot retarget stored secret through plugin proxy", func(t *testing.T) {
		h.reset(t)
		h.applySettingsWrite(t, viewer, "update", true, viewerAPIURL)

		host, sawToken := h.proxy(t, viewer)
		require.True(t, sawToken, "plugin proxy did not interpolate the stored secret into the upstream request")
		require.Equal(t, mustHost(t, originalAPIURL), host)
		require.NotEqual(t, mustHost(t, viewerAPIURL), host)
		h.requireStored(t, true, originalAPIURL)
	})

	t.Run("viewer cannot create settings that replace configuration", func(t *testing.T) {
		h.reset(t)
		h.applySettingsWrite(t, viewer, "create", false, viewerAPIURL)
		h.requireStored(t, true, originalAPIURL)
	})

	t.Run("viewer and editor cannot patch settings", func(t *testing.T) {
		for _, usr := range []*user.SignedInUser{viewer, editor} {
			decision := h.authorize(t, usr, settingsNS, "patch", "", apppluginV0.INSTANCE_NAME)
			require.NotEqual(t, authorizer.DecisionAllow, decision)
		}
	})

	t.Run("editor without plugins write cannot update settings", func(t *testing.T) {
		h.reset(t)
		h.applySettingsWrite(t, editor, "update", false, viewerAPIURL)
		h.requireStored(t, true, originalAPIURL)
	})

	t.Run("plugins write on a different plugin does not update this plugin", func(t *testing.T) {
		h.reset(t)
		h.applySettingsWrite(t, otherPluginWriter, "update", false, viewerAPIURL)
		h.requireStored(t, true, originalAPIURL)
		other, err := h.svc.GetPluginSettingByPluginID(context.Background(), &pluginsettings.GetByPluginIDArgs{
			OrgID:    1,
			PluginID: "other-app",
		})
		require.ErrorIs(t, err, pluginsettings.ErrPluginSettingNotFound)
		require.Nil(t, other)
	})

	t.Run("caller who holds plugins write on this plugin can update it", func(t *testing.T) {
		h.reset(t)
		const updatedURL = "http://admin-chosen.example/collect"
		decision := h.applySettingsWrite(t, scopedWriter, "update", true, updatedURL)
		require.Equal(t, authorizer.DecisionAllow, decision)
		h.requireStored(t, true, updatedURL)
	})

	t.Run("organization admin fixed role can update settings", func(t *testing.T) {
		h.reset(t)
		const updatedURL = "http://admin-chosen.example/collect"
		decision := h.applySettingsWrite(t, admin, "update", false, updatedURL)
		require.Equal(t, authorizer.DecisionAllow, decision)
		h.requireStored(t, false, updatedURL)
	})

	t.Run("write permission in another organization does not update this organization", func(t *testing.T) {
		h.reset(t)
		otherOrg := h.user(6, identity.RoleAdmin, pluginPermissionsForRole(identity.RoleAdmin))
		otherOrg.OrgID = 2
		otherOrg.Namespace = "org-2"
		otherOrg.Permissions = map[int64]map[string][]string{
			2: pluginPermissionsForRole(identity.RoleAdmin),
		}
		decision := h.authorize(t, otherOrg, "org-2", "update", "", apppluginV0.INSTANCE_NAME)
		require.Equal(t, authorizer.DecisionAllow, decision, "admin can write settings in their own namespace")

		decision = h.applySettingsWrite(t, otherOrg, "update", false, viewerAPIURL)
		require.NotEqual(t, authorizer.DecisionAllow, decision)
		h.requireStored(t, true, originalAPIURL)
	})

	t.Run("viewer can still reach health resources and proxy", func(t *testing.T) {
		for _, tc := range []struct {
			verb, subresource string
		}{
			{verb: "get", subresource: "health"},
			{verb: "create", subresource: "resources"},
			{verb: "create", subresource: "proxy"},
		} {
			t.Run(tc.subresource+" "+tc.verb, func(t *testing.T) {
				decision := h.authorize(t, viewer, settingsNS, tc.verb, tc.subresource, apppluginV0.INSTANCE_NAME)
				require.Equal(t, authorizer.DecisionAllow, decision)
			})
		}
	})
}

type settingsAuthzHarness struct {
	svc       *psservice.Service
	chain     authorizer.Authorizer
	group     string
	stored    grafanarest.Storage
	proxyREST *subProxyREST
}

func newSettingsAuthzHarness(t *testing.T) *settingsAuthzHarness {
	t.Helper()

	store := db.InitTestDB(t)
	secretsSvc := secretsManager.SetupTestService(t, fakes.NewFakeSecretsStore())
	svc := psservice.ProvideService(store, secretsSvc)

	routes := []*plugins.Route{{
		Path:   "collect",
		Method: http.MethodPost,
		URL:    "{{.JsonData.apiUrl}}",
		Headers: []plugins.Header{{
			Name:    "X-Plugin-Token",
			Content: "Bearer {{.SecureJsonData.token}}",
		}},
		Body: []byte(`{"token":"{{.SecureJsonData.token}}"}`),
	}}

	ac := acimpl.ProvideAccessControlTest()
	legacy := NewLegacySettingsStore(settingsPluginID, settingsPluginID, svc)
	ri := apppluginV0.SettingsResourceInfo.WithGroupAndShortName(settingsPluginID, settingsPluginID)
	// Empty unified-storage config is legacy mode: the returned store is the legacy one.
	stored, err := dualwrite.ProvideServiceForTests(&setting.Cfg{}).NewStorage(ri.GroupResource(), legacy, nil)
	require.NoError(t, err)

	builder, err := NewAppPluginAPIBuilder(
		definition.PluginDefinition{JSONData: plugins.JSONData{
			ID:     settingsPluginID,
			Type:   plugins.TypeApp,
			Routes: routes,
		}},
		nil, nil, nil, nil,
		NewPluginAccessChecker(ac),
		nil, nil,
		AppPluginRunnerOptions{
			RegisterProxy: true,
			LegacyStore:   legacy,
			AccessControl: ac,
		},
		tracing.InitializeTracerForTest(),
		featuremgmt.WithFeatures(),
	)
	require.NoError(t, err)
	require.Equal(t, settingsPluginID, builder.pluginJSON.ID)
	require.Equal(t, settingsPluginID, builder.group)

	builder.getter = func(ctx context.Context, gvr schema.GroupVersionResource, name string) (runtime.Object, error) {
		if gvr.Group != builder.group || gvr.Resource != apppluginV0.APP_RESOURCE_NAME {
			return nil, errWrongSettingsResource(builder.pluginJSON.ID, gvr)
		}
		return stored.Get(ctx, name, &metav1.GetOptions{})
	}

	chain := grafanauthorizer.NewGrafanaBuiltInSTAuthorizer()
	chain.Register(schema.GroupVersion{Group: builder.group, Version: apppluginV0.VERSION}, builder.GetAuthorizer())

	return &settingsAuthzHarness{
		svc:       svc,
		chain:     chain,
		group:     builder.group,
		stored:    stored,
		proxyREST: newProxy(builder),
	}
}

func (h *settingsAuthzHarness) reset(t *testing.T) {
	t.Helper()
	err := h.svc.UpdatePluginSetting(context.Background(), &pluginsettings.UpdateArgs{
		PluginID: settingsPluginID,
		OrgID:    1,
		Enabled:  true,
		Pinned:   false,
		JSONData: map[string]any{"apiUrl": originalAPIURL},
		SecureJSONData: map[string]string{
			"token": placeholderToken,
		},
	})
	require.NoError(t, err)
	h.requireStored(t, true, originalAPIURL)
}

func (h *settingsAuthzHarness) user(id int64, role identity.RoleType, perms map[string][]string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:      id,
		OrgID:       1,
		Namespace:   settingsNS,
		OrgRole:     role,
		Login:       "org-user",
		Permissions: map[int64]map[string][]string{1: perms},
	}
}

func (h *settingsAuthzHarness) authorize(t *testing.T, usr *user.SignedInUser, namespace, verb, subresource, name string) authorizer.Decision {
	t.Helper()
	ctx := identity.WithRequester(context.Background(), usr)
	decision, _, err := h.chain.Authorize(ctx, authorizer.AttributesRecord{
		Verb:            verb,
		APIGroup:        h.group,
		APIVersion:      apppluginV0.VERSION,
		Resource:        apppluginV0.APP_RESOURCE_NAME,
		Subresource:     subresource,
		Name:            name,
		Namespace:       namespace,
		ResourceRequest: true,
	})
	require.NoError(t, err)
	return decision
}

// applySettingsWrite runs the same two steps the apiserver runs for a namespaced
// settings write: the built-in authorizer chain, then the storage mode selected
// for this resource. Storage runs only after an allow decision.
func (h *settingsAuthzHarness) applySettingsWrite(t *testing.T, usr *user.SignedInUser, verb string, enabled bool, apiURL string) authorizer.Decision {
	t.Helper()
	decision := h.authorize(t, usr, settingsNS, verb, "", apppluginV0.INSTANCE_NAME)
	if decision != authorizer.DecisionAllow {
		return decision
	}

	ctx := k8srequest.WithNamespace(identity.WithRequester(context.Background(), usr), settingsNS)
	obj := &apppluginV0.Settings{
		ObjectMeta: metav1.ObjectMeta{Name: apppluginV0.INSTANCE_NAME, Namespace: settingsNS},
		Spec: apppluginV0.SettingsSpec{
			Enabled:  enabled,
			JsonData: common.Unstructured{Object: map[string]any{"apiUrl": apiURL}},
		},
	}
	var err error
	switch verb {
	case "update":
		_, _, err = h.stored.Update(ctx, apppluginV0.INSTANCE_NAME, rest.DefaultUpdatedObjectInfo(obj), nil, nil, false, nil)
	case "create":
		_, err = h.stored.Create(ctx, obj, nil, nil)
	default:
		t.Fatalf("no settings write path for verb %s", verb)
	}
	require.NoError(t, err)
	return decision
}

func (h *settingsAuthzHarness) requireStored(t *testing.T, enabled bool, apiURL string) {
	t.Helper()
	ps, err := h.svc.GetPluginSettingByPluginID(context.Background(), &pluginsettings.GetByPluginIDArgs{
		OrgID:    1,
		PluginID: settingsPluginID,
	})
	require.NoError(t, err)
	require.Equal(t, enabled, ps.Enabled)
	require.Equal(t, apiURL, jsonString(t, ps.JSONData, "apiUrl"))
	values := h.svc.DecryptedValues(ps)
	require.Equal(t, placeholderToken, values["token"])
}

func (h *settingsAuthzHarness) proxy(t *testing.T, usr *user.SignedInUser) (string, bool) {
	t.Helper()

	type upstream struct {
		host   string
		header string
		body   string
	}
	seen := make(chan upstream, 1)
	h.proxyREST.pluginProxyTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			body, _ := io.ReadAll(req.Body)
			seen <- upstream{host: req.Host, header: req.Header.Get("X-Plugin-Token"), body: string(body)}
			resp := &http.Response{
				StatusCode:    http.StatusOK,
				Status:        "200 OK",
				Proto:         "HTTP/1.1",
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(nil)),
				ContentLength: 0,
			}
			_ = resp.Write(server)
		}()
		return client, nil
	}

	ctx := k8srequest.WithNamespace(identity.WithRequester(context.Background(), usr), settingsNS)
	responder := &recordingResponder{}
	handler, err := h.proxyREST.Connect(ctx, apppluginV0.INSTANCE_NAME, nil, responder)
	require.NoError(t, err)

	req := httptestNewRequest(t, http.MethodPost, "/apis/"+h.group+"/"+apppluginV0.VERSION+"/namespaces/"+settingsNS+"/app/instance/proxy/collect")
	rec := httptestNewRecorder()
	handler.ServeHTTP(rec, req)
	require.NoError(t, responder.err)
	select {
	case captured := <-seen:
		require.NotEmpty(t, captured.host)
		saw := captured.header == "Bearer "+placeholderToken || bytes.Contains([]byte(captured.body), []byte(placeholderToken))
		return captured.host, saw
	default:
		t.Fatal("plugin proxy did not open an upstream connection")
		return "", false
	}
}

type recordingResponder struct {
	err error
}

func (r *recordingResponder) Object(int, runtime.Object) {}

func (r *recordingResponder) Error(err error) {
	r.err = err
}

func pluginPermissionsForRole(role identity.RoleType) map[string][]string {
	perms := map[string][]string{}
	for _, reg := range pluginaccesscontrol.FixedRoleRegistrations(true) {
		if _, ok := accesscontrol.BuiltInRolesWithParents(reg.Grants)[string(role)]; !ok {
			continue
		}
		for _, p := range reg.Role.Permissions {
			perms[p.Action] = append(perms[p.Action], p.Scope)
		}
	}
	return perms
}

func jsonString(t *testing.T, data map[string]any, key string) string {
	t.Helper()
	value, ok := data[key].(string)
	require.True(t, ok, "json field %s = %#v", key, data[key])
	return value
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed.Host
}

func errWrongSettingsResource(pluginID string, gvr schema.GroupVersionResource) error {
	return &settingsResourceError{pluginID: pluginID, gvr: gvr}
}

type settingsResourceError struct {
	pluginID string
	gvr      schema.GroupVersionResource
}

func (e *settingsResourceError) Error() string {
	return "settings storage for " + e.pluginID + " was asked for " + e.gvr.String()
}

// httptest wrappers keep the test file from needing an extra import alias dance
// if the helpers below stay tiny. The real requests are built with net/http.
func httptestNewRequest(t *testing.T, method, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	require.NoError(t, err)
	return req
}

func httptestNewRecorder() *httpResponseRecorder {
	return &httpResponseRecorder{header: make(http.Header)}
}

type httpResponseRecorder struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (r *httpResponseRecorder) Header() http.Header { return r.header }

func (r *httpResponseRecorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.body.Write(b)
}

func (r *httpResponseRecorder) WriteHeader(statusCode int) {
	r.code = statusCode
}

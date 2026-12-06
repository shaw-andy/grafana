package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/annotations"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/state/historian"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/web"
)

const (
	folderDisclosureOrgID         int64 = 1
	folderDisclosureHiddenFolder        = "secretfolder9f3c"
	folderDisclosureAllowedFolder       = "visiblefolder1a2b"
	folderDisclosureHiddenRule          = "secretruleuid"
	folderDisclosureAllowedRule         = "visibleruleuid"
	folderDisclosureMissingRule         = "missingruleuid"
)

// limitedFolderReader is a signed-in user who can read alert rules in one folder only.
func limitedFolderReader() *user.SignedInUser {
	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(folderDisclosureAllowedFolder)
	return &user.SignedInUser{
		OrgID: folderDisclosureOrgID,
		Permissions: map[int64]map[string][]string{
			folderDisclosureOrgID: {
				"alert.rules:read":       {scope},
				folder.ActionFoldersRead: {scope},
			},
		},
	}
}

func folderDisclosureRules(t *testing.T) (*fakes.RuleStore, *models.AlertRule, *models.AlertRule) {
	t.Helper()
	store := fakes.NewRuleStore(t)
	gen := models.RuleGen.With(models.RuleGen.WithOrgID(folderDisclosureOrgID))
	hidden := gen.With(
		gen.WithNamespaceUID(folderDisclosureHiddenFolder),
		gen.WithUID(folderDisclosureHiddenRule),
	).GenerateRef()
	allowed := gen.With(
		gen.WithNamespaceUID(folderDisclosureAllowedFolder),
		gen.WithUID(folderDisclosureAllowedRule),
	).GenerateRef()
	store.PutRule(context.Background(), hidden, allowed)
	return store, hidden, allowed
}

func newDisclosureRequest(t *testing.T, user *user.SignedInUser, rawURL string) (*contextmodel.ReqContext, *httptest.ResponseRecorder) {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	ctx := &contextmodel.ReqContext{
		IsSignedIn:   true,
		SignedInUser: user,
		Logger:       log.NewNopLogger(),
		Context: &web.Context{
			Req: &http.Request{
				Method: http.MethodGet,
				URL:    parsed,
				Header: make(http.Header),
			},
			Resp: web.NewResponseWriter(http.MethodGet, recorder),
		},
	}
	return ctx, recorder
}

// visibleResponse is what the caller receives: the route gate's response when it
// writes one, otherwise the handler response.
func visibleResponse(t *testing.T, method, path string, user *user.SignedInUser, rawURL string, handler func(*contextmodel.ReqContext) response.Response) (int, []byte) {
	t.Helper()
	ctx, recorder := newDisclosureRequest(t, user, rawURL)
	gate := (&API{
		AccessControl:  acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		FeatureManager: featuremgmt.WithFeatures(),
	}).authorize(method, path)
	gateFn, ok := gate.(func(*contextmodel.ReqContext))
	require.True(t, ok)
	gateFn(ctx)
	if ctx.Resp.Written() {
		return ctx.Resp.Status(), recorder.Body.Bytes()
	}
	resp := handler(ctx)
	return resp.Status(), resp.Body()
}

func requireSameAsMissing(t *testing.T, gotStatus int, gotBody []byte, missingStatus int, missingBody []byte) {
	t.Helper()
	require.Equal(t, missingStatus, gotStatus, "a rule in a folder the caller cannot read must use the same status as a missing rule")
	require.Equal(t, string(missingBody), string(gotBody), "a rule in a folder the caller cannot read must be indistinguishable from a missing rule")
	require.NotContains(t, string(gotBody), folderDisclosureHiddenFolder)
}

func TestFolderDisclosureByRuleUID(t *testing.T) {
	store, hidden, allowed := folderDisclosureRules(t)
	reader := limitedFolderReader()
	ruler := createService(store, nil)

	folders := foldertest.NewFakeService()
	folders.SetFolders(map[string]*folder.Folder{
		folderDisclosureAllowedFolder: {
			UID:      folderDisclosureAllowedFolder,
			Title:    "Visible",
			Fullpath: "Visible",
			OrgID:    folderDisclosureOrgID,
		},
		folderDisclosureHiddenFolder: {
			UID:      folderDisclosureHiddenFolder,
			Title:    "Hidden",
			Fullpath: "Hidden",
			OrgID:    folderDisclosureOrgID,
		},
	})
	rules := provisioning.NewAlertRuleService(
		store,
		fakes.NewFakeProvisioningStore(),
		folders,
		nil,
		nil,
		60,
		10,
		100,
		log.NewNopLogger(),
		nil,
		ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
		provisioning.NoopRuleMutationValidator{},
	)
	provisioningSrv := ProvisioningSrv{alertRules: rules}

	historianSrv := &HistorySrv{
		logger: log.NewNopLogger(),
		hist: historian.NewAnnotationBackend(
			log.NewNopLogger(),
			noopAnnotationStore{},
			store,
			nil,
			ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
			500,
		),
	}

	t.Run("ruler get", func(t *testing.T) {
		const route = "/api/ruler/grafana/api/v1/rule/{RuleUID}"
		allowedStatus, allowedBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/ruler/grafana/api/v1/rule/"+allowed.UID, func(c *contextmodel.ReqContext) response.Response {
			return ruler.RouteGetRuleByUID(c, allowed.UID)
		})
		require.Equal(t, http.StatusOK, allowedStatus)
		require.Contains(t, string(allowedBody), allowed.UID)

		missingStatus, missingBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/ruler/grafana/api/v1/rule/"+folderDisclosureMissingRule, func(c *contextmodel.ReqContext) response.Response {
			return ruler.RouteGetRuleByUID(c, folderDisclosureMissingRule)
		})
		gotStatus, gotBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/ruler/grafana/api/v1/rule/"+hidden.UID, func(c *contextmodel.ReqContext) response.Response {
			return ruler.RouteGetRuleByUID(c, hidden.UID)
		})
		requireSameAsMissing(t, gotStatus, gotBody, missingStatus, missingBody)
	})

	t.Run("ruler versions", func(t *testing.T) {
		const route = "/api/ruler/grafana/api/v1/rule/{RuleUID}/versions"
		allowedStatus, _ := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/ruler/grafana/api/v1/rule/"+allowed.UID+"/versions", func(c *contextmodel.ReqContext) response.Response {
			return ruler.RouteGetRuleVersionsByUID(c, allowed.UID)
		})
		require.Equal(t, http.StatusOK, allowedStatus)

		missingStatus, missingBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/ruler/grafana/api/v1/rule/"+folderDisclosureMissingRule+"/versions", func(c *contextmodel.ReqContext) response.Response {
			return ruler.RouteGetRuleVersionsByUID(c, folderDisclosureMissingRule)
		})
		gotStatus, gotBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/ruler/grafana/api/v1/rule/"+hidden.UID+"/versions", func(c *contextmodel.ReqContext) response.Response {
			return ruler.RouteGetRuleVersionsByUID(c, hidden.UID)
		})
		requireSameAsMissing(t, gotStatus, gotBody, missingStatus, missingBody)
	})

	t.Run("ruler export by rule uid", func(t *testing.T) {
		const route = "/api/ruler/grafana/api/v1/export/rules"
		allowedStatus, allowedBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/ruler/grafana/api/v1/export/rules?ruleUid="+allowed.UID, func(c *contextmodel.ReqContext) response.Response {
			return ruler.ExportRules(c)
		})
		require.Equal(t, http.StatusOK, allowedStatus)
		require.Contains(t, string(allowedBody), allowed.UID)

		missingStatus, missingBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/ruler/grafana/api/v1/export/rules?ruleUid="+folderDisclosureMissingRule, func(c *contextmodel.ReqContext) response.Response {
			return ruler.ExportRules(c)
		})
		gotStatus, gotBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/ruler/grafana/api/v1/export/rules?ruleUid="+hidden.UID, func(c *contextmodel.ReqContext) response.Response {
			return ruler.ExportRules(c)
		})
		requireSameAsMissing(t, gotStatus, gotBody, missingStatus, missingBody)
	})

	t.Run("provisioning get", func(t *testing.T) {
		const route = "/api/v1/provisioning/alert-rules/{UID}"
		allowedStatus, allowedBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/v1/provisioning/alert-rules/"+allowed.UID, func(c *contextmodel.ReqContext) response.Response {
			return provisioningSrv.RouteRouteGetAlertRule(c, allowed.UID)
		})
		require.Equal(t, http.StatusOK, allowedStatus)
		require.Contains(t, string(allowedBody), allowed.UID)

		missingStatus, missingBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/v1/provisioning/alert-rules/"+folderDisclosureMissingRule, func(c *contextmodel.ReqContext) response.Response {
			return provisioningSrv.RouteRouteGetAlertRule(c, folderDisclosureMissingRule)
		})
		gotStatus, gotBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/v1/provisioning/alert-rules/"+hidden.UID, func(c *contextmodel.ReqContext) response.Response {
			return provisioningSrv.RouteRouteGetAlertRule(c, hidden.UID)
		})
		requireSameAsMissing(t, gotStatus, gotBody, missingStatus, missingBody)
	})

	t.Run("provisioning export", func(t *testing.T) {
		const route = "/api/v1/provisioning/alert-rules/{UID}/export"
		allowedStatus, allowedBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/v1/provisioning/alert-rules/"+allowed.UID+"/export", func(c *contextmodel.ReqContext) response.Response {
			return provisioningSrv.RouteGetAlertRuleExport(c, allowed.UID)
		})
		require.Equal(t, http.StatusOK, allowedStatus)
		require.Contains(t, string(allowedBody), allowed.UID)

		missingStatus, missingBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/v1/provisioning/alert-rules/"+folderDisclosureMissingRule+"/export", func(c *contextmodel.ReqContext) response.Response {
			return provisioningSrv.RouteGetAlertRuleExport(c, folderDisclosureMissingRule)
		})
		gotStatus, gotBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/v1/provisioning/alert-rules/"+hidden.UID+"/export", func(c *contextmodel.ReqContext) response.Response {
			return provisioningSrv.RouteGetAlertRuleExport(c, hidden.UID)
		})
		requireSameAsMissing(t, gotStatus, gotBody, missingStatus, missingBody)
	})

	t.Run("state history annotations", func(t *testing.T) {
		const route = "/api/v1/rules/history"
		allowedStatus, _ := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/v1/rules/history?ruleUID="+allowed.UID, func(c *contextmodel.ReqContext) response.Response {
			return historianSrv.RouteQueryStateHistory(c)
		})
		require.Equal(t, http.StatusOK, allowedStatus)

		missingStatus, missingBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/v1/rules/history?ruleUID="+folderDisclosureMissingRule, func(c *contextmodel.ReqContext) response.Response {
			return historianSrv.RouteQueryStateHistory(c)
		})
		gotStatus, gotBody := visibleResponse(t, http.MethodGet, route, reader, "http://localhost/api/v1/rules/history?ruleUID="+hidden.UID, func(c *contextmodel.ReqContext) response.Response {
			return historianSrv.RouteQueryStateHistory(c)
		})
		requireSameAsMissing(t, gotStatus, gotBody, missingStatus, missingBody)
	})
}

type noopAnnotationStore struct{}

func (noopAnnotationStore) Find(context.Context, *annotations.ItemQuery) ([]*annotations.ItemDTO, error) {
	return nil, nil
}

func (noopAnnotationStore) Save(context.Context, *historian.PanelKey, []annotations.Item, int64, log.Logger) error {
	return nil
}

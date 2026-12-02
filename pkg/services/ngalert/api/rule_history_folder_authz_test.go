package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

// historySecrets are values written only on the version that belonged to a folder
// the caller under test cannot read. They are distinct from the values on the
// rule's current version so a response can be checked for the old version.
type historySecrets struct {
	folder     string
	expr       string
	label      string
	annotation string
	receiver   string
	message    string
	metric     string
	target     string
}

func (s historySecrets) markers() []string {
	out := []string{s.folder, s.expr, s.label, s.annotation, s.message}
	if s.receiver != "" {
		out = append(out, s.receiver)
	}
	if s.metric != "" {
		out = append(out, s.metric)
	}
	if s.target != "" {
		out = append(out, s.target)
	}
	return out
}

// seedMovedRule writes a rule into the private folder, then moves it to the public
// folder. Both versions stay in alert_rule_version because the default retention
// limit is 0 (keep every version). The returned rule is the current row.
func seedMovedRule(t *testing.T, recording bool) (*store.DBstore, *models.AlertRule, historySecrets, historySecrets) {
	t.Helper()

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	st := store.SetupStoreForTesting(t, sqlStore)
	// 0 is the product default: every historical version is retained.
	st.Cfg.RuleVersionRecordLimit = 0
	st.Cfg.BaseInterval = time.Second

	private := historySecrets{
		folder:     util.GenerateShortUID(),
		expr:       "privhist_expr_selector",
		label:      "privhist_label_value",
		annotation: "privhist_annotation_value",
		message:    "privhist_revision_message",
	}
	public := historySecrets{
		folder:     util.GenerateShortUID(),
		expr:       "pubhist_expr_selector",
		label:      "pubhist_label_value",
		annotation: "pubhist_annotation_value",
		message:    "pubhist_revision_message",
	}
	if recording {
		private.metric = "privhist_metric"
		private.target = "privhisttarget"
		public.metric = "pubhist_metric"
		public.target = "pubhisttarget"
	} else {
		private.receiver = "privhist_receiver"
		public.receiver = "pubhist_receiver"
	}

	gen := models.RuleGen.With(
		models.RuleMuts.WithOrgID(1),
		models.RuleMuts.WithIntervalMatching(st.Cfg.BaseInterval),
	)
	rule := gen.Generate()
	rule.NamespaceUID = private.folder
	rule.Title = "history-authz-rule"
	rule.Labels = map[string]string{"team": private.label}
	rule.Annotations = map[string]string{"summary": private.annotation}
	rule.Data = []models.AlertQuery{queryWithExpr(private.expr)}
	rule.Condition = "A"
	rule.For = 0
	if recording {
		models.ConvertToRecordingRule(&rule)
		rule.Record.Metric = private.metric
		rule.Record.From = "A"
		rule.Record.TargetDatasourceUID = private.target
		rule.NotificationSettings = nil
	} else {
		rule.Record = nil
		rule.NotificationSettings = &models.NotificationSettings{
			ContactPointRouting: &models.ContactPointRouting{Receiver: private.receiver},
		}
	}

	actor := models.AlertingUserUID
	inserted, err := st.InsertAlertRules(context.Background(), &actor, []models.InsertRule{{
		AlertRule: rule,
		Message:   private.message,
	}})
	require.NoError(t, err)

	current, err := st.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{
		UID:   inserted[0].UID,
		OrgID: 1,
	})
	require.NoError(t, err)

	moved := models.CopyRule(current)
	moved.NamespaceUID = public.folder
	moved.Title = "history-authz-rule-moved"
	moved.Labels = map[string]string{"team": public.label}
	moved.Annotations = map[string]string{"summary": public.annotation}
	moved.Data = []models.AlertQuery{queryWithExpr(public.expr)}
	if recording {
		moved.Record.Metric = public.metric
		moved.Record.From = "A"
		moved.Record.TargetDatasourceUID = public.target
		moved.NotificationSettings = nil
		moved.Condition = ""
	} else {
		moved.Condition = "A"
		moved.NotificationSettings = &models.NotificationSettings{
			ContactPointRouting: &models.ContactPointRouting{Receiver: public.receiver},
		}
	}

	err = st.UpdateAlertRules(context.Background(), &actor, []models.UpdateRule{{
		Existing: current,
		New:      *moved,
		Message:  public.message,
	}})
	require.NoError(t, err)

	current, err = st.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{
		UID:   current.UID,
		OrgID: 1,
	})
	require.NoError(t, err)
	require.Equal(t, public.folder, current.NamespaceUID)

	versions, err := st.GetAlertRuleVersions(context.Background(), current.OrgID, current.GUID)
	require.NoError(t, err)
	require.Len(t, versions, 2)
	seen := map[string]bool{}
	for _, version := range versions {
		seen[version.NamespaceUID] = true
		raw, err := json.Marshal(version)
		require.NoError(t, err)
		if version.NamespaceUID == private.folder {
			for _, marker := range private.markers() {
				require.Contains(t, string(raw), marker)
			}
		}
	}
	require.True(t, seen[private.folder], "insert must keep the private-folder version")
	require.True(t, seen[public.folder], "update must keep the public-folder version")

	return st, current, private, public
}

func queryWithExpr(expr string) models.AlertQuery {
	return models.AlertQuery{
		RefID:         "A",
		DatasourceUID: "promds",
		Model:         json.RawMessage(`{"expr":"` + expr + `","refId":"A"}`),
		RelativeTimeRange: models.RelativeTimeRange{
			From: models.Duration(time.Minute),
			To:   0,
		},
	}
}

func folderScopedReader(folders ...string) *user.SignedInUser {
	scopes := make([]string, 0, len(folders))
	for _, uid := range folders {
		scopes = append(scopes, folder.ScopeFoldersProvider.GetResourceScopeUID(uid))
	}
	return &user.SignedInUser{
		OrgID: 1,
		Permissions: map[int64]map[string][]string{
			1: {
				folder.ActionFoldersRead:  scopes,
				ac.ActionAlertingRuleRead: scopes,
			},
		},
	}
}

func newHistoryRuler(st *store.DBstore) *RulerSrv {
	return &RulerSrv{
		store:           st,
		provenanceStore: fakes.NewFakeProvisioningStore(),
		log:             log.New("test"),
		cfg:             &st.Cfg,
		authz:           ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
	}
}

func newHistoryRuleService(st *store.DBstore) *provisioning.AlertRuleService {
	return provisioning.NewAlertRuleService(
		st,
		fakes.NewFakeProvisioningStore(),
		st.FolderService,
		nil,
		&provisioning.NopTransactionManager{},
		60,
		int64(st.Cfg.BaseInterval.Seconds()),
		100,
		log.New("test"),
		nil,
		ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
		nil,
	)
}

func assertNoMarkers(t *testing.T, body string, secrets historySecrets) {
	t.Helper()
	for _, marker := range secrets.markers() {
		require.NotContains(t, body, marker)
	}
}

func assertHasMarkers(t *testing.T, body string, secrets historySecrets) {
	t.Helper()
	for _, marker := range secrets.markers() {
		require.Contains(t, body, marker)
	}
}

func versionsStillStored(t *testing.T, st *store.DBstore, rule *models.AlertRule, private historySecrets) {
	t.Helper()
	versions, err := st.GetAlertRuleVersions(context.Background(), rule.OrgID, rule.GUID)
	require.NoError(t, err)
	found := false
	for _, version := range versions {
		if version.NamespaceUID == private.folder {
			found = true
			raw, err := json.Marshal(version.Data)
			require.NoError(t, err)
			require.Contains(t, string(raw), private.expr)
		}
	}
	require.True(t, found, "reading history must not delete the stored version")
}

// TestRuleVersionHistoryDoesNotDiscloseUnauthorizedFolders stores a rule in a
// folder the caller cannot read, moves it to a folder they can read, and reads
// the history back. The historical query, labels, annotations, notification
// receiver, revision message, and folder uid must not be returned.
//
// Re-checking the current rule is not enough: GetAlertRuleByUID returns the
// rule in its folder after the move, and these assertions still require the
// older version's contents to be withheld.
func TestRuleVersionHistoryDoesNotDiscloseUnauthorizedFolders(t *testing.T) {
	st, rule, private, public := seedMovedRule(t, false)
	ruler := newHistoryRuler(st)
	svc := newHistoryRuleService(st)

	t.Run("ruler history hides versions from folders the caller cannot read", func(t *testing.T) {
		req := createRequestContextWithPerms(rule.OrgID, folderScopedReader(public.folder).Permissions, nil)
		response := ruler.RouteGetRuleVersionsByUID(req, rule.UID)
		require.Equal(t, http.StatusOK, response.Status())

		body := string(response.Body())
		assertHasMarkers(t, body, public)
		assertNoMarkers(t, body, private)

		var parsed apimodels.GettableRuleVersions
		require.NoError(t, json.Unmarshal(response.Body(), &parsed))
		require.NotEmpty(t, parsed)
		for _, version := range parsed {
			require.NotNil(t, version.GrafanaManagedAlert)
			require.NotEqual(t, private.folder, version.GrafanaManagedAlert.NamespaceUID)
		}
		versionsStillStored(t, st, rule, private)
	})

	t.Run("ruler history still returns a version whose folder the caller can read", func(t *testing.T) {
		req := createRequestContextWithPerms(rule.OrgID, folderScopedReader(public.folder, private.folder).Permissions, nil)
		response := ruler.RouteGetRuleVersionsByUID(req, rule.UID)
		require.Equal(t, http.StatusOK, response.Status())
		body := string(response.Body())
		assertHasMarkers(t, body, public)
		assertHasMarkers(t, body, private)
	})

	t.Run("ruler history does not return the current folder when the caller can read only an older folder", func(t *testing.T) {
		req := createRequestContextWithPerms(rule.OrgID, folderScopedReader(private.folder).Permissions, nil)
		response := ruler.RouteGetRuleVersionsByUID(req, rule.UID)
		body := string(response.Body())
		require.NotContains(t, body, public.expr)
		require.NotContains(t, body, public.label)
		require.NotContains(t, body, public.annotation)
		require.NotContains(t, body, public.receiver)
		require.NotContains(t, body, public.message)
		if response.Status() == http.StatusOK {
			var parsed apimodels.GettableRuleVersions
			require.NoError(t, json.Unmarshal(response.Body(), &parsed))
			for _, version := range parsed {
				require.NotNil(t, version.GrafanaManagedAlert)
				require.NotEqual(t, public.folder, version.GrafanaManagedAlert.NamespaceUID)
			}
		}
		versionsStillStored(t, st, rule, private)
	})

	t.Run("provisioning history hides versions from folders the caller cannot read", func(t *testing.T) {
		versions, err := svc.GetAlertRuleVersions(context.Background(), folderScopedReader(public.folder), rule.UID)
		require.NoError(t, err)
		raw, err := json.Marshal(versions)
		require.NoError(t, err)
		body := string(raw)
		assertHasMarkers(t, body, public)
		assertNoMarkers(t, body, private)
		for _, version := range versions {
			require.NotEqual(t, private.folder, version.NamespaceUID)
		}
		versionsStillStored(t, st, rule, private)
	})

	t.Run("provisioning history still returns a version whose folder the caller can read", func(t *testing.T) {
		versions, err := svc.GetAlertRuleVersions(context.Background(), folderScopedReader(public.folder, private.folder), rule.UID)
		require.NoError(t, err)
		raw, err := json.Marshal(versions)
		require.NoError(t, err)
		body := string(raw)
		assertHasMarkers(t, body, public)
		assertHasMarkers(t, body, private)
	})

	t.Run("provisioning history does not return the current folder when the caller can read only an older folder", func(t *testing.T) {
		versions, err := svc.GetAlertRuleVersions(context.Background(), folderScopedReader(private.folder), rule.UID)
		if err != nil {
			require.NotContains(t, err.Error(), public.expr)
			require.NotContains(t, err.Error(), public.receiver)
			require.NotContains(t, err.Error(), public.label)
			return
		}
		raw, err := json.Marshal(versions)
		require.NoError(t, err)
		body := string(raw)
		require.NotContains(t, body, public.expr)
		require.NotContains(t, body, public.label)
		require.NotContains(t, body, public.annotation)
		require.NotContains(t, body, public.receiver)
		require.NotContains(t, body, public.message)
		for _, version := range versions {
			require.NotEqual(t, public.folder, version.NamespaceUID)
		}
	})
}

// TestRuleVersionHistoryRouteAllowsFolderScopedReader executes the route
// authorizer for GET /api/ruler/grafana/api/v1/rule/{uid}/versions. That gate
// requires unscoped alert.rules:read and folders:read, which a reader of one
// folder satisfies. It does not inspect historical folders.
func TestRuleVersionHistoryRouteAllowsFolderScopedReader(t *testing.T) {
	api := &API{AccessControl: acimpl.ProvideAccessControl(featuremgmt.WithFeatures())}
	handler := api.authorize(http.MethodGet, "/api/ruler/grafana/api/v1/rule/{RuleUID}/versions").(func(*contextmodel.ReqContext))

	t.Run("reader of one folder passes the route gate", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/ruler/grafana/api/v1/rule/abc/versions", nil)
		ctx := &contextmodel.ReqContext{
			IsSignedIn:   true,
			SignedInUser: folderScopedReader(util.GenerateShortUID()),
			Logger:       log.New("test"),
			Context: &web.Context{
				Req:  req,
				Resp: web.NewResponseWriter(http.MethodGet, rec),
			},
		}
		handler(ctx)
		require.NotEqual(t, http.StatusForbidden, rec.Code)
		require.NotEqual(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("caller without rule read is rejected by the route gate", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/ruler/grafana/api/v1/rule/abc/versions", nil)
		ctx := &contextmodel.ReqContext{
			IsSignedIn: true,
			SignedInUser: &user.SignedInUser{
				OrgID:       1,
				Permissions: map[int64]map[string][]string{1: {}},
			},
			Logger: log.New("test"),
			Context: &web.Context{
				Req:  req,
				Resp: web.NewResponseWriter(http.MethodGet, rec),
			},
		}
		handler(ctx)
		require.Equal(t, http.StatusForbidden, rec.Code)
		require.NotContains(t, rec.Body.String(), "privhist_expr_selector")
	})
}

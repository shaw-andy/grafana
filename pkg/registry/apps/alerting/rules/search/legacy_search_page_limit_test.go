package search

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	model "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	searchv0 "github.com/grafana/grafana/pkg/apis/search/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/alertrule"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/recordingrule"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql/dualwrite"
	unifiedresource "github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/util"
	xormcore "github.com/grafana/grafana/pkg/util/xorm/core"
)

// A signed-in Viewer can POST a one-row search. The legacy backend must not
// read every stored rule body (including each rule's queries) to build that
// page, and the next page must not read them all again.
func TestLegacyRuleSearchPageDoesNotReadEveryStoredRule(t *testing.T) {
	const (
		orgID         int64 = 1
		pageSize      int64 = 1
		rulesPerKind        = 4
		queryBytes          = 4096
		allowedFolder       = "folder-viewer-can-read"
		hiddenFolder        = "folder-viewer-cannot-read"
	)

	shipped := loadShippedConfig(t)
	require.True(t, shipped.UnifiedAlerting.IsEnabled(), "unified alerting is on when the setting is empty")
	for _, gr := range []schema.GroupResource{
		alertrule.ResourceInfo.GroupResource(),
		recordingrule.ResourceInfo.GroupResource(),
	} {
		_, migrated := setting.MigratedUnifiedResources[gr.String()]
		require.Falsef(t, migrated, "%s is not in the default unified-storage migration set", gr.String())
		_, configured := shipped.UnifiedStorage[gr.String()]
		require.Falsef(t, configured, "defaults.ini must not set a unified storage mode for %s", gr.String())
	}

	sqlStore := sqlstore.NewTestStore(t)
	logger := &capturingSQLLogger{}
	sqlStore.GetEngine().SetLogger(logger)
	sqlStore.GetEngine().ShowSQL(true)

	folders := &foldertest.FakeService{ExpectedFolders: []*folder.Folder{
		{UID: allowedFolder, OrgID: orgID, Title: "Visible"},
		{UID: hiddenFolder, OrgID: orgID, Title: "Hidden"},
	}}
	ruleStore := &store.DBstore{
		SQLStore:       sqlStore,
		FolderService:  folders,
		Logger:         log.New("ngalert.dbstore.test"),
		Cfg:            setting.UnifiedAlertingSettings{BaseInterval: 10 * time.Second},
		FeatureToggles: featuremgmt.WithFeatures(),
	}

	viewerPerms := viewerRuleReadPermissions(t, allowedFolder)
	for _, action := range []string{
		accesscontrol.ActionAlertingProvisioningRead,
		accesscontrol.ActionAlertingProvisioningReadSecrets,
		accesscontrol.ActionAlertingRulesProvisioningRead,
	} {
		require.NotContains(t, viewerPerms, action, "a Viewer must not bypass folder checks")
	}
	viewer := &identity.StaticRequester{
		Type:        claims.TypeUser,
		UserID:      7,
		OrgID:       orgID,
		OrgRole:     identity.RoleViewer,
		Permissions: map[int64]map[string][]string{orgID: viewerPerms},
	}
	noAccess := &identity.StaticRequester{Type: claims.TypeUser, UserID: 8, OrgID: orgID, OrgRole: identity.RoleNone}
	ac := acimpl.ProvideAccessControlTest()
	viewerCtx := identity.WithRequester(context.Background(), viewer)
	requireDecision(t, authorizer.DecisionAllow, searchAuthorize(t, ac, viewerCtx, searchRouteAttributes()))
	requireDecision(t, authorizer.DecisionDeny, searchAuthorize(t, ac, identity.WithRequester(context.Background(), noAccess), searchRouteAttributes()))
	for _, resourceName := range []string{
		alertrule.ResourceInfo.GroupResource().Resource,
		recordingrule.ResourceInfo.GroupResource().Resource,
	} {
		requireDecision(t, authorizer.DecisionAllow, kindListAuthorize(t, ac, viewerCtx, resourceName))
		requireDecision(t, authorizer.DecisionDeny, kindListAuthorize(t, ac, identity.WithRequester(context.Background(), noAccess), resourceName))
	}

	allowedAlerts := insertRules(t, ruleStore, orgID, allowedFolder, false, rulesPerKind, queryBytes)
	allowedRecording := insertRules(t, ruleStore, orgID, allowedFolder, true, rulesPerKind, queryBytes)
	hidden := insertRules(t, ruleStore, orgID, hiddenFolder, false, rulesPerKind, queryBytes)
	allowed := map[string]struct{}{}
	for _, uid := range append(append([]string{}, allowedAlerts...), allowedRecording...) {
		allowed[uid] = struct{}{}
	}
	hiddenSet := map[string]struct{}{}
	for _, uid := range hidden {
		hiddenSet[uid] = struct{}{}
	}

	service := provisioning.NewAlertRuleService(
		ruleStore,
		fakes.NewFakeProvisioningStore(),
		folders,
		nil,
		nil,
		60,
		10,
		0,
		log.New("alerting.provisioning.test"),
		nil,
		ngac.NewRuleService(ac),
		nil,
	)
	dual := dualwrite.ProvideServiceForTests(shipped)
	for _, gr := range []schema.GroupResource{
		alertrule.ResourceInfo.GroupResource(),
		recordingrule.ResourceInfo.GroupResource(),
	} {
		unified, err := dual.ReadFromUnified(context.Background(), gr)
		require.NoError(t, err)
		require.Falsef(t, unified, "default storage mode for %s is legacy", gr.String())
	}
	legacy := NewLegacyClient(*service)
	handler := NewHandler(
		unifiedresource.NewSearchClient(dualwrite.NewSearchAdapter(dual), alertrule.ResourceInfo.GroupResource(), nil, legacy),
		unifiedresource.NewSearchClient(dualwrite.NewSearchAdapter(dual), recordingrule.ResourceInfo.GroupResource(), nil, legacy),
	)

	cases := []struct {
		name    string
		route   func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error
		body    func(continueToken string) []byte
		allowed map[string]struct{}
	}{
		{
			name:    "cross-kind search",
			route:   handler.SearchRules,
			body:    crossKindPageBody,
			allowed: allowed,
		},
		{
			name:    "alert rule search",
			route:   handler.SearchAlertRules,
			body:    perKindPageBody,
			allowed: setOf(allowedAlerts),
		},
		{
			name:    "recording rule search",
			route:   handler.SearchRecordingRules,
			body:    perKindPageBody,
			allowed: setOf(allowedRecording),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]struct{}{}
			continueToken := ""
			for page := 1; page <= 2; page++ {
				logger.reset()
				rec := httptest.NewRecorder()
				err := tc.route(viewerCtx, rec, &app.CustomRouteRequest{
					ResourceIdentifier: resource.FullIdentifier{Namespace: "default"},
					Body:               io.NopCloser(bytes.NewReader(tc.body(continueToken))),
				})
				require.NoError(t, err, rec.Body.String())
				require.Equal(t, 200, rec.Code, rec.Body.String())

				got := decodeSearchPage(t, rec.Body.Bytes())
				require.Lenf(t, got.Items, int(pageSize), "page %d returned %s", page, rec.Body.String())
				name := got.Items[0].Resource.Name
				_, ok := tc.allowed[name]
				require.Truef(t, ok, "page %d returned %q, which the caller cannot read", page, name)
				_, hiddenHit := hiddenSet[name]
				require.Falsef(t, hiddenHit, "page %d returned a rule from a folder the caller cannot read", page)
				_, dup := seen[name]
				require.Falsef(t, dup, "page %d repeated rule %q", page, name)
				seen[name] = struct{}{}

				assertAlertRuleBodyReadsAreBounded(t, logger.statements(), int(pageSize), rulesPerKind)

				require.NotEmptyf(t, got.Metadata.Continue, "page %d did not offer a next page while more readable rules exist", page)
				continueToken = got.Metadata.Continue
			}
		})
	}
}

func loadShippedConfig(t *testing.T) *setting.Cfg {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "conf", "defaults.ini")); statErr == nil {
			break
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, parent, dir, "conf/defaults.ini not found")
		dir = parent
	}
	cfg, err := setting.NewCfgFromArgs(setting.CommandLineArgs{HomePath: dir})
	require.NoError(t, err)
	return cfg
}

func viewerRuleReadPermissions(t *testing.T, folderUID string) map[string][]string {
	t.Helper()
	perms := map[string][]string{}
	var sawRuleRead bool
	for _, reg := range ngac.FixedRoleRegistrations() {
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
		for _, p := range reg.Role.Permissions {
			if p.Action == accesscontrol.ActionAlertingRuleRead {
				sawRuleRead = true
			}
			perms[p.Action] = append(perms[p.Action], p.Scope)
		}
	}
	require.True(t, sawRuleRead, "the built-in Viewer role must be able to read alert rules")
	perms[folder.ActionFoldersRead] = append(perms[folder.ActionFoldersRead], folder.ScopeFoldersProvider.GetResourceScopeUID(folderUID))
	return perms
}

func searchRouteAttributes() authorizer.AttributesRecord {
	return authorizer.AttributesRecord{Verb: "create", Resource: RouteResource, ResourceRequest: true}
}

func searchAuthorize(t *testing.T, ac accesscontrol.AccessControl, ctx context.Context, attr authorizer.Attributes) authorizer.Decision {
	t.Helper()
	decision, _, err := Authorize(ctx, ac, attr)
	require.NoError(t, err)
	return decision
}

func kindListAuthorize(t *testing.T, ac accesscontrol.AccessControl, ctx context.Context, resourceName string) authorizer.Decision {
	t.Helper()
	attr := authorizer.AttributesRecord{
		Verb:            "list",
		Resource:        resourceName,
		ResourceRequest: true,
	}
	var (
		decision authorizer.Decision
		err      error
	)
	if resourceName == recordingrule.ResourceInfo.GroupResource().Resource {
		decision, _, err = recordingrule.Authorize(ctx, ac, attr)
	} else {
		decision, _, err = alertrule.Authorize(ctx, ac, attr)
	}
	require.NoError(t, err)
	return decision
}

func requireDecision(t *testing.T, want, got authorizer.Decision) {
	t.Helper()
	require.Equal(t, want, got)
}

func insertRules(t *testing.T, ruleStore *store.DBstore, orgID int64, folderUID string, recording bool, n int, querySize int) []string {
	t.Helper()
	expr := strings.Repeat("x", querySize)
	modelJSON, err := json.Marshal(map[string]any{"refId": "A", "expr": expr})
	require.NoError(t, err)
	rules := make([]ngmodels.InsertRule, 0, n)
	uids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		uid := util.GenerateShortUID()
		uids = append(uids, uid)
		kind := "alert"
		if recording {
			kind = "recording"
		}
		rule := ngmodels.AlertRule{
			OrgID:           orgID,
			Title:           fmt.Sprintf("%s-%s-%02d", kind, folderUID, i),
			UID:             uid,
			NamespaceUID:    folderUID,
			RuleGroup:       kind + "-" + folderUID,
			RuleGroupIndex:  i,
			Condition:       "A",
			IntervalSeconds: 60,
			NoDataState:     ngmodels.NoData,
			ExecErrState:    ngmodels.ErrorErrState,
			Data: []ngmodels.AlertQuery{{
				RefID:         "A",
				DatasourceUID: "prometheus",
				Model:         modelJSON,
				RelativeTimeRange: ngmodels.RelativeTimeRange{
					From: ngmodels.Duration(10 * time.Minute),
					To:   ngmodels.Duration(0),
				},
			}},
		}
		if recording {
			rule.Record = &ngmodels.Record{Metric: fmt.Sprintf("recorded_%s_%d", folderUID, i), From: "A"}
			rule.Record.Metric = sanitizeMetric(rule.Record.Metric)
		}
		rules = append(rules, ngmodels.InsertRule{AlertRule: rule})
	}
	user := ngmodels.UserUID("viewer-search-test")
	_, err = ruleStore.InsertAlertRules(context.Background(), &user, rules)
	require.NoError(t, err)
	return uids
}

func sanitizeMetric(name string) string {
	return strings.NewReplacer("-", "_", " ", "_").Replace(name)
}

func crossKindPageBody(continueToken string) []byte {
	limit := int64(1)
	body := model.CreateSearchRulesRequestBody{Limit: &limit}
	if continueToken != "" {
		body.Continue = &continueToken
	}
	raw, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return raw
}

func perKindPageBody(continueToken string) []byte {
	body := searchv0.SearchQuery{
		TypeMeta: metav1.TypeMeta{APIVersion: searchv0.APIVERSION, Kind: searchv0.KindSearchQuery},
		Limit:    1,
		Continue: continueToken,
		Fields:   []string{fieldTitle, fieldFolder},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return raw
}

type searchPage struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []struct {
		Resource struct {
			Name string `json:"name"`
		} `json:"resource"`
	} `json:"items"`
}

func decodeSearchPage(t *testing.T, raw []byte) searchPage {
	t.Helper()
	var page searchPage
	require.NoError(t, json.Unmarshal(raw, &page), string(raw))
	return page
}

func setOf(ids []string) map[string]struct{} {
	out := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		out[id] = struct{}{}
	}
	return out
}

var (
	alertRuleBodySelect = regexp.MustCompile(`(?is)\bselect\b([\s\S]*?)\bfrom\b\s+[` + "`" + `"]?alert_rule[` + "`" + `"]?\b`)
	dataColumn          = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])[` + "`" + `"]?data[` + "`" + `"]?(?:[^a-z0-9_]|$)`)
	limitClause         = regexp.MustCompile(`(?i)\blimit\s+(\d+)`)
)

func assertAlertRuleBodyReadsAreBounded(t *testing.T, statements []string, pageSize, storedRules int) {
	t.Helper()
	require.Greater(t, storedRules, pageSize)
	sawBody := false
	for _, stmt := range statements {
		cols, ok := alertRuleSelectList(stmt)
		if !ok || !selectsRuleBody(cols) {
			continue
		}
		sawBody = true
		match := limitClause.FindStringSubmatch(stmt)
		require.NotEmptyf(t, match, "alert rule search read stored rule queries without a row limit:\n%s", stmt)
		var limit int
		_, err := fmt.Sscan(match[1], &limit)
		require.NoError(t, err)
		// The store may read one extra row to decide whether another page exists.
		require.LessOrEqualf(t, limit, pageSize+1, "alert rule search read more stored rule queries than the requested page:\n%s", stmt)
	}
	require.Truef(t, sawBody, "alert rule search did not read rule rows from the database:\n%s", strings.Join(statements, "\n"))
}

func selectsRuleBody(cols string) bool {
	trimmed := strings.TrimSpace(cols)
	if trimmed == "*" {
		return true
	}
	return dataColumn.MatchString(cols)
}

func alertRuleSelectList(stmt string) (string, bool) {
	// Ignore the version history table; only the live rule table holds the queries a search returns.
	withoutVersions := strings.ReplaceAll(stmt, "alert_rule_version", "")
	match := alertRuleBodySelect.FindStringSubmatch(withoutVersions)
	if match == nil {
		return "", false
	}
	return match[1], true
}

type capturingSQLLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *capturingSQLLogger) reset() {
	l.mu.Lock()
	l.lines = nil
	l.mu.Unlock()
}

func (l *capturingSQLLogger) statements() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.lines))
	copy(out, l.lines)
	return out
}

func (l *capturingSQLLogger) record(format string, v ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, v...))
	l.mu.Unlock()
}

func (l *capturingSQLLogger) Debug(v ...any)                {}
func (l *capturingSQLLogger) Debugf(string, ...any)         {}
func (l *capturingSQLLogger) Error(v ...any)                {}
func (l *capturingSQLLogger) Errorf(string, ...any)         {}
func (l *capturingSQLLogger) Info(v ...any)                 {}
func (l *capturingSQLLogger) Infof(format string, v ...any) { l.record(format, v...) }
func (l *capturingSQLLogger) Warn(v ...any)                 {}
func (l *capturingSQLLogger) Warnf(string, ...any)          {}
func (l *capturingSQLLogger) Level() xormcore.LogLevel      { return xormcore.LOG_INFO }
func (l *capturingSQLLogger) SetLevel(xormcore.LogLevel)    {}
func (l *capturingSQLLogger) ShowSQL(...bool)               {}
func (l *capturingSQLLogger) IsShowSQL() bool               { return true }

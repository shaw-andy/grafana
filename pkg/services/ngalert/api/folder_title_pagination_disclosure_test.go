package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/open-feature/go-sdk/openfeature/memprovider"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
	tutil "github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"

	. "github.com/grafana/grafana/pkg/services/ngalert/api/prometheus"
)

const (
	hiddenRootTitle   = "ProjectOrion"
	hiddenParentTitle = "TeamHidden"
	visibleChildTitle = "VisibleAlerts"
	hiddenRootUID     = "hidden-root"
	hiddenParentUID   = "hidden-parent"
	visibleChildUID   = "visible-child"
)

// TestFolderTitleDisclosureInGroupNextToken guards the Prometheus rules pagination
// token. A caller who can read alert rules in a nested folder, but not an ancestor,
// must not learn ancestor titles from groupNextToken. The file field is the path
// already computed for that caller and is the comparison point.
func TestIntegrationFolderTitleDisclosureInGroupNextToken(t *testing.T) {
	tutil.SkipIntegrationTestInShortMode(t)

	const orgID int64 = 1
	ctx := context.Background()

	folders := newPermissionAwareFolderService()
	folders.AddFolder(&folder.Folder{OrgID: orgID, UID: hiddenRootUID, Title: hiddenRootTitle})
	folders.AddFolder(&folder.Folder{OrgID: orgID, UID: hiddenParentUID, Title: hiddenParentTitle, ParentUID: hiddenRootUID})
	folders.AddFolder(&folder.Folder{OrgID: orgID, UID: visibleChildUID, Title: visibleChildTitle, ParentUID: hiddenParentUID})

	_, serviceUser := identity.WithServiceIdentity(ctx, orgID, identity.WithServiceIdentityName("ngalert"))
	serviceFolders, err := folders.GetFolders(ctx, folder.GetFoldersQuery{
		OrgID:        orgID,
		UIDs:         []string{visibleChildUID},
		WithFullpath: true,
		SignedInUser: serviceUser,
		MetadataOnly: true,
	})
	require.NoError(t, err)
	require.Len(t, serviceFolders, 1)
	require.Contains(t, serviceFolders[0].Fullpath, hiddenRootTitle)
	require.Contains(t, serviceFolders[0].Fullpath, hiddenParentTitle)

	viewer := viewerOfChildFolder(orgID)
	viewerFolders, err := folders.GetFolders(ctx, folder.GetFoldersQuery{
		OrgID:            orgID,
		WithFullpath:     true,
		WithFullpathUIDs: true,
		SignedInUser:     viewer,
		MetadataOnly:     true,
	})
	require.NoError(t, err)
	require.Len(t, viewerFolders, 1)
	require.Equal(t, visibleChildUID, viewerFolders[0].UID)
	require.Equal(t, visibleChildTitle, viewerFolders[0].Fullpath)
	require.NotContains(t, viewerFolders[0].Fullpath, hiddenRootTitle)
	require.NotContains(t, viewerFolders[0].Fullpath, hiddenParentTitle)

	cfg := setting.NewCfg()
	cfg.UnifiedAlerting.BaseInterval = time.Second
	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	ruleStore := &store.DBstore{
		Cfg:            cfg.UnifiedAlerting,
		FeatureToggles: featuremgmt.WithFeatures(),
		SQLStore:       sqlStore,
		Logger:         log.New("ngalert.folder-title-test"),
		FolderService:  folders,
		Bus:            bus.ProvideBus(tracing.InitializeTracerForTest()),
	}

	gen := ngmodels.RuleGen.With(
		ngmodels.RuleGen.WithOrgID(orgID),
		ngmodels.RuleGen.WithIntervalMatching(cfg.UnifiedAlerting.BaseInterval),
		ngmodels.RuleGen.WithNamespaceUID(visibleChildUID),
	)
	inserted, err := ruleStore.InsertAlertRules(ctx, &ngmodels.AlertingUserUID, []ngmodels.InsertRule{
		{AlertRule: gen.With(gen.WithGroupName("alpha"), gen.WithTitle("rule-alpha")).Generate()},
		{AlertRule: gen.With(gen.WithGroupName("beta"), gen.WithTitle("rule-beta")).Generate()},
	})
	require.NoError(t, err)
	require.Len(t, inserted, 2)

	api := newRuleStatusAPI(t, ruleStore)

	t.Run("group limit token hides ancestor titles", func(t *testing.T) {
		enableFolderFullpathSort(t, true)
		assertRulesPageHidesAncestors(t, api, viewer, "/api/v1/rules?group_limit=1")
	})

	t.Run("rule limit token hides ancestor titles", func(t *testing.T) {
		enableFolderFullpathSort(t, true)
		assertRulesPageHidesAncestors(t, api, viewer, "/api/v1/rules?rule_limit=1")
	})

	t.Run("token stays free of ancestor titles after a rule update", func(t *testing.T) {
		enableFolderFullpathSort(t, true)
		existing, err := ruleStore.GetAlertRuleByUID(ctx, &ngmodels.GetAlertRuleByUIDQuery{OrgID: orgID, UID: inserted[0].UID})
		require.NoError(t, err)
		edited := ngmodels.CopyRule(existing)
		edited.Title = "rule-alpha-edited"
		require.NoError(t, ruleStore.UpdateAlertRules(ctx, &ngmodels.AlertingUserUID, []ngmodels.UpdateRule{{
			Existing: existing,
			New:      *edited,
		}}))
		assertRulesPageHidesAncestors(t, api, viewer, "/api/v1/rules?group_limit=1")
	})

	t.Run("token stays free of ancestor titles after folder path backfill", func(t *testing.T) {
		enableFolderFullpathSort(t, true)
		require.NoError(t, sqlStore.WithDbSession(ctx, func(sess *db.Session) error {
			_, err := sess.Exec("UPDATE alert_rule SET folder_fullpath = '' WHERE org_id = ? AND namespace_uid = ?", orgID, visibleChildUID)
			return err
		}))
		require.NoError(t, ruleStore.UpdateFolderFullpathsForFolders(ctx, orgID, []string{visibleChildUID}))
		assertRulesPageHidesAncestors(t, api, viewer, "/api/v1/rules?group_limit=1")
	})

	t.Run("sort flag off does not reveal ancestor titles", func(t *testing.T) {
		enableFolderFullpathSort(t, false)
		assertRulesPageHidesAncestors(t, api, viewer, "/api/v1/rules?group_limit=1")
	})
}

func assertRulesPageHidesAncestors(t *testing.T, api *PrometheusSrv, viewer *user.SignedInUser, rawURL string) {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	c := &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: viewer,
	}

	resp := api.RouteGetRuleStatuses(c)
	require.Equal(t, http.StatusOK, resp.Status(), string(resp.Body()))

	var result apimodels.RuleResponse
	require.NoError(t, json.Unmarshal(resp.Body(), &result))
	require.Equal(t, "success", result.Status, result.Error)
	require.NotEmpty(t, result.Data.RuleGroups)
	require.NotEmpty(t, result.Data.NextToken, "a second group must produce a continuation token")

	for _, group := range result.Data.RuleGroups {
		require.NotContains(t, group.File, hiddenRootTitle)
		require.NotContains(t, group.File, hiddenParentTitle)
		require.Equal(t, visibleChildTitle, group.File)
	}

	body := string(resp.Body())
	require.NotContains(t, body, hiddenRootTitle)
	require.NotContains(t, body, hiddenParentTitle)

	cursor, err := ngmodels.DecodeGroupCursor(result.Data.NextToken)
	if err != nil {
		require.NotContains(t, result.Data.NextToken, hiddenRootTitle)
		require.NotContains(t, result.Data.NextToken, hiddenParentTitle)
		return
	}
	require.NotContains(t, cursor.FolderFullpath, hiddenRootTitle)
	require.NotContains(t, cursor.FolderFullpath, hiddenParentTitle)
	require.NotContains(t, cursor.NamespaceUID, hiddenRootTitle)
	require.NotContains(t, cursor.RuleGroup, hiddenParentTitle)
}

func newRuleStatusAPI(t *testing.T, ruleStore *store.DBstore) *PrometheusSrv {
	t.Helper()
	fakeAIM := NewFakeAlertInstanceManager(t)
	return NewPrometheusSrv(
		log.NewNopLogger(),
		fakeAIM,
		NewInMemoryRuleMutator(newFakeSchedulerReader(t).setupStates(fakeAIM), fakeAIM),
		ruleStore,
		ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
		fakes.NewFakeProvisioningStore(),
	)
}

func enableFolderFullpathSort(t *testing.T, enabled bool) {
	t.Helper()
	variant := "disabled"
	if enabled {
		variant = "enabled"
	}
	require.NoError(t, openfeature.SetProviderAndWait(memprovider.NewInMemoryProvider(map[string]memprovider.InMemoryFlag{
		featuremgmt.FlagAlertingRuleGroupSortByFolderFullpath: {
			Key:            featuremgmt.FlagAlertingRuleGroupSortByFolderFullpath,
			DefaultVariant: variant,
			Variants: map[string]any{
				"enabled":  true,
				"disabled": false,
			},
		},
	})))
	t.Cleanup(func() {
		_ = openfeature.SetProviderAndWait(openfeature.NoopProvider{})
	})
}

func viewerOfChildFolder(orgID int64) *user.SignedInUser {
	childScope := folder.ScopeFoldersProvider.GetResourceScopeUID(visibleChildUID)
	return &user.SignedInUser{
		OrgID: orgID,
		Permissions: map[int64]map[string][]string{
			orgID: {
				folder.ActionFoldersRead:               {childScope},
				accesscontrol.ActionAlertingRuleRead:   {childScope},
				accesscontrol.ActionAlertingRuleUpdate: {childScope},
			},
		},
	}
}

// permissionAwareFolderService applies the folder-read check used by the folder
// service and search index, then builds full paths the same way an unreadable
// parent stops the walk: the parent is absent from the readable set.
type permissionAwareFolderService struct {
	*foldertest.FakeService
}

func newPermissionAwareFolderService() *permissionAwareFolderService {
	return &permissionAwareFolderService{FakeService: foldertest.NewFakeService()}
}

func (s *permissionAwareFolderService) GetFolders(_ context.Context, q folder.GetFoldersQuery) ([]*folder.Folder, error) {
	if q.SignedInUser == nil || q.SignedInUser.IsNil() {
		return nil, folder.ErrBadRequest.Errorf("missing signed in user")
	}
	folderPermissions := q.SignedInUser.GetPermissions()[folder.ActionFoldersRead]
	if len(folderPermissions) == 0 && !q.SignedInUser.GetIsGrafanaAdmin() {
		return nil, nil
	}

	filter := make(map[string]struct{}, len(q.UIDs))
	for _, uid := range q.UIDs {
		filter[uid] = struct{}{}
	}

	readable := make(map[string]*folder.Folder)
	relations := make(map[string]string)
	for _, f := range s.ExpectedFolders {
		if f == nil || f.OrgID != q.OrgID || !folderReadableBy(q.SignedInUser, f.UID) {
			continue
		}
		cp := *f
		cp.Fullpath = ""
		cp.FullpathUIDs = ""
		readable[f.UID] = &cp
		relations[f.UID] = f.ParentUID
	}

	hits := make([]*folder.Folder, 0, len(readable))
	for _, f := range readable {
		if len(filter) > 0 {
			if _, ok := filter[f.UID]; !ok {
				continue
			}
		}
		if q.WithFullpath || q.WithFullpathUIDs {
			if err := fillFolderFullpath(f, relations, readable); err != nil {
				return nil, err
			}
		}
		hits = append(hits, f)
	}
	return hits, nil
}

func folderReadableBy(user identity.Requester, uid string) bool {
	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(uid)
	return accesscontrol.EvalPermission(folder.ActionFoldersRead, scope).Evaluate(user.GetPermissions())
}

func fillFolderFullpath(f *folder.Folder, relations map[string]string, folderMap map[string]*folder.Folder) error {
	titles := []string{escapeFolderTitle(f.Title)}
	uids := []string{f.UID}
	seen := map[string]bool{}
	currentUID := f.UID
	for currentUID != "" {
		if seen[currentUID] {
			return folder.ErrCircularReference.Errorf("circular reference detected for folder %s", currentUID)
		}
		seen[currentUID] = true
		parentUID, exists := relations[currentUID]
		if !exists || parentUID == "" {
			break
		}
		parent, exists := folderMap[parentUID]
		if !exists {
			break
		}
		titles = append(titles, escapeFolderTitle(parent.Title))
		uids = append(uids, parent.UID)
		currentUID = parent.UID
	}
	f.Fullpath = strings.Join(util.Reverse(titles), "/")
	f.FullpathUIDs = strings.Join(util.Reverse(uids), "/")
	return nil
}

func escapeFolderTitle(title string) string {
	title = strings.ReplaceAll(title, "\\", "\\\\")
	return strings.ReplaceAll(title, "/", "\\/")
}

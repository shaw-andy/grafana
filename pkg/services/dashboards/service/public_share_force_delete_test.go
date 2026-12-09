package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"

	dashboardv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	dashk8s "github.com/grafana/grafana/pkg/services/dashboards/service/client"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/publicdashboards"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// placeholderPublicAccessToken is an obvious placeholder, not a live credential.
const placeholderPublicAccessToken = "00000000-0000-4000-8000-000000000001"

const testOrgID int64 = 1

const (
	forceDeleteFolderUID = "fldforce1"
	otherFolderUID       = "fldother1"
	readableDashUID      = "dashread1"
	hiddenDashUID        = "dashhide1"
	writableDashUID      = "dashwrit1"
)

// permAwareDashboardK8s is the dashboard apiserver stand-in used by folder force
// delete. Search keeps a hit only when the caller may read that dashboard, and
// Delete refuses unless the caller may delete that same dashboard. Both checks
// use the verb-to-action mapping and the dashboard-or-folder scope rules the
// product applies on this path.
type permAwareDashboardK8s struct {
	ac        accesscontrol.AccessControl
	store     *publicdashboards.PublicDashboardStoreImpl
	testOrgID int64
	parents   map[string]string
	dashes    map[string]*storedDash
	shared    map[string]struct{}
	order     []string
}

type storedDash struct {
	uid       string
	title     string
	folderUID string
	deleted   bool
}

func (h *permAwareDashboardK8s) GetNamespace(int64) string { return "default" }

func (h *permAwareDashboardK8s) Get(context.Context, string, int64, v1.GetOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected dashboard get")
}

func (h *permAwareDashboardK8s) GetWithPreferredAPIVersion(ctx context.Context, name string, testOrgID int64, options v1.GetOptions, _ string, subresource ...string) (*unstructured.Unstructured, error) {
	return h.Get(ctx, name, testOrgID, options, subresource...)
}

func (h *permAwareDashboardK8s) Create(context.Context, *unstructured.Unstructured, int64, v1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected dashboard create")
}

func (h *permAwareDashboardK8s) Update(context.Context, *unstructured.Unstructured, int64, v1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected dashboard update")
}

func (h *permAwareDashboardK8s) Patch(context.Context, string, types.PatchType, []byte, int64, v1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected dashboard patch")
}

func (h *permAwareDashboardK8s) DeleteCollection(context.Context, int64, v1.ListOptions) error {
	return errors.New("unexpected dashboard delete collection")
}

func (h *permAwareDashboardK8s) List(context.Context, int64, v1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, errors.New("unexpected dashboard list")
}

func (h *permAwareDashboardK8s) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, errors.New("unexpected dashboard stats")
}

func (h *permAwareDashboardK8s) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return map[string]*user.User{}, nil
}

func (h *permAwareDashboardK8s) Search(ctx context.Context, _ int64, in *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	folders := folderFilter(in)
	var rows []*resourcepb.ResourceSearchRow
	for _, uid := range h.order {
		dash := h.dashes[uid]
		if dash.deleted {
			continue
		}
		if len(folders) > 0 {
			if _, ok := folders[dash.folderUID]; !ok {
				continue
			}
		}
		allowed, err := h.allowed(ctx, utils.VerbGet, dash.uid)
		if err != nil {
			return nil, err
		}
		if !allowed {
			continue
		}
		rows = append(rows, &resourcepb.ResourceSearchRow{
			Key: &resourcepb.ResourceKey{Name: dash.uid},
			Values: []*resourcepb.ResourceSearchValue{
				{FieldIndex: 0, StringValues: []string{dash.title}},
				{FieldIndex: 1, StringValues: []string{dash.folderUID}},
			},
		})
	}
	return &resourcepb.ResourceSearchResponse{
		ResultFormat: resourcepb.ResourceSearchRequest_FIELD_VALUES,
		TotalHits:    int64(len(rows)),
		Fields: []*resourcepb.ResourceSearchField{
			{Name: resource.SEARCH_FIELD_TITLE, Type: resourcepb.ResourceSearchField_STRING},
			{Name: resource.SEARCH_FIELD_FOLDER, Type: resourcepb.ResourceSearchField_STRING},
		},
		Rows: rows,
	}, nil
}

func (h *permAwareDashboardK8s) Delete(ctx context.Context, name string, _ int64, _ v1.DeleteOptions) error {
	allowed, err := h.allowed(ctx, utils.VerbDelete, name)
	if err != nil {
		return err
	}
	if !allowed {
		removed, err := h.shareRemoved(ctx, name)
		if err != nil {
			return err
		}
		if removed {
			return fmt.Errorf("public share for dashboard %s was removed before dashboard delete was denied", name)
		}
		return apierrors.NewForbidden(schema.GroupResource{Group: dashboardv0.GROUP, Resource: "dashboards"}, name, errors.New("access denied"))
	}
	h.dashes[name].deleted = true
	return nil
}

func (h *permAwareDashboardK8s) allowed(ctx context.Context, verb, name string) (bool, error) {
	requester, err := identity.GetRequester(ctx)
	if err != nil {
		return false, err
	}
	dash, ok := h.dashes[name]
	if !ok {
		return false, apierrors.NewNotFound(schema.GroupResource{Group: dashboardv0.GROUP, Resource: "dashboards"}, name)
	}
	action, ok := dashboardVerbAction(verb)
	if !ok {
		return false, fmt.Errorf("unsupported dashboard verb %s", verb)
	}
	scopes := dashboardAuthzScopes(name, dash.folderUID, h.parents)
	return h.ac.Evaluate(ctx, requester, accesscontrol.EvalPermission(action, scopes...))
}

func (h *permAwareDashboardK8s) shareRemoved(ctx context.Context, dashboardUID string) (bool, error) {
	if _, ok := h.shared[dashboardUID]; !ok {
		return false, nil
	}
	row, err := h.store.FindByDashboardUid(ctx, h.testOrgID, dashboardUID)
	if err != nil {
		return false, err
	}
	return row == nil, nil
}

func dashboardVerbAction(verb string) (string, bool) {
	switch verb {
	case utils.VerbGet, utils.VerbList, utils.VerbWatch:
		return dashboards.ActionDashboardsRead, true
	case utils.VerbDelete, utils.VerbDeleteCollection:
		return dashboards.ActionDashboardsDelete, true
	default:
		return "", false
	}
}

// dashboardAuthzScopes matches the scopes a dashboard delete or read is checked
// against: the dashboard uid, its folder, and that folder's parents.
func dashboardAuthzScopes(dashboardUID, folderUID string, parents map[string]string) []string {
	scopes := []string{dashboards.ScopeDashboardsProvider.GetResourceScopeUID(dashboardUID)}
	seen := map[string]struct{}{}
	for folderUID != "" {
		if _, ok := seen[folderUID]; ok {
			break
		}
		seen[folderUID] = struct{}{}
		scopes = append(scopes, folder.ScopeFoldersProvider.GetResourceScopeUID(folderUID))
		folderUID = parents[folderUID]
	}
	return scopes
}

func folderFilter(in *resourcepb.ResourceSearchRequest) map[string]struct{} {
	folders := map[string]struct{}{}
	if in == nil || in.Options == nil {
		return folders
	}
	for _, field := range in.Options.Fields {
		if field.Key != resource.SEARCH_FIELD_FOLDER {
			continue
		}
		if field.Operator != string(selection.In) && field.Operator != string(selection.Equals) {
			continue
		}
		for _, value := range field.Values {
			folders[value] = struct{}{}
		}
	}
	return folders
}

var _ dashk8s.K8sHandlerWithFallback = (*permAwareDashboardK8s)(nil)

type forceDeleteEnv struct {
	ac      accesscontrol.AccessControl
	store   *publicdashboards.PublicDashboardStoreImpl
	view    publicdashboards.Service
	k8s     *permAwareDashboardK8s
	dashSvc *DashboardServiceImpl
}

func newForceDeleteEnv(t *testing.T, ac accesscontrol.AccessControl) *forceDeleteEnv {
	t.Helper()
	sqlStore, cfg := sqlstore.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	features := featuremgmt.WithFeatures()
	store := publicdashboards.ProvideStore(sqlStore, cfg, features).(*publicdashboards.PublicDashboardStoreImpl)
	wrapper := publicdashboards.ProvideServiceWrapper(store)
	k8s := &permAwareDashboardK8s{
		ac:        ac,
		store:     store,
		testOrgID: testOrgID,
		parents:   map[string]string{},
		dashes:    map[string]*storedDash{},
		shared:    map[string]struct{}{},
	}
	dashSvc := &DashboardServiceImpl{
		cfg:                    setting.NewCfg(),
		log:                    log.New("test.dashboard-service"),
		ac:                     ac,
		publicDashboardService: wrapper,
		k8sclient:              k8s,
	}
	view := publicdashboards.ProvideService(cfg, features, store, nil, nil, ac, wrapper, nil, nil)
	return &forceDeleteEnv{ac: ac, store: store, view: view, k8s: k8s, dashSvc: dashSvc}
}

func (e *forceDeleteEnv) addDashboard(t *testing.T, dashboardUID, folderUID, token string) {
	t.Helper()
	e.k8s.dashes[dashboardUID] = &storedDash{uid: dashboardUID, title: dashboardUID, folderUID: folderUID}
	e.k8s.order = append(e.k8s.order, dashboardUID)
	e.k8s.shared[dashboardUID] = struct{}{}
	_, err := e.store.Create(context.Background(), publicdashboards.SavePublicDashboardCommand{
		PublicDashboard: publicdashboards.PublicDashboard{
			Uid:          "pub" + dashboardUID,
			DashboardUid: dashboardUID,
			OrgId:        testOrgID,
			IsEnabled:    true,
			TimeSettings: &publicdashboards.TimeSettings{},
			Share:        publicdashboards.PublicShareType,
			AccessToken:  token,
			CreatedBy:    1,
			CreatedAt:    time.Now().UTC(),
		},
	})
	require.NoError(t, err)
	require.True(t, publicdashboards.IsValidAccessToken(token))
}

func (e *forceDeleteEnv) forceDelete(ctx context.Context, user identity.Requester, folderUIDs ...string) error {
	// Folder force delete (forceDeleteRules) calls this through deleteChildrenInFolder.
	return e.dashSvc.DeleteInFolders(ctx, testOrgID, folderUIDs, user)
}

func signedIn(perms map[string][]string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:      7,
		OrgID:       testOrgID,
		Login:       "folder-deleter",
		Permissions: map[int64]map[string][]string{testOrgID: perms},
	}
}

func callerContext(user *user.SignedInUser) context.Context {
	return identity.WithRequester(context.Background(), user)
}

func TestForceDeleteFolderKeepsPublicShareWhenDashboardDeleteIsDenied(t *testing.T) {
	ac := acimpl.ProvideAccessControlTest()
	env := newForceDeleteEnv(t, ac)
	env.addDashboard(t, readableDashUID, forceDeleteFolderUID, placeholderPublicAccessToken)
	env.addDashboard(t, hiddenDashUID, otherFolderUID, "00000000-0000-4000-8000-000000000002")

	caller := signedIn(map[string][]string{
		folder.ActionFoldersDelete:      {folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID)},
		dashboards.ActionDashboardsRead: {folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID)},
	})
	ctx := callerContext(caller)

	canDeleteDashboard, err := ac.Evaluate(ctx, caller, accesscontrol.EvalPermission(
		dashboards.ActionDashboardsDelete,
		dashboardAuthzScopes(readableDashUID, forceDeleteFolderUID, nil)...,
	))
	require.NoError(t, err)
	require.False(t, canDeleteDashboard)

	canWritePublicShare, err := ac.Evaluate(ctx, caller, accesscontrol.EvalPermission(
		publicdashboards.ActionDashboardsPublicWrite,
		dashboards.ScopeDashboardsProvider.GetResourceScopeUID(readableDashUID),
	))
	require.NoError(t, err)
	require.False(t, canWritePublicShare)

	err = env.forceDelete(ctx, caller, forceDeleteFolderUID)
	require.False(t, env.k8s.dashes[readableDashUID].deleted)
	require.False(t, env.k8s.dashes[hiddenDashUID].deleted)
	requirePublicShare(t, env, hiddenDashUID, "00000000-0000-4000-8000-000000000002")
	requirePublicShare(t, env, readableDashUID, placeholderPublicAccessToken)
	require.Error(t, err)
}

func TestForceDeleteFolderKeepsPublicShareWhenDeleteSucceedsWithoutPublicWrite(t *testing.T) {
	ac := acimpl.ProvideAccessControlTest()
	env := newForceDeleteEnv(t, ac)
	env.addDashboard(t, readableDashUID, forceDeleteFolderUID, placeholderPublicAccessToken)

	caller := signedIn(map[string][]string{
		folder.ActionFoldersDelete:        {folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID)},
		dashboards.ActionDashboardsRead:   {folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID)},
		dashboards.ActionDashboardsDelete: {folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID)},
	})
	ctx := callerContext(caller)

	canWritePublicShare, err := ac.Evaluate(ctx, caller, accesscontrol.EvalPermission(
		publicdashboards.ActionDashboardsPublicWrite,
		dashboards.ScopeDashboardsProvider.GetResourceScopeUID(readableDashUID),
	))
	require.NoError(t, err)
	require.False(t, canWritePublicShare)

	err = env.forceDelete(ctx, caller, forceDeleteFolderUID)
	require.NoError(t, err)
	require.True(t, env.k8s.dashes[readableDashUID].deleted)
	requirePublicShare(t, env, readableDashUID, placeholderPublicAccessToken)
}

func TestForceDeleteFolderRemovesOnlyTheAuthorizedPublicShare(t *testing.T) {
	ac := acimpl.ProvideAccessControlTest()
	env := newForceDeleteEnv(t, ac)
	writableToken := "00000000-0000-4000-8000-000000000003"
	env.addDashboard(t, writableDashUID, forceDeleteFolderUID, writableToken)
	env.addDashboard(t, readableDashUID, forceDeleteFolderUID, placeholderPublicAccessToken)

	caller := signedIn(map[string][]string{
		folder.ActionFoldersDelete: {folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID)},
		dashboards.ActionDashboardsRead: {
			folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID),
		},
		dashboards.ActionDashboardsDelete: {
			dashboards.ScopeDashboardsProvider.GetResourceScopeUID(writableDashUID),
		},
		publicdashboards.ActionDashboardsPublicWrite: {
			dashboards.ScopeDashboardsProvider.GetResourceScopeUID(writableDashUID),
		},
	})
	ctx := callerContext(caller)

	err := env.forceDelete(ctx, caller, forceDeleteFolderUID)
	require.True(t, env.k8s.dashes[writableDashUID].deleted)
	require.False(t, env.k8s.dashes[readableDashUID].deleted)
	requirePublicShare(t, env, readableDashUID, placeholderPublicAccessToken)
	requirePublicShareGone(t, env, writableDashUID, writableToken)
	require.Error(t, err)
}

func TestForceDeleteFolderRevokesDashboardDeleteBeforeTheShareIsRemoved(t *testing.T) {
	inner := acimpl.ProvideAccessControlTest()
	ac := &revokeDeleteAfterRead{inner: inner, readsUntilRevoke: 1}
	env := newForceDeleteEnv(t, ac)
	env.addDashboard(t, readableDashUID, forceDeleteFolderUID, placeholderPublicAccessToken)

	caller := signedIn(map[string][]string{
		folder.ActionFoldersDelete:        {folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID)},
		dashboards.ActionDashboardsRead:   {folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID)},
		dashboards.ActionDashboardsDelete: {dashboards.ScopeDashboardsProvider.GetResourceScopeUID(readableDashUID)},
		publicdashboards.ActionDashboardsPublicWrite: {
			dashboards.ScopeDashboardsProvider.GetResourceScopeUID(readableDashUID),
		},
	})
	ctx := callerContext(caller)

	couldDelete, err := inner.Evaluate(ctx, caller, accesscontrol.EvalPermission(
		dashboards.ActionDashboardsDelete,
		dashboards.ScopeDashboardsProvider.GetResourceScopeUID(readableDashUID),
	))
	require.NoError(t, err)
	require.True(t, couldDelete)

	err = env.forceDelete(ctx, caller, forceDeleteFolderUID)
	require.False(t, env.k8s.dashes[readableDashUID].deleted)
	require.GreaterOrEqual(t, ac.reads, 1)
	require.True(t, ac.revoked)
	requirePublicShare(t, env, readableDashUID, placeholderPublicAccessToken)
	require.Error(t, err)
}

func TestForceDeleteFolderRemovesPublicShareWhenDeleteAndPublicWriteSucceed(t *testing.T) {
	ac := acimpl.ProvideAccessControlTest()
	env := newForceDeleteEnv(t, ac)
	env.addDashboard(t, writableDashUID, forceDeleteFolderUID, placeholderPublicAccessToken)

	caller := signedIn(map[string][]string{
		folder.ActionFoldersDelete:      {folder.ScopeFoldersProvider.GetResourceScopeUID(forceDeleteFolderUID)},
		dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsProvider.GetResourceScopeUID(writableDashUID)},
		dashboards.ActionDashboardsDelete: {
			dashboards.ScopeDashboardsProvider.GetResourceScopeUID(writableDashUID),
		},
		publicdashboards.ActionDashboardsPublicWrite: {
			dashboards.ScopeDashboardsProvider.GetResourceScopeUID(writableDashUID),
		},
	})

	err := env.forceDelete(callerContext(caller), caller, forceDeleteFolderUID)
	require.NoError(t, err)
	require.True(t, env.k8s.dashes[writableDashUID].deleted)
	requirePublicShareGone(t, env, writableDashUID, placeholderPublicAccessToken)
}

func requirePublicShare(t *testing.T, env *forceDeleteEnv, dashboardUID, token string) {
	t.Helper()
	ctx := context.Background()
	row, err := env.store.FindByDashboardUid(ctx, testOrgID, dashboardUID)
	require.NoError(t, err)
	require.NotNil(t, row)
	require.Equal(t, dashboardUID, row.DashboardUid)

	found, err := env.view.FindByAccessToken(ctx, token)
	require.NoError(t, err)
	require.Equal(t, dashboardUID, found.DashboardUid)

	exists, err := env.view.ExistsEnabledByAccessToken(ctx, token)
	require.NoError(t, err)
	require.True(t, exists)
}

func requirePublicShareGone(t *testing.T, env *forceDeleteEnv, dashboardUID, token string) {
	t.Helper()
	ctx := context.Background()
	row, err := env.store.FindByDashboardUid(ctx, testOrgID, dashboardUID)
	require.NoError(t, err)
	require.Nil(t, row)

	_, err = env.view.FindByAccessToken(ctx, token)
	require.ErrorIs(t, err, publicdashboards.ErrPublicDashboardNotFound)

	exists, err := env.view.ExistsEnabledByAccessToken(ctx, token)
	require.NoError(t, err)
	require.False(t, exists)
}

// revokeDeleteAfterRead allows dashboards:delete until the caller has been
// allowed to read readsUntilRevoke dashboards, then denies delete. A check
// that ran before the read and is reused for the delete must not remove the share.
type revokeDeleteAfterRead struct {
	inner            *acimpl.AccessControl
	readsUntilRevoke int
	reads            int
	revoked          bool
}

func (r *revokeDeleteAfterRead) Evaluate(ctx context.Context, user identity.Requester, evaluator accesscontrol.Evaluator) (bool, error) {
	action := evaluator.String()
	if r.revoked && action == dashboards.ActionDashboardsDelete {
		return false, nil
	}
	allowed, err := r.inner.Evaluate(ctx, user, evaluator)
	if err != nil {
		return false, err
	}
	if allowed && action == dashboards.ActionDashboardsRead {
		r.reads++
		if r.reads >= r.readsUntilRevoke {
			r.revoked = true
		}
	}
	return allowed, nil
}

func (r *revokeDeleteAfterRead) RegisterScopeAttributeResolver(prefix string, resolver accesscontrol.ScopeAttributeResolver) {
	r.inner.RegisterScopeAttributeResolver(prefix, resolver)
}

func (r *revokeDeleteAfterRead) WithoutResolvers() accesscontrol.AccessControl {
	return r
}

func (r *revokeDeleteAfterRead) InvalidateResolverCache(testOrgID int64, scope string) {
	r.inner.InvalidateResolverCache(testOrgID, scope)
}

func TestDashboardVerbActionMatchesRBACMapping(t *testing.T) {
	read, ok := dashboardVerbAction(utils.VerbGet)
	require.True(t, ok)
	require.Equal(t, dashboards.ActionDashboardsRead, read)
	del, ok := dashboardVerbAction(utils.VerbDelete)
	require.True(t, ok)
	require.Equal(t, dashboards.ActionDashboardsDelete, del)

	scopes := dashboardAuthzScopes("dash", "child", map[string]string{"child": "parent"})
	require.True(t, slices.Contains(scopes, dashboards.ScopeDashboardsProvider.GetResourceScopeUID("dash")))
	require.True(t, slices.Contains(scopes, folder.ScopeFoldersProvider.GetResourceScopeUID("child")))
	require.True(t, slices.Contains(scopes, folder.ScopeFoldersProvider.GetResourceScopeUID("parent")))
}

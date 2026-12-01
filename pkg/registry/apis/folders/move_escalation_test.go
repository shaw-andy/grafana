package folders

import (
	"context"
	"testing"
	"time"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/admission"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	authlib "github.com/grafana/authlib/types"

	foldersv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/authz"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
	dashboardsvc "github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	moveNamespace = "default"
	moveOrgID     = int64(1)
	folderA       = "folder-a"
	folderB       = "folder-b"
	folderC       = "folder-c"
	folderOther   = "folder-other"
	dashInA       = "dash-in-a"
	dashOther     = "dash-other"
)

// contentOp is a folder-scoped action the folders API does not include in the
// Viewer/Editor/Admin tier. group, resource, verb, and parent are the check the
// product sends for an object that lives in the moved folder.
type contentOp struct {
	name        string
	action      string
	scopeFolder string
	group       string
	resource    string
	subresource string
	verb        string
	object      string
	parent      string
}

func TestFolderMoveRejectsContentActionsInheritedFromDestination(t *testing.T) {
	// Actions granted on B, or on C (an ancestor of B), and not on A.
	// Recording rules and rule sequences use the alert.rules actions.
	// Silence delete is an alert.silences write.
	ops := []contentOp{
		{name: "dashboard delete", action: dashboardsvc.ActionDashboardsDelete, scopeFolder: folderB, group: dashboardGroup, resource: "dashboards", verb: utils.VerbDelete, object: dashInA, parent: folderA},
		{name: "dashboard create", action: dashboardsvc.ActionDashboardsCreate, scopeFolder: folderB, group: dashboardGroup, resource: "dashboards", verb: utils.VerbCreate, parent: folderA},
		{name: "library panel update", action: "library.panels:write", scopeFolder: folderB, group: dashboardGroup, resource: "librarypanels", verb: utils.VerbUpdate, object: "lib-in-a", parent: folderA},
		{name: "library panel delete", action: "library.panels:delete", scopeFolder: folderB, group: dashboardGroup, resource: "librarypanels", verb: utils.VerbDelete, object: "lib-in-a", parent: folderA},
		{name: "library panel create via ancestor", action: "library.panels:create", scopeFolder: folderC, group: dashboardGroup, resource: "librarypanels", verb: utils.VerbCreate, parent: folderA},
		{name: "variable update", action: "variables:write", scopeFolder: folderB, group: dashboardGroup, resource: "variables", verb: utils.VerbUpdate, object: "var-in-a", parent: folderA},
		{name: "variable delete", action: "variables:delete", scopeFolder: folderB, group: dashboardGroup, resource: "variables", verb: utils.VerbDelete, object: "var-in-a", parent: folderA},
		{name: "annotation update", action: "annotations:write", scopeFolder: folderB, group: dashboardGroup, resource: "dashboards", subresource: "annotations", verb: utils.VerbUpdate, object: dashInA, parent: folderA},
		{name: "annotation delete", action: "annotations:delete", scopeFolder: folderB, group: dashboardGroup, resource: "dashboards", subresource: "annotations", verb: utils.VerbDelete, object: dashInA, parent: folderA},
		{name: "alert rule update", action: "alert.rules:write", scopeFolder: folderB, group: alertRulesGroup, resource: "alertrules", verb: utils.VerbUpdate, object: "rule-in-a", parent: folderA},
		{name: "alert rule delete", action: "alert.rules:delete", scopeFolder: folderB, group: alertRulesGroup, resource: "alertrules", verb: utils.VerbDelete, object: "rule-in-a", parent: folderA},
		{name: "alert rule create", action: "alert.rules:create", scopeFolder: folderB, group: alertRulesGroup, resource: "alertrules", verb: utils.VerbCreate, parent: folderA},
		{name: "recording rule update", action: "alert.rules:write", scopeFolder: folderB, group: alertRulesGroup, resource: "recordingrules", verb: utils.VerbUpdate, object: "rec-in-a", parent: folderA},
		{name: "rule sequence delete", action: "alert.rules:delete", scopeFolder: folderB, group: alertRulesGroup, resource: "rulesequences", verb: utils.VerbDelete, object: "seq-in-a", parent: folderA},
		{name: "silence update", action: "alert.silences:write", scopeFolder: folderB, group: notificationsGroup, resource: "silences", verb: utils.VerbUpdate, object: "silence-in-a", parent: folderA},
		{name: "silence delete", action: "alert.silences:write", scopeFolder: folderB, group: notificationsGroup, resource: "silences", verb: utils.VerbDelete, object: "silence-in-a", parent: folderA},
		{name: "notebook update", action: "notebooks:write", scopeFolder: folderB, group: dashboardGroup, resource: "notebooks", verb: utils.VerbUpdate, object: "nb-in-a", parent: folderA},
		{name: "notebook delete", action: "notebooks:delete", scopeFolder: folderB, group: dashboardGroup, resource: "notebooks", verb: utils.VerbDelete, object: "nb-in-a", parent: folderA},
	}

	folderPerms := []accesscontrol.Permission{
		scopedPerm(folder.ActionFoldersRead, folderA),
		scopedPerm(folder.ActionFoldersWrite, folderA),
		scopedPerm(folder.ActionFoldersDelete, folderA),
		scopedPerm(folder.ActionFoldersCreate, folderB),
	}
	// Slots the permission store already holds. Element writes below are visible
	// to later checks. Two leading slots are the matching dashboard-write case.
	const matchSlots = 2
	perms := make([]accesscontrol.Permission, len(folderPerms)+matchSlots+len(ops))
	copy(perms, folderPerms)
	for i := len(folderPerms); i < len(perms); i++ {
		perms[i] = scopedPerm("unused:noop", folderB)
	}

	folders := []store.Folder{
		{UID: folderA},
		{UID: folderB, ParentUID: new(folderC)},
		{UID: folderC},
		{UID: folderOther},
	}
	client := newInProcRBACClient(t, perms, folders)
	requester := moveRequester()

	// Editor on A and folder create on B, with no extra content action.
	require.NoError(t, validateFolderMove(t, client, requester))

	// Dashboard write held on both folders is the same tier and the same action.
	perms[len(folderPerms)] = scopedPerm(dashboardsvc.ActionDashboardsWrite, folderA)
	perms[len(folderPerms)+1] = scopedPerm(dashboardsvc.ActionDashboardsWrite, folderB)
	require.NoError(t, validateFolderMove(t, client, requester))

	for i := range ops {
		perms[len(folderPerms)+matchSlots+i] = scopedPerm(ops[i].action, ops[i].scopeFolder)
	}

	for _, op := range ops {
		t.Run(op.name+" denied before the move", func(t *testing.T) {
			require.False(t, contentAllowed(t, client, requester, op), "action %s must not apply inside %s yet", op.action, folderA)
		})
	}
	require.False(t, contentAllowed(t, client, requester, contentOp{
		group: dashboardGroup, resource: "dashboards", verb: utils.VerbUpdate, object: dashOther, parent: folderOther,
	}), "a dashboard outside the moved folder must stay denied")

	// Folder tier stays Editor. The destination still grants content actions
	// the moved folder does not, including one that sits on an ancestor of B.
	moveErr := validateFolderMove(t, client, requester)

	// The parent annotation the move would have stored.
	folders[0].ParentUID = new(folderB)
	for _, op := range ops {
		t.Run(op.name+" allowed once A is under B", func(t *testing.T) {
			require.True(t, contentAllowed(t, client, requester, op), "action %s must follow the new parent of %s", op.action, folderA)
		})
	}
	require.False(t, contentAllowed(t, client, requester, contentOp{
		group: dashboardGroup, resource: "dashboards", verb: utils.VerbUpdate, object: dashOther, parent: folderOther,
	}), "moving folder A must not authorize a dashboard in another folder")

	legacyParents := map[string][]*folder.Folder{}
	assertLegacyContent(t, requester, legacyParents, false)
	legacyParents[folderA] = []*folder.Folder{{UID: folderB, ParentUID: folderC}, {UID: folderC}}
	assertLegacyContent(t, requester, legacyParents, true)

	require.Error(t, moveErr, "moving folder A under folder B must be rejected when the destination grants content actions the source does not")
	require.ErrorContains(t, moveErr, "folders.accessEscalation")
}

func scopedPerm(action, folderUID string) accesscontrol.Permission {
	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(folderUID)
	kind, attribute, identifier := accesscontrol.SplitScope(scope)
	return accesscontrol.Permission{
		Action:     action,
		Scope:      scope,
		Kind:       kind,
		Attribute:  attribute,
		Identifier: identifier,
	}
}

func moveRequester() *user.SignedInUser {
	scopeB := folder.ScopeFoldersProvider.GetResourceScopeUID(folderB)
	return &user.SignedInUser{
		UserID:    1,
		UserUID:   "user-1",
		OrgID:     moveOrgID,
		Namespace: moveNamespace,
		// Session users have no access token. The post-auth hook copies the
		// service delegated permissions so the authz client will ask RBAC.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
		Permissions: map[int64]map[string][]string{
			moveOrgID: {
				dashboardsvc.ActionDashboardsDelete: {scopeB},
				"alert.rules:write":                 {scopeB},
				"alert.rules:delete":                {scopeB},
				"alert.silences:write":              {scopeB},
			},
		},
	}
}

// newInProcRBACClient is the in-process authz client the folders API uses:
// authlib checks delegated permissions, then the RBAC service evaluates the user.
func newInProcRBACClient(t *testing.T, perms []accesscontrol.Permission, folders []store.Folder) authlib.AccessClient {
	t.Helper()
	svc := rbac.NewTestService("user-1", perms, folders)
	channel := &inprocgrpc.Channel{}
	authenticate := func(ctx context.Context) (context.Context, error) {
		ctx = authlib.WithAuthInfo(ctx, authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				Namespace:   "*",
				Permissions: []string{"authz.grafana.app/userpermissions:get"},
			},
		}))
		return ctx, nil
	}
	channel.WithServerUnaryInterceptor(grpcAuth.UnaryServerInterceptor(authenticate))
	authzv1.RegisterAuthzServiceServer(channel, svc)
	return authzlib.NewClient(channel, authzlib.WithCacheClientOption(&authz.NoopCache{}))
}

func validateFolderMove(t *testing.T, client authlib.AccessClient, requester *user.SignedInUser) error {
	t.Helper()
	oldObj := moveFolder(folderA, folder.GeneralFolderUID, "Folder A")
	newObj := moveFolder(folderA, folderB, "Folder A")
	storage := grafanarest.NewMockStorage(t)
	storage.On("Get", mock.Anything, folderB, mock.Anything).Return(
		moveFolder(folderB, folderC, "Folder B"), nil).Maybe()
	storage.On("Get", mock.Anything, folderC, mock.Anything).Return(
		moveFolder(folderC, folder.GeneralFolderUID, "Folder C"), nil).Maybe()

	maxDepth := setting.NewCfg().MaxNestedFolderDepth
	if maxDepth < 4 {
		maxDepth = 4
	}
	builder := &FolderAPIBuilder{
		storage:              storage,
		accessClient:         client,
		parents:              newParentsGetter(storage, maxDepth),
		searcher:             &mockSearchClient{},
		maxNestedFolderDepth: maxDepth,
	}
	ctx := identity.WithRequester(context.Background(), requester)
	return builder.Validate(ctx, admission.NewAttributesRecord(
		newObj,
		oldObj,
		foldersv1.SchemeGroupVersion.WithKind("folder"),
		moveNamespace,
		folderA,
		foldersv1.SchemeGroupVersion.WithResource("folders"),
		"",
		admission.Update,
		nil,
		false,
		requester,
	), nil)
}

func moveFolder(name, parent, title string) *foldersv1.Folder {
	return &foldersv1.Folder{
		Spec: foldersv1.FolderSpec{Title: title},
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   moveNamespace,
			Name:        name,
			Annotations: map[string]string{utils.AnnoKeyFolder: parent},
		},
	}
}

func contentAllowed(t *testing.T, client authlib.AccessClient, requester identity.Requester, op contentOp) bool {
	t.Helper()
	ctx := identity.WithRequester(context.Background(), requester)
	resp, err := client.BatchCheck(ctx, requester, authlib.BatchCheckRequest{
		Namespace: moveNamespace,
		Checks: []authlib.BatchCheckItem{{
			CorrelationID:      "content",
			Verb:               op.verb,
			Group:              op.group,
			Resource:           op.resource,
			Subresource:        op.subresource,
			Name:               op.object,
			Folder:             op.parent,
			FreshnessTimestamp: time.Now().Add(time.Minute),
		}},
	})
	require.NoError(t, err)
	result, ok := resp.Results["content"]
	require.True(t, ok, "missing result for %s", op.name)
	require.NoError(t, result.Error)
	return result.Allowed
}

type parentLister struct {
	folder.Service
	byUID map[string][]*folder.Folder
}

func (p parentLister) GetParents(_ context.Context, q folder.GetParentsQuery) ([]*folder.Folder, error) {
	return p.byUID[q.UID], nil
}

type dashboardInFolder struct {
	dashboardsvc.DashboardService
	folderUID string
}

func (d dashboardInFolder) GetDashboard(_ context.Context, q *dashboardsvc.GetDashboardQuery) (*dashboardsvc.Dashboard, error) {
	return &dashboardsvc.Dashboard{UID: q.UID, FolderUID: d.folderUID, OrgID: q.OrgID}, nil
}

func assertLegacyContent(t *testing.T, requester *user.SignedInUser, parents map[string][]*folder.Folder, want bool) {
	t.Helper()
	ac := acimpl.ProvideAccessControlTest()
	foldersSvc := parentLister{byUID: parents}
	prefix, resolver := folder.NewFolderUIDScopeResolver(foldersSvc)
	ac.RegisterScopeAttributeResolver(prefix, resolver)
	dashPrefix, dashResolver := dashboardsvc.NewDashboardUIDScopeResolver(dashboardInFolder{folderUID: folderA}, foldersSvc)
	ac.RegisterScopeAttributeResolver(dashPrefix, dashResolver)

	ctx := context.Background()
	checks := []accesscontrol.Evaluator{
		accesscontrol.EvalPermission(dashboardsvc.ActionDashboardsDelete, dashboardsvc.ScopeDashboardsProvider.GetResourceScopeUID(dashInA)),
		accesscontrol.EvalPermission("alert.rules:write", folder.ScopeFoldersProvider.GetResourceScopeUID(folderA)),
		accesscontrol.EvalPermission("alert.rules:delete", folder.ScopeFoldersProvider.GetResourceScopeUID(folderA)),
		accesscontrol.EvalPermission("alert.silences:write", folder.ScopeFoldersProvider.GetResourceScopeUID(folderA)),
	}
	for _, eval := range checks {
		got, err := ac.Evaluate(ctx, requester, eval)
		require.NoError(t, err)
		require.Equal(t, want, got, eval.String())
	}
}

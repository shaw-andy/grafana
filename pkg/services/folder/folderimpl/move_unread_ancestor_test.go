package folderimpl

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"testing"

	authnlib "github.com/grafana/authlib/authn"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	rbacstore "github.com/grafana/grafana/pkg/services/authz/rbac/store"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

const (
	moveOrgID   int64 = 1
	moveUserUID       = "mover"
	grandUID          = "grand"
	destUID           = "dest"
	sourceUID         = "source"
	dashUID           = "dash-1"
)

// ancestorActions are folder-scoped grants the move check has to compare.
// They are the actions whose authorization walks ancestor folders, so a grant
// on an ancestor the caller cannot open changes what that caller can do inside
// the moved folder.
var ancestorActions = []string{
	dashboards.ActionDashboardsRead,
	dashboards.ActionDashboardsWrite,
	"library.panels:read",
	"library.panels:write",
	accesscontrol.ActionAlertingRuleRead,
	accesscontrol.ActionAlertingRuleUpdate,
	"annotations:read",
	"annotations:write",
	accesscontrol.ActionVariablesRead,
	accesscontrol.ActionVariablesWrite,
	"notebooks:read",
	"notebooks:write",
	accesscontrol.ActionAlertingSilencesRead,
	accesscontrol.ActionAlertingSilencesWrite,
}

func TestMoveFolder_UnreadableAncestorSubresourceGrantIsEscalation(t *testing.T) {
	for _, action := range ancestorActions {
		t.Run(action, func(t *testing.T) {
			svc, api, usr := newMoveHarness(t, moveTree(false), map[string]bool{grandUID: true}, action)
			ctx := identity.WithRequester(context.Background(), usr)

			_, err := svc.Move(ctx, &folder.MoveFolderCommand{
				UID:          sourceUID,
				NewParentUID: destUID,
				OrgID:        moveOrgID,
				SignedInUser: usr,
			})

			// The move must be refused, and the parent link must still be the
			// one that was authorized. A check that runs after the write, or a
			// second walk that again stops where the caller is forbidden, still
			// fails this test.
			require.Error(t, err)
			require.ErrorContains(t, err, "folders.accessEscalation")
			require.Empty(t, api.updates)
		})
	}
}

func TestMoveFolder_ReadableAncestorSubresourceGrantIsAlreadyEscalation(t *testing.T) {
	svc, api, usr := newMoveHarness(t, moveTree(false), nil, dashboards.ActionDashboardsWrite)
	ctx := identity.WithRequester(context.Background(), usr)

	_, err := svc.Move(ctx, &folder.MoveFolderCommand{
		UID:          sourceUID,
		NewParentUID: destUID,
		OrgID:        moveOrgID,
		SignedInUser: usr,
	})

	require.ErrorContains(t, err, "folders.accessEscalation")
	require.Empty(t, api.updates)
}

func TestMoveFolder_NoExtraAncestorGrantIsAllowed(t *testing.T) {
	svc, api, usr := newMoveHarness(t, moveTree(false), map[string]bool{grandUID: true}, "")
	ctx := identity.WithRequester(context.Background(), usr)

	moved, err := svc.Move(ctx, &folder.MoveFolderCommand{
		UID:          sourceUID,
		NewParentUID: destUID,
		OrgID:        moveOrgID,
		SignedInUser: usr,
	})

	require.NoError(t, err)
	require.Equal(t, destUID, moved.ParentUID)
	require.Equal(t, []string{sourceUID + "->" + destUID}, api.updates)
}

func TestSubresourceGrantOnUnreadableAncestorAppliesAfterMove(t *testing.T) {
	before := newInheritanceHarness(t, false)
	after := newInheritanceHarness(t, true)
	ctx := identity.WithRequester(context.Background(), before.usr)

	// The caller's own parent walk never sees grand. The service identity,
	// which is what dashboard and alert-rule scope resolution uses, does.
	callerParents, err := before.svc.GetParents(ctx, folder.GetParentsQuery{UID: destUID, OrgID: moveOrgID})
	require.NoError(t, err)
	require.Empty(t, callerParents)

	serviceParents, err := before.svc.GetParents(identity.WithServiceIdentityContext(ctx, moveOrgID), folder.GetParentsQuery{UID: destUID, OrgID: moveOrgID})
	require.NoError(t, err)
	require.Equal(t, []string{grandUID}, folderUIDs(serviceParents))

	require.False(t, before.allowsDashboardWrite(t, ctx))
	require.False(t, before.allowsAlertRuleWrite(t, ctx))
	require.False(t, before.rbacAllows(t, ctx, "dashboard.grafana.app", "dashboards", utils.VerbUpdate, dashUID, sourceUID))
	require.False(t, before.rbacAllows(t, ctx, "dashboard.grafana.app", "librarypanels", utils.VerbUpdate, "panel-1", sourceUID))
	require.False(t, before.rbacAllows(t, ctx, "rules.alerting.grafana.app", "alertrules", utils.VerbUpdate, "rule-1", sourceUID))
	require.False(t, before.rbacAllowsSub(t, ctx, "dashboard.grafana.app", "dashboards", "annotations", utils.VerbUpdate, "ann-1", sourceUID))
	require.False(t, before.rbacAllows(t, ctx, "dashboard.grafana.app", "variables", utils.VerbUpdate, "var--"+sourceUID, sourceUID))
	require.False(t, before.rbacAllows(t, ctx, "dashboard.grafana.app", "notebooks", utils.VerbUpdate, "note-1", sourceUID))
	require.False(t, before.rbacAllows(t, ctx, "notifications.alerting.grafana.app", "silences", utils.VerbUpdate, "sil-1", sourceUID))

	require.True(t, after.allowsDashboardWrite(t, ctx))
	require.True(t, after.allowsAlertRuleWrite(t, ctx))
	require.True(t, after.rbacAllows(t, ctx, "dashboard.grafana.app", "dashboards", utils.VerbUpdate, dashUID, sourceUID))
	require.True(t, after.rbacAllows(t, ctx, "dashboard.grafana.app", "librarypanels", utils.VerbUpdate, "panel-1", sourceUID))
	require.True(t, after.rbacAllows(t, ctx, "rules.alerting.grafana.app", "alertrules", utils.VerbGet, "rule-1", sourceUID))
	require.True(t, after.rbacAllows(t, ctx, "rules.alerting.grafana.app", "alertrules", utils.VerbUpdate, "rule-1", sourceUID))
	require.True(t, after.rbacAllowsSub(t, ctx, "dashboard.grafana.app", "dashboards", "annotations", utils.VerbUpdate, "ann-1", sourceUID))
	require.True(t, after.rbacAllows(t, ctx, "dashboard.grafana.app", "variables", utils.VerbUpdate, "var--"+sourceUID, sourceUID))
	require.True(t, after.rbacAllows(t, ctx, "dashboard.grafana.app", "notebooks", utils.VerbUpdate, "note-1", sourceUID))
	require.True(t, after.rbacAllows(t, ctx, "notifications.alerting.grafana.app", "silences", utils.VerbUpdate, "sil-1", sourceUID))
}

type inheritanceHarness struct {
	svc  *Service
	usr  identity.Requester
	ac   accesscontrol.AccessControl
	rbac *rbac.Service
}

func newInheritanceHarness(t *testing.T, moved bool) inheritanceHarness {
	t.Helper()
	perms := movePermissions(
		dashboards.ActionDashboardsWrite,
		"library.panels:write",
		accesscontrol.ActionAlertingRuleRead,
		accesscontrol.ActionAlertingRuleUpdate,
		"annotations:write",
		accesscontrol.ActionVariablesWrite,
		"notebooks:write",
		accesscontrol.ActionAlertingSilencesWrite,
	)
	usr := moveUser(perms)
	api := newParentWalkClient(t, moveTree(moved), map[string]bool{grandUID: true})
	svc := newFolderService(api)
	ac := acimpl.ProvideAccessControlTest()
	ac.RegisterScopeAttributeResolver(dashboards.NewDashboardUIDScopeResolver(dashboardIn(sourceUID), svc))
	ac.RegisterScopeAttributeResolver(folder.NewFolderUIDScopeResolver(svc))

	var folders []rbacstore.Folder
	folders = append(folders, rbacstore.Folder{UID: grandUID}, rbacstore.Folder{UID: destUID, ParentUID: new(grandUID)})
	source := rbacstore.Folder{UID: sourceUID}
	if moved {
		source.ParentUID = new(destUID)
	}
	folders = append(folders, source)

	return inheritanceHarness{
		svc:  svc,
		usr:  usr,
		ac:   ac,
		rbac: rbac.NewTestService(moveUserUID, toRBACPermissions(perms), folders),
	}
}

func (h inheritanceHarness) allowsDashboardWrite(t *testing.T, ctx context.Context) bool {
	t.Helper()
	ok, err := h.ac.Evaluate(ctx, h.usr, accesscontrol.EvalPermission(
		dashboards.ActionDashboardsWrite,
		dashboards.ScopeDashboardsProvider.GetResourceScopeUID(dashUID),
	))
	require.NoError(t, err)
	return ok
}

func (h inheritanceHarness) allowsAlertRuleWrite(t *testing.T, ctx context.Context) bool {
	t.Helper()
	ok, err := h.ac.Evaluate(ctx, h.usr, accesscontrol.EvalPermission(
		accesscontrol.ActionAlertingRuleUpdate,
		folder.ScopeFoldersProvider.GetResourceScopeUID(sourceUID),
	))
	require.NoError(t, err)
	return ok
}

func (h inheritanceHarness) rbacAllows(t *testing.T, ctx context.Context, group, resource, verb, name, parent string) bool {
	t.Helper()
	return h.rbacAllowsSub(t, ctx, group, resource, "", verb, name, parent)
}

func (h inheritanceHarness) rbacAllowsSub(t *testing.T, ctx context.Context, group, resource, subresource, verb, name, parent string) bool {
	t.Helper()
	res, err := h.rbac.Check(ctx, &authzv1.CheckRequest{
		Subject:     h.usr.GetUID(),
		Namespace:   "default",
		Group:       group,
		Resource:    resource,
		Subresource: subresource,
		Verb:        verb,
		Name:        name,
		Folder:      parent,
	})
	require.NoError(t, err)
	return res.GetAllowed()
}

func newMoveHarness(t *testing.T, objs map[string]*unstructured.Unstructured, hidden map[string]bool, ancestorAction string) (*Service, *parentWalkClient, identity.Requester) {
	t.Helper()
	var extras []string
	if ancestorAction != "" {
		extras = []string{ancestorAction}
	}
	usr := moveUser(movePermissions(extras...))
	api := newParentWalkClient(t, objs, hidden)
	return newFolderService(api), api, usr
}

func newFolderService(api client.K8sHandler) *Service {
	tracer := noop.NewTracerProvider().Tracer("move-unread-ancestor")
	store := &FolderUnifiedStoreImpl{
		k8sclient:   api,
		userService: usertest.NewUserServiceFake(),
		tracer:      tracer,
	}
	return &Service{
		unifiedStore:  store,
		accessControl: acimpl.ProvideAccessControlTest(),
		log:           slog.Default(),
		tracer:        tracer,
	}
}

// movePermissions is an editor on source and the destination, plus any extra
// actions granted only on grand. The caller cannot read grand.
func movePermissions(ancestorActions ...string) map[string][]string {
	source := folder.ScopeFoldersProvider.GetResourceScopeUID(sourceUID)
	dest := folder.ScopeFoldersProvider.GetResourceScopeUID(destUID)
	grand := folder.ScopeFoldersProvider.GetResourceScopeUID(grandUID)
	perms := map[string][]string{
		folder.ActionFoldersRead:   {source, dest},
		folder.ActionFoldersWrite:  {source},
		folder.ActionFoldersCreate: {source, dest},
		folder.ActionFoldersDelete: {source},
	}
	for _, action := range ancestorActions {
		perms[action] = append(perms[action], grand)
	}
	return perms
}

func moveUser(perms map[string][]string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:    7,
		UserUID:   moveUserUID,
		OrgID:     moveOrgID,
		Namespace: "default",
		Permissions: map[int64]map[string][]string{
			moveOrgID: perms,
		},
		// Session logins have no upstream token. The auth hook fills the same
		// delegated permissions the access client checks before user RBAC.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
}

func moveTree(sourceMoved bool) map[string]*unstructured.Unstructured {
	parent := ""
	if sourceMoved {
		parent = destUID
	}
	return map[string]*unstructured.Unstructured{
		grandUID:  folderObject(grandUID, ""),
		destUID:   folderObject(destUID, grandUID),
		sourceUID: folderObject(sourceUID, parent),
	}
}

func folderObject(uid, parent string) *unstructured.Unstructured {
	meta := map[string]interface{}{
		"name":      uid,
		"namespace": "default",
	}
	if parent != "" {
		meta["annotations"] = map[string]interface{}{utils.AnnoKeyFolder: parent}
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"metadata": meta,
		"spec":     map[string]interface{}{"title": uid},
	}}
}

func toRBACPermissions(perms map[string][]string) []accesscontrol.Permission {
	out := make([]accesscontrol.Permission, 0)
	for action, scopes := range perms {
		for _, scope := range scopes {
			kind, attribute, identifier := accesscontrol.SplitScope(scope)
			out = append(out, accesscontrol.Permission{
				Action:     action,
				Scope:      scope,
				Kind:       kind,
				Attribute:  attribute,
				Identifier: identifier,
			})
		}
	}
	return out
}

func folderUIDs(parents []*folder.Folder) []string {
	uids := make([]string, 0, len(parents))
	for _, p := range parents {
		uids = append(uids, p.UID)
	}
	return uids
}

func dashboardIn(folderUID string) dashboards.DashboardService {
	ds := &dashboards.FakeDashboardService{}
	ds.On("GetDashboard", mock.Anything, mock.Anything).Return(
		func(_ context.Context, q *dashboards.GetDashboardQuery) (*dashboards.Dashboard, error) {
			return &dashboards.Dashboard{UID: q.UID, FolderUID: folderUID, OrgID: moveOrgID}, nil
		},
	)
	return ds
}

// parentWalkClient is the folder apiserver as seen by the folder store.
// Folders in hideFromCaller are forbidden for the signed-in caller and visible
// to the service identity, matching a missing folders:read grant.
type parentWalkClient struct {
	t              *testing.T
	folders        map[string]*unstructured.Unstructured
	hideFromCaller map[string]bool
	updates        []string
}

func newParentWalkClient(t *testing.T, folders map[string]*unstructured.Unstructured, hide map[string]bool) *parentWalkClient {
	t.Helper()
	if hide == nil {
		hide = map[string]bool{}
	}
	return &parentWalkClient{t: t, folders: folders, hideFromCaller: hide}
}

func (c *parentWalkClient) GetNamespace(orgID int64) string { return "default" }

func (c *parentWalkClient) Get(ctx context.Context, name string, _ int64, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	obj, ok := c.folders[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: "folder.grafana.app", Resource: "folders"}, name)
	}
	if c.hideFromCaller[name] && !identity.IsServiceIdentity(ctx) {
		return nil, &apierrors.StatusError{ErrStatus: metav1.Status{
			Code:   http.StatusForbidden,
			Reason: metav1.StatusReasonForbidden,
		}}
	}
	return obj.DeepCopy(), nil
}

func (c *parentWalkClient) Update(_ context.Context, obj *unstructured.Unstructured, _ int64, _ metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return nil, err
	}
	c.updates = append(c.updates, meta.GetName()+"->"+meta.GetFolder())
	copied := obj.DeepCopy()
	c.folders[meta.GetName()] = copied
	return copied, nil
}

func (c *parentWalkClient) Create(context.Context, *unstructured.Unstructured, int64, metav1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected create")
}

func (c *parentWalkClient) Patch(context.Context, string, k8stypes.PatchType, []byte, int64, metav1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected patch")
}

func (c *parentWalkClient) Delete(context.Context, string, int64, metav1.DeleteOptions) error {
	return fmt.Errorf("unexpected delete")
}

func (c *parentWalkClient) DeleteCollection(context.Context, int64, metav1.ListOptions) error {
	return fmt.Errorf("unexpected delete collection")
}

func (c *parentWalkClient) List(context.Context, int64, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, fmt.Errorf("unexpected list")
}

func (c *parentWalkClient) Search(context.Context, int64, *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return nil, fmt.Errorf("unexpected search")
}

func (c *parentWalkClient) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, fmt.Errorf("unexpected stats")
}

func (c *parentWalkClient) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return nil, fmt.Errorf("unexpected user lookup")
}

var _ client.K8sHandler = (*parentWalkClient)(nil)

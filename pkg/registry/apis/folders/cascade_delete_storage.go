package folders

import (
	"context"
	"errors"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/client-go/dynamic"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
	dashv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	dashboardV2beta1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v2beta1"
	foldersv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// folderTerminatingLabel is stamped on a folder once cascade deletion of its subtree has started.
const (
	folderTerminatingLabel      = "grafana.app/folder-terminating"
	folderTerminatingLabelValue = "true"
)

// childFolderPageSize bounds each search page when enumerating child folders or dashboards.
var childFolderPageSize int64 = 1000

var _ grafanarest.Storage = (*cascadeDeleteStorage)(nil)

// FolderContentsDeleter deletes the non-dashboard resources in a folder (alert rules, library
// elements) during cascade delete. Satisfied by *cleaner.ContentsCleaner; kept as an interface here
// so the cascade can be faked in tests and the cleaner package need not import the apiserver.
type FolderContentsDeleter interface {
	DeleteInFolder(ctx context.Context, namespace, folderUID string) error
}

// cascadeDeleteStorage wraps the folder storage and overrides Delete to recursively remove a
// folder's subtree; all other REST methods are promoted from the embedded storage.
type cascadeDeleteStorage struct {
	grafanarest.Storage
	searcher resourcepb.ResourceIndexClient
	// dashboardClient resolves the dashboard apiserver client; nil when none is configured, in which
	// case dashboard cleanup is skipped.
	dashboardClient func(ctx context.Context) (*dynamic.NamespaceableResourceInterface, error)
	// variableClient resolves the variable apiserver client; nil when none is configured, in which
	// case variable cleanup is skipped.
	variableClient func(ctx context.Context) (*dynamic.NamespaceableResourceInterface, error)
	// contentsDeleter removes alert rules and library elements in each folder; nil when not wired
	// (e.g. MT), in which case that cleanup is skipped.
	contentsDeleter FolderContentsDeleter
	// accessClient authorizes the requester against contained resources before the cascade; nil skips
	// the pre-flight (e.g. tests).
	accessClient authlib.AccessClient
}

// newCascadeDeleteStorage wraps store, re-exposing the watch/deletecollection interfaces the wrapper
// would otherwise hide. The wrapped store implements both (MT generic store) or neither
// (folderStorage), so one check keeps the advertised verbs unchanged.
func newCascadeDeleteStorage(store grafanarest.Storage, searcher resourcepb.ResourceIndexClient, dashboardClient func(ctx context.Context) (*dynamic.NamespaceableResourceInterface, error), variableClient func(ctx context.Context) (*dynamic.NamespaceableResourceInterface, error), contentsDeleter FolderContentsDeleter, accessClient authlib.AccessClient) grafanarest.Storage {
	base := &cascadeDeleteStorage{Storage: store, searcher: searcher, dashboardClient: dashboardClient, variableClient: variableClient, contentsDeleter: contentsDeleter, accessClient: accessClient}
	watcher, hasWatch := store.(rest.Watcher)
	collectionDeleter, hasCollectionDelete := store.(rest.CollectionDeleter)
	if hasWatch && hasCollectionDelete {
		return &struct {
			*cascadeDeleteStorage
			rest.Watcher
			rest.CollectionDeleter
		}{base, watcher, cascadeCollectionDeleter{inner: collectionDeleter}}
	}
	return base
}

// cascadeCollectionDeleter rejects forced collection deletes (which would bypass the per-folder
// cascade and orphan children/dashboards) and otherwise forwards to the wrapped store.
type cascadeCollectionDeleter struct {
	inner rest.CollectionDeleter
}

func (c cascadeCollectionDeleter) DeleteCollection(ctx context.Context, deleteValidation rest.ValidateObjectFunc, options *metav1.DeleteOptions, listOptions *metainternalversion.ListOptions) (runtime.Object, error) {
	if kubernetesFolderCascadeDeleteEnabled(ctx) && forceDeleteFromDeleteOptions(options) {
		return nil, apierrors.NewBadRequest("forced collection delete is not supported with folder cascade delete; delete folders individually")
	}
	return c.inner.DeleteCollection(ctx, deleteValidation, options, listOptions)
}

// Delete removes a folder and, when cascade delete is enabled, its entire subtree. The subtree is
// walked depth-first: each folder is stamped with a terminating label on the way down, and folders
// are deleted on the way back up once they have no remaining child folders (i.e. leaves first).
func (s *cascadeDeleteStorage) Delete(ctx context.Context, name string, deleteValidation rest.ValidateObjectFunc, options *metav1.DeleteOptions) (runtime.Object, bool, error) {
	// Delegate when the cascade flag is disabled or the user is not forcing the deletion
	if !kubernetesFolderCascadeDeleteEnabled(ctx) || !forceDeleteFromDeleteOptions(options) {
		return s.Storage.Delete(ctx, name, deleteValidation, options)
	}

	ns, err := request.NamespaceInfoFrom(ctx, true)
	if err != nil {
		return nil, false, err
	}

	// Validate and check preconditions up-front, as the requesting user, before any destructive
	// cascade.
	obj, err := s.Get(ctx, name, &metav1.GetOptions{})
	if err != nil {
		return nil, false, err
	}
	if deleteValidation != nil {
		if err := deleteValidation(ctx, obj); err != nil {
			return nil, false, err
		}
	}
	if err := checkDeletePreconditions(obj, options); err != nil {
		return nil, false, err
	}

	// Capture the requester before switching to the service identity, so the per-folder access checks
	// in the cascade run as the user rather than the service.
	user, err := identity.GetRequester(ctx)
	if err != nil {
		return nil, false, err
	}
	// Run the cascade under a service identity: searcher.Search is GET-scoped to the requester, so a
	// user authorized to force-delete the folder but not to see every contained resource would
	// otherwise enumerate (and thus delete) only the visible subset, orphaning the rest.
	cascadeCtx := identity.WithServiceIdentityContext(ctx, ns.OrgID)

	// Authorize the whole subtree as the requester before anything is mutated, recording each
	// folder's identity at authorization. The delete phase acts only on those recorded folders and
	// refuses any whose identity has changed, so the service identity never removes a folder the
	// requester was not authorized to delete.
	root, err := s.authorizeSubtree(cascadeCtx, user, ns.Value, obj, "", true)
	if err != nil {
		return nil, false, err
	}
	if err := s.verifySubtree(cascadeCtx, root, true); err != nil {
		return nil, false, err
	}
	return s.cascadeDelete(cascadeCtx, ns.Value, root, cascadeDeleteOptions(options), true)
}

// cascadeNode is a folder authorized for deletion, with the identity it had when authorized.
type cascadeNode struct {
	name     string
	uid      types.UID
	parent   string
	children []*cascadeNode
}

// matches returns a Conflict unless obj is still the folder that was authorized: the same UID under
// the same parent. Folder permissions are inherited from the parent, so a move invalidates the
// authorization decision.
func (n *cascadeNode) matches(obj runtime.Object) error {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return err
	}
	if meta.GetUID() != n.uid || meta.GetFolder() != n.parent {
		return apierrors.NewConflict(foldersv1.FolderResourceInfo.GroupResource(), n.name,
			errors.New("folder changed after it was authorized for deletion"))
	}
	return nil
}

// authorizeSubtree authorizes the requester to delete obj and everything under it, returning the
// authorized tree. Child folders are enumerated once here; the delete phase never re-lists them. A
// child that no longer exists, or whose stored parent is no longer this folder (stale index), is not
// part of the subtree and is skipped.
func (s *cascadeDeleteStorage) authorizeSubtree(ctx context.Context, user identity.Requester, namespace string, obj runtime.Object, expectedParent string, requested bool) (*cascadeNode, error) {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return nil, err
	}
	node := &cascadeNode{name: meta.GetName(), uid: meta.GetUID(), parent: meta.GetFolder()}
	if !requested && node.parent != expectedParent {
		logging.FromContext(ctx).Debug("Skipping folder no longer under its listed parent", "folder", node.name, "listed_parent", expectedParent, "parent", node.parent)
		return nil, nil
	}

	if err := s.checkFolderDeleteAccess(ctx, user, namespace, node.name, node.parent); err != nil {
		return nil, err
	}
	// Authorize the requester to delete this folder's contained resources, mirroring the per-folder
	// permissions legacy enforced (plus variables:delete when global variables are enabled).
	if err := s.checkFolderContentsAccess(ctx, user, namespace, node.name, node.parent); err != nil {
		return nil, err
	}

	children, err := s.childFolders(ctx, namespace, node.name)
	if err != nil {
		return nil, err
	}
	for _, child := range children {
		childObj, err := s.Get(ctx, child, &metav1.GetOptions{})
		if err != nil {
			// A stale or already-deleted child is skipped idempotently instead of 403-ing on an
			// un-walkable inheritance chain.
			if apierrors.IsNotFound(err) {
				continue
			}
			return nil, err
		}
		childNode, err := s.authorizeSubtree(ctx, user, namespace, childObj, node.name, false)
		if err != nil {
			return nil, err
		}
		if childNode != nil {
			node.children = append(node.children, childNode)
		}
	}
	return node, nil
}

// verifySubtree refuses the cascade before any mutation if an authorized folder changed while the
// rest of the subtree was being authorized. Children that disappeared in the meantime are skipped.
func (s *cascadeDeleteStorage) verifySubtree(ctx context.Context, node *cascadeNode, requested bool) error {
	if err := s.verifyNode(ctx, node); err != nil {
		if apierrors.IsNotFound(err) && !requested {
			return nil
		}
		return err
	}
	for _, child := range node.children {
		if err := s.verifySubtree(ctx, child, false); err != nil {
			return err
		}
	}
	return nil
}

func (s *cascadeDeleteStorage) verifyNode(ctx context.Context, node *cascadeNode) error {
	obj, err := s.Get(ctx, node.name, &metav1.GetOptions{})
	if err != nil {
		return err
	}
	return node.matches(obj)
}

// cascadeDeleteOptions returns the options reused for descendant deletes, carrying only the
// cascade-relevant fields (dry-run and grace period). Folder-specific fields like preconditions are
// dropped so they aren't applied to children, whose uid/resourceVersion differ from the root.
func cascadeDeleteOptions(options *metav1.DeleteOptions) *metav1.DeleteOptions {
	out := &metav1.DeleteOptions{}
	if options != nil {
		out.DryRun = options.DryRun
		out.GracePeriodSeconds = options.GracePeriodSeconds
	}
	return out
}

// checkDeletePreconditions enforces DeleteOptions.Preconditions (uid/resourceVersion) against obj.
func checkDeletePreconditions(obj runtime.Object, options *metav1.DeleteOptions) error {
	if options == nil || options.Preconditions == nil {
		return nil
	}
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return err
	}
	gr := foldersv1.FolderResourceInfo.GroupResource()
	pre := options.Preconditions
	if pre.UID != nil && *pre.UID != meta.GetUID() {
		return apierrors.NewConflict(gr, meta.GetName(), fmt.Errorf("precondition uid %q does not match %q", *pre.UID, meta.GetUID()))
	}
	if pre.ResourceVersion != nil && *pre.ResourceVersion != meta.GetResourceVersion() {
		return apierrors.NewConflict(gr, meta.GetName(), fmt.Errorf("precondition resourceVersion %q does not match %q", *pre.ResourceVersion, meta.GetResourceVersion()))
	}
	return nil
}

// cascadeDelete deletes the authorized folder tree depth-first (validation and authorization already
// ran in Delete). Every folder write is bound to the identity recorded at authorization.
//
// requested param marks whether we are deleting the requested folder or not. We suppress
// NotFound errors for children, since they might be already deleted or a stale search-index entry,
// but we keep the error for the user-requested folder.
func (s *cascadeDeleteStorage) cascadeDelete(ctx context.Context, namespace string, node *cascadeNode, options *metav1.DeleteOptions, requested bool) (runtime.Object, bool, error) {
	name := node.name
	if err := s.markTerminating(ctx, node, options); err != nil {
		if apierrors.IsNotFound(err) && !requested {
			return nil, false, nil
		}
		return nil, false, err
	}

	for _, child := range node.children {
		if _, _, err := s.cascadeDelete(ctx, namespace, child, options, false); err != nil {
			return nil, false, err
		}
	}

	// Contents are swept by folder UID under the service identity, so re-confirm the folder is still
	// the authorized one after the (possibly long) descent into its children.
	if err := s.verifyNode(ctx, node); err != nil {
		if apierrors.IsNotFound(err) && !requested {
			return nil, false, nil
		}
		return nil, false, err
	}

	// Remove the dashboards contained directly in this folder before deleting the folder itself.
	if err := s.deleteDashboardsInFolder(ctx, namespace, name, options); err != nil {
		return nil, false, err
	}

	// Remove the variables contained directly in this folder before deleting the folder itself.
	if err := s.deleteVariablesInFolder(ctx, namespace, name, options); err != nil {
		return nil, false, err
	}

	// Then the alert rules and library elements in this folder. Runs in the request path so a
	// failure aborts the cascade, same as the dashboard sweep above. Skipped on dry-run: the
	// RegistryService cleanups mutate the DB directly and have no dry-run mode.
	if s.contentsDeleter != nil && len(options.DryRun) == 0 {
		if err := s.contentsDeleter.DeleteInFolder(ctx, namespace, name); err != nil {
			// Surface a permission failure as 403 rather than a generic 500, so the client sees why.
			if errors.Is(err, folder.ErrAccessDenied) {
				return nil, false, apierrors.NewForbidden(foldersv1.FolderResourceInfo.GroupResource(), name, err)
			}
			return nil, false, err
		}
	} else {
		logging.FromContext(ctx).Debug("Skipping in-process alert rule and library element cleanup",
			"folder", name, "has_contents_deleter", s.contentsDeleter != nil, "dry_run", len(options.DryRun) > 0)
	}

	// Delete this folder last. NotFound is success for children (idempotent), but the requested
	// folder keeps its missing-resource error. The validation runs against the stored object inside
	// the storage delete, so a folder moved or recreated since authorization is refused.
	folderOpts := cascadeDeleteOptions(options)
	if node.uid != "" {
		uid := node.uid
		folderOpts.Preconditions = &metav1.Preconditions{UID: &uid}
	}
	obj, async, err := s.Storage.Delete(ctx, name, func(_ context.Context, obj runtime.Object) error {
		return node.matches(obj)
	}, folderOpts)
	if apierrors.IsNotFound(err) && !requested {
		return obj, async, nil
	}
	return obj, async, err
}

// deleteDashboardsInFolder deletes every dashboard in folderUID via the dashboard apiserver (so its
// hooks run). A NotFound is treated as already-done, keeping the sweep idempotent and resumable.
func (s *cascadeDeleteStorage) deleteDashboardsInFolder(ctx context.Context, namespace, folderUID string, options *metav1.DeleteOptions) error {
	svc, err := s.dashboardClient(ctx)
	if err != nil {
		return fmt.Errorf("get dashboard client: %w", err)
	}
	if svc == nil {
		// No dashboard apiserver client configured (e.g. legacy mode); nothing to clean up here.
		return nil
	}
	client := (*svc).Namespace(namespace)

	// options are already the sanitized cascade options (dry-run + grace period only).
	dashOpts := cascadeDeleteOptions(options)

	// Enumerate fully before deleting: offset paging is only valid against a stable collection, and
	// deleting mid-pagination would shift later pages and skip dashboards.
	names, err := s.dashboardsInFolder(ctx, namespace, folderUID)
	if err != nil {
		return err
	}

	for _, name := range names {
		if err := client.Delete(ctx, name, *dashOpts); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete dashboard %q: %w", name, err)
		}
	}
	return nil
}

// dashboardsInFolder lists the names of all dashboards whose grafana.app/folder annotation points at
// folderUID, paging through the search results.
func (s *cascadeDeleteStorage) dashboardsInFolder(ctx context.Context, namespace, folderUID string) ([]string, error) {
	gvr := dashv1.DashboardResourceInfo.GroupVersionResource()

	var (
		names  []string
		offset int64
	)
	for {
		resp, err := s.searcher.Search(ctx, &resourcepb.ResourceSearchRequest{
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: namespace,
					Group:     gvr.Group,
					Resource:  gvr.Resource,
				},
				Fields: []*resourcepb.Requirement{{
					Key:      resource.SEARCH_FIELD_FOLDER,
					Operator: string(selection.Equals),
					Values:   []string{folderUID},
				}},
			},
			Fields:       []string{resource.SEARCH_FIELD_NAME},
			Limit:        childFolderPageSize,
			Offset:       offset,
			ResultFormat: resourcepb.ResourceSearchRequest_FIELD_VALUES,
		})
		if err := resource.StatusErrorFromResponse(resp.GetError(), err); err != nil {
			logging.FromContext(ctx).Error("Failed to search dashboards in folder", "namespace", namespace, "folder", folderUID, "error", err)
			return nil, err
		}
		rows, err := decodeSearchRows(resp)
		if err != nil {
			return nil, fmt.Errorf("decode dashboards in folder %q: %w", folderUID, err)
		}
		if len(rows) == 0 {
			return names, nil
		}

		for _, row := range rows {
			names = append(names, row.key.Name)
		}

		// The bleve Search path drives pagination off TotalHits + offset rather than a page token.
		// Advance by the rows actually returned so a short page doesn't skip the remainder.
		offset += int64(len(rows))
		if offset >= resp.TotalHits {
			return names, nil
		}
	}
}

func (s *cascadeDeleteStorage) deleteVariablesInFolder(ctx context.Context, namespace, folderUID string, options *metav1.DeleteOptions) error {
	svc, err := s.variableClient(ctx)
	if err != nil {
		return fmt.Errorf("get variable client: %w", err)
	}
	if svc == nil {
		// No variable apiserver client configured (e.g. legacy mode); nothing to clean up here.
		return nil
	}
	client := (*svc).Namespace(namespace)

	// options are already the sanitized cascade options (dry-run + grace period only).
	varOpts := cascadeDeleteOptions(options)

	// Enumerate fully before deleting: offset paging is only valid against a stable collection, and
	// deleting mid-pagination would shift later pages and skip variables.
	names, err := s.variablesInFolder(ctx, namespace, folderUID)
	if err != nil {
		return err
	}

	for _, name := range names {
		if err := client.Delete(ctx, name, *varOpts); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete variable %q: %w", name, err)
		}
	}
	return nil
}

func (s *cascadeDeleteStorage) variablesInFolder(ctx context.Context, namespace, folderUID string) ([]string, error) {
	gvr := dashboardV2beta1.VariableResourceInfo.GroupVersionResource()

	var (
		names  []string
		offset int64
	)
	for {
		resp, err := s.searcher.Search(ctx, &resourcepb.ResourceSearchRequest{
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: namespace,
					Group:     gvr.Group,
					Resource:  gvr.Resource,
				},
				Fields: []*resourcepb.Requirement{{
					Key:      resource.SEARCH_FIELD_FOLDER,
					Operator: string(selection.Equals),
					Values:   []string{folderUID},
				}},
			},
			Fields:       []string{resource.SEARCH_FIELD_NAME},
			Limit:        childFolderPageSize,
			Offset:       offset,
			ResultFormat: resourcepb.ResourceSearchRequest_FIELD_VALUES,
		})
		if err := resource.StatusErrorFromResponse(resp.GetError(), err); err != nil {
			logging.FromContext(ctx).Error("Failed to search variables in folder", "namespace", namespace, "folder", folderUID, "error", err)
			return nil, err
		}
		rows, err := decodeSearchRows(resp)
		if err != nil {
			return nil, fmt.Errorf("decode variables in folder %q: %w", folderUID, err)
		}
		if len(rows) == 0 {
			return names, nil
		}

		for _, row := range rows {
			names = append(names, row.key.Name)
		}

		// The bleve Search path drives pagination off TotalHits + offset rather than a page token.
		// Advance by the rows actually returned so a short page doesn't skip the remainder.
		offset += int64(len(rows))
		if offset >= resp.TotalHits {
			return names, nil
		}
	}
}

// markTerminating stamps the terminating label on the folder so the in-progress subtree deletion is
// observable before its leaves are removed. It honors the delete dry-run so a dry-run folder delete
// does not actually mutate folders. The stamp is refused when the stored folder is no longer the one
// that was authorized.
func (s *cascadeDeleteStorage) markTerminating(ctx context.Context, node *cascadeNode, options *metav1.DeleteOptions) error {
	objInfo := rest.DefaultUpdatedObjectInfo(nil, func(_ context.Context, newObj, oldObj runtime.Object) (runtime.Object, error) {
		if err := node.matches(oldObj); err != nil {
			return nil, err
		}
		// With a nil base object, DefaultUpdatedObjectInfo passes a nil newObj; mutate a copy of the
		// existing folder instead.
		obj := newObj
		if obj == nil {
			obj = oldObj.DeepCopyObject()
		}
		meta, err := utils.MetaAccessor(obj)
		if err != nil {
			return nil, err
		}
		labels := meta.GetLabels()
		if labels == nil {
			labels = map[string]string{}
		}
		labels[folderTerminatingLabel] = folderTerminatingLabelValue
		meta.SetLabels(labels)
		return obj, nil
	})

	updateOpts := &metav1.UpdateOptions{}
	if options != nil {
		updateOpts.DryRun = options.DryRun
	}
	_, _, err := s.Update(ctx, node.name, objInfo, nil, nil, false, updateOpts)
	return err
}

// childFolders returns the UIDs of all direct child folders of parentUID, paging through the search
// results.
func (s *cascadeDeleteStorage) childFolders(ctx context.Context, namespace, parentUID string) ([]string, error) {
	var (
		all     []string
		offset  int64
		hasMore = true
	)

	for hasMore {
		children, more, err := getChildrenBatch(ctx, s.searcher, namespace, []string{parentUID}, childFolderPageSize, offset)
		if err != nil {
			return nil, err
		}
		all = append(all, children...)
		hasMore = more
		// Advance by the rows actually returned so a short page doesn't skip the remainder.
		offset += int64(len(children))
	}

	return all, nil
}

// Legacy folder delete gated contained resources on alert.rules:delete and folders:write; the authz
// mapper resolves the tuples below to those actions (see pkg/services/authz/rbac/mapper.go).
// variables:delete is added when global variables are enabled: the cascade deletes variables under a
// service identity, so this is the only user-level gate (same reason as the alert-rules check).
const (
	cascadeAlertRuleGroup    = "rules.alerting.grafana.app"
	cascadeAlertRuleResource = "alertrules"
)

// checkFolderDeleteAccess denies the delete unless the requester may delete folderUID itself
// (folders:delete); parentUID lets the permission resolve through inheritance. Descendants are
// deleted under a service identity, so this is the only user-level gate for each nested folder.
// No-op when no access client is wired (e.g. tests).
func (s *cascadeDeleteStorage) checkFolderDeleteAccess(ctx context.Context, user identity.Requester, namespace, folderUID, parentUID string) error {
	if s.accessClient == nil {
		return nil
	}
	folderGVR := foldersv1.FolderResourceInfo.GroupVersionResource()
	// Same General normalization as the folders:write check in checkFolderContentsAccess.
	parent := parentUID
	if parent == "" {
		parent = folder.GeneralFolderUID
	}
	resp, err := s.accessClient.Check(ctx, user, authlib.CheckRequest{
		Namespace: namespace,
		Verb:      utils.VerbDelete,
		Group:     folderGVR.Group,
		Resource:  folderGVR.Resource,
		Name:      folderUID,
	}, parent)
	if err != nil {
		return err
	}
	if !resp.Allowed {
		return apierrors.NewForbidden(foldersv1.FolderResourceInfo.GroupResource(), folderUID, folder.ErrAccessDenied)
	}
	return nil
}

type contentsAccessCheck struct {
	req    authlib.CheckRequest
	folder string
}

// checkFolderContentsAccess denies the delete unless the requester may delete the alert rules
// (alert.rules:delete) and library elements (folders:write) in folderUID; parentUID lets folder
// permissions resolve through inheritance. When global variables are enabled it also requires
// variables:delete. No-op when no access client is wired (e.g. tests).
func (s *cascadeDeleteStorage) checkFolderContentsAccess(ctx context.Context, user identity.Requester, namespace, folderUID, parentUID string) error {
	if s.accessClient == nil {
		return nil
	}
	logging.FromContext(ctx).Debug("Evaluating contained-resource delete permissions", "folder", folderUID)
	folderGVR := foldersv1.FolderResourceInfo.GroupVersionResource()
	// Root folders carry an empty parent annotation; RBAC treats "" as no folder context, so a user
	// who only inherits folders:write from General would be wrongly denied. Normalize to General.
	writeParent := parentUID
	if writeParent == "" {
		writeParent = folder.GeneralFolderUID
	}
	// One homogeneous Check per resource: a mixed-resource BatchCheck is routed back to RBAC in
	// Zanzana rollout mode, so tenants mid-rollout would be evaluated by the wrong engine.
	checks := []contentsAccessCheck{
		{authlib.CheckRequest{Namespace: namespace, Verb: utils.VerbDelete, Group: cascadeAlertRuleGroup, Resource: cascadeAlertRuleResource}, folderUID},
		{authlib.CheckRequest{Namespace: namespace, Verb: utils.VerbUpdate, Group: folderGVR.Group, Resource: folderGVR.Resource, Name: folderUID}, writeParent},
	}
	if grafanaDashboardGlobalVariablesEnabled(ctx) {
		varGVR := dashboardV2beta1.VariableResourceInfo.GroupVersionResource()
		checks = append(checks, contentsAccessCheck{
			req:    authlib.CheckRequest{Namespace: namespace, Verb: utils.VerbDelete, Group: varGVR.Group, Resource: varGVR.Resource},
			folder: folderUID,
		})
	}
	for _, c := range checks {
		resp, err := s.accessClient.Check(ctx, user, c.req, c.folder)
		if err != nil {
			return err
		}
		if !resp.Allowed {
			return apierrors.NewForbidden(foldersv1.FolderResourceInfo.GroupResource(), folderUID, folder.ErrAccessDenied)
		}
	}
	return nil
}

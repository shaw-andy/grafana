package dashboard

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	dashv2beta1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v2beta1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/ossaccesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
)

// Granting Edit on a folder stores folders:edit, which expands to the folder
// edit actions (including variables create/write/delete) on that folder's scope.
// Organization-wide variables have no folder annotation, so dashboards select
// them with the global label selector. Edit on the general folder must not be
// enough to admit one of those.
func TestGeneralFolderEditCannotAdmitOrganizationWideVariables(t *testing.T) {
	setGlobalVariablesToggle(t, true)

	generalEdit := folderEditPermissions(t, accesscontrol.GeneralFolderUID)
	otherFolderEdit := folderEditPermissions(t, "folder-a")
	adminWriter := adminVariableWriterPermissions()

	builder := &DashboardsAPIBuilder{
		accessControl:        acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		folderClientProvider: &staticHandlerProvider{handler: &variableFolderAccessHandler{}},
	}

	const (
		specName = "region"
		query    = `up{job="untrusted"}`
		custom   = "untrusted,values"
	)

	t.Run("query variable create with an empty folder is not organization-wide", func(t *testing.T) {
		variable := newQueryVariable(specName, "", query)
		admitted := admitVariable(t, builder, editorContext(generalEdit), "create", admission.Create, variable, nil)
		requireNotOrganizationWide(t, admitted, accesscontrol.GeneralFolderUID)
	})

	t.Run("named query variable create with an empty folder is not organization-wide", func(t *testing.T) {
		variable := newQueryVariable(specName, specName, query)
		admitted := admitVariable(t, builder, editorContext(generalEdit), "create", admission.Create, variable, nil)
		requireNotOrganizationWide(t, admitted, accesscontrol.GeneralFolderUID)
	})

	t.Run("custom variable create with an empty folder is not organization-wide", func(t *testing.T) {
		variable := newCustomVariable(specName, "")
		variable.Spec.CustomVariableKind.Spec.Query = custom
		admitted := admitVariable(t, builder, editorContext(generalEdit), "create", admission.Create, variable, nil)
		requireNotOrganizationWide(t, admitted, accesscontrol.GeneralFolderUID)
	})

	t.Run("update of an organization-wide query variable is rejected", func(t *testing.T) {
		oldVariable := newQueryVariable(specName, specName, "up")
		updated := newQueryVariable(specName, specName, query)
		admitted := admitVariable(t, builder, editorContext(generalEdit), "update", admission.Update, updated, oldVariable)
		require.Nil(t, admitted)
	})

	t.Run("patch of an organization-wide query variable is rejected", func(t *testing.T) {
		// JSON/merge patch is authorized with verb patch and then admitted as an update
		// of the patched object.
		oldVariable := newQueryVariable(specName, specName, "up")
		patched := newQueryVariable(specName, specName, query)
		admitted := admitVariable(t, builder, editorContext(generalEdit), "patch", admission.Update, patched, oldVariable)
		require.Nil(t, admitted)
	})

	t.Run("update of an organization-wide custom variable is rejected", func(t *testing.T) {
		oldVariable := newCustomVariable(specName, specName)
		updated := newCustomVariable(specName, specName)
		updated.Spec.CustomVariableKind.Spec.Query = custom
		admitted := admitVariable(t, builder, editorContext(generalEdit), "update", admission.Update, updated, oldVariable)
		require.Nil(t, admitted)
	})

	t.Run("delete of an organization-wide variable is rejected", func(t *testing.T) {
		existing := newQueryVariable(specName, specName, query)
		admitted := admitVariable(t, builder, editorContext(generalEdit), "delete", admission.Delete, nil, existing)
		require.Nil(t, admitted)
	})

	t.Run("edit on another folder cannot admit an organization-wide variable", func(t *testing.T) {
		variable := newQueryVariable(specName, "", query)
		admitted := admitVariable(t, builder, editorContext(otherFolderEdit), "create", admission.Create, variable, nil)
		require.Nil(t, admitted)
	})

	t.Run("general folder edit can still admit a variable in that folder", func(t *testing.T) {
		variable := newQueryVariable(specName, "", query)
		variable.SetAnnotations(map[string]string{utils.AnnoKeyFolder: accesscontrol.GeneralFolderUID})
		admitted := admitVariable(t, builder, editorContext(generalEdit), "create", admission.Create, variable, nil)
		require.NotNil(t, admitted)
		require.False(t, selectedAsOrganizationWideVariable(t, admitted))
		require.Equal(t, accesscontrol.GeneralFolderUID, folderAnnotation(t, admitted))
		require.Equal(t, query, admitted.Spec.QueryVariableKind.Spec.Query.Spec["expr"])
	})

	t.Run("admin variables writer can admit an organization-wide query variable", func(t *testing.T) {
		variable := newQueryVariable(specName, "", query)
		admitted := admitVariable(t, builder, adminContext(adminWriter), "create", admission.Create, variable, nil)
		require.NotNil(t, admitted)
		require.True(t, selectedAsOrganizationWideVariable(t, admitted))
		require.Empty(t, folderAnnotation(t, admitted))
		require.Equal(t, query, admitted.Spec.QueryVariableKind.Spec.Query.Spec["expr"])
	})

	t.Run("admin variables writer can update and delete an organization-wide variable", func(t *testing.T) {
		oldVariable := newQueryVariable(specName, specName, "up")
		updated := newQueryVariable(specName, specName, query)
		admitted := admitVariable(t, builder, adminContext(adminWriter), "update", admission.Update, updated, oldVariable)
		require.NotNil(t, admitted)
		require.True(t, selectedAsOrganizationWideVariable(t, admitted))
		require.Equal(t, query, admitted.Spec.QueryVariableKind.Spec.Query.Spec["expr"])

		admitted = admitVariable(t, builder, adminContext(adminWriter), "delete", admission.Delete, nil, oldVariable)
		require.NotNil(t, admitted)
	})
}

func TestGeneralFolderEditDeniedWhenGlobalVariablesDisabled(t *testing.T) {
	setGlobalVariablesToggle(t, false)
	builder := &DashboardsAPIBuilder{
		accessControl: acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
	}
	variable := newQueryVariable("region", "", `up{job="untrusted"}`)
	admitted := admitVariable(t, builder, editorContext(folderEditPermissions(t, accesscontrol.GeneralFolderUID)), "create", admission.Create, variable, nil)
	require.Nil(t, admitted)
}

// folderEditPermissions is the effective permission map produced by granting
// Edit on folderUID. resourcepermissions stores folders:edit on folders:uid:<uid>
// and expands it to the Edit action set, which includes variables create, write,
// and delete on that same scope. It does not include the all-folders variables
// writer grant.
func folderEditPermissions(t *testing.T, folderUID string) map[string][]string {
	t.Helper()

	actions := slices.Concat(
		ossaccesscontrol.DashboardEditActions,
		ossaccesscontrol.NotebookEditActions,
		ossaccesscontrol.FolderEditActions,
	)
	opts := resourcepermissions.Options{
		Resource:          folder.ScopeFoldersRoot,
		ResourceAttribute: "uid",
	}
	actionSets := resourcepermissions.NewActionSetService()
	actionSets.StoreActionSet(opts.GetActionSetName("Edit"), actions)

	scope := accesscontrol.Scope(folder.ScopeFoldersRoot, "uid", folderUID)
	expanded := actionSets.ExpandActionSets([]accesscontrol.Permission{{
		Action: opts.GetActionSetName("Edit"),
		Scope:  scope,
	}})

	permissions := make(map[string][]string, len(expanded))
	for _, permission := range expanded {
		permissions[permission.Action] = append(permissions[permission.Action], permission.Scope)
	}

	require.Contains(t, permissions[accesscontrol.ActionVariablesCreate], scope)
	require.Contains(t, permissions[accesscontrol.ActionVariablesWrite], scope)
	require.Contains(t, permissions[accesscontrol.ActionVariablesDelete], scope)
	for _, action := range []string{accesscontrol.ActionVariablesCreate, accesscontrol.ActionVariablesWrite, accesscontrol.ActionVariablesDelete} {
		require.NotContains(t, permissions[action], folder.ScopeFoldersAll)
	}
	return permissions
}

// adminVariableWriterPermissions matches fixed:variables:writer: variables
// create, write, and delete on every folder, which is granted to Admin.
func adminVariableWriterPermissions() map[string][]string {
	allFolders := folder.ScopeFoldersAll
	return map[string][]string{
		accesscontrol.ActionVariablesRead:   {allFolders},
		accesscontrol.ActionVariablesCreate: {allFolders},
		accesscontrol.ActionVariablesWrite:  {allFolders},
		accesscontrol.ActionVariablesDelete: {allFolders},
	}
}

func editorContext(permissions map[string][]string) context.Context {
	ctx := k8srequest.WithNamespace(context.Background(), "stacks-1")
	return identity.WithRequester(ctx, &identity.StaticRequester{
		OrgID:   1,
		UserID:  42,
		OrgRole: identity.RoleEditor,
		Permissions: map[int64]map[string][]string{
			1: permissions,
		},
	})
}

func adminContext(permissions map[string][]string) context.Context {
	ctx := k8srequest.WithNamespace(context.Background(), "stacks-1")
	return identity.WithRequester(ctx, &identity.StaticRequester{
		OrgID:   1,
		UserID:  1,
		OrgRole: identity.RoleAdmin,
		Permissions: map[int64]map[string][]string{
			1: permissions,
		},
	})
}

// admitVariable runs the apiserver order for a variable write: authorize, then
// mutate, then validate a deep copy. The object that would be stored is the
// post-mutation object, and only when both authorization and validation allow
// it. A denied request returns nil so the caller can tell the variable was not
// written.
func admitVariable(t *testing.T, builder *DashboardsAPIBuilder, ctx context.Context, verb string, op admission.Operation, obj, old *dashv2beta1.Variable) *dashv2beta1.Variable {
	t.Helper()

	name := ""
	if obj != nil {
		name = obj.GetName()
	} else if old != nil {
		name = old.GetName()
	}

	decision, _, err := builder.GetAuthorizer().Authorize(ctx, authorizer.AttributesRecord{
		ResourceRequest: true,
		Verb:            verb,
		APIGroup:        dashv2beta1.VariableResourceInfo.GroupVersionResource().Group,
		Resource:        dashv2beta1.VariableResourceInfo.GroupVersionResource().Resource,
		Name:            name,
		Namespace:       "stacks-1",
	})
	require.NoError(t, err)
	if decision != authorizer.DecisionAllow {
		return nil
	}

	var validateNew, validateOld *dashv2beta1.Variable
	if op == admission.Create || op == admission.Update {
		require.NoError(t, builder.Mutate(ctx, buildVariableAttributesForOp(op, obj, old), nil))
		validateNew = obj.DeepCopy()
	}
	if old != nil {
		validateOld = old.DeepCopy()
	}

	if err := builder.Validate(ctx, buildVariableAttributesForOp(op, validateNew, validateOld), nil); err != nil {
		require.Truef(t, apierrors.IsForbidden(err) || apierrors.IsBadRequest(err) || apierrors.IsUnauthorized(err), "admission error must refuse the write, got %v", err)
		return nil
	}
	if op == admission.Delete {
		return old
	}
	return obj
}

// selectedAsOrganizationWideVariable reports whether a variable list filtered
// with the global selector (!grafana.app/folder) would include this object.
func selectedAsOrganizationWideVariable(t *testing.T, variable *dashv2beta1.Variable) bool {
	t.Helper()
	selector, err := labels.Parse("!" + utils.AnnoKeyFolder)
	require.NoError(t, err)
	set, _, err := VariableGetAttrs(variable)
	require.NoError(t, err)
	return selector.Matches(set)
}

func folderAnnotation(t *testing.T, variable *dashv2beta1.Variable) string {
	t.Helper()
	accessor, err := utils.MetaAccessor(variable)
	require.NoError(t, err)
	return accessor.GetFolder()
}

func requireNotOrganizationWide(t *testing.T, admitted *dashv2beta1.Variable, allowedFolder string) {
	t.Helper()
	if admitted == nil {
		return
	}
	require.False(t, selectedAsOrganizationWideVariable(t, admitted))
	require.Equal(t, allowedFolder, folderAnnotation(t, admitted))
}

func newQueryVariable(variableName, metadataName, query string) *dashv2beta1.Variable {
	queryVariable := dashv2beta1.NewDashboardQueryVariableKind()
	queryVariable.Spec.Name = variableName
	queryVariable.Spec.Query.Spec = map[string]any{"expr": query}

	spec := dashv2beta1.NewVariableSpec()
	spec.QueryVariableKind = queryVariable
	return &dashv2beta1.Variable{
		ObjectMeta: metav1.ObjectMeta{Name: metadataName},
		Spec:       *spec,
	}
}

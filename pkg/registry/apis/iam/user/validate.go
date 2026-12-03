package user

import (
	"context"
	"fmt"
	"reflect"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/grafana/authlib/types"
	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

func ValidateOnCreate(ctx context.Context, userSearchClient resourcepb.ResourceIndexClient, obj *iamv0alpha1.User) error {
	requester, err := identity.GetRequester(ctx)
	if err != nil {
		return apierrors.NewUnauthorized("no identity found")
	}

	// Temporary validation that the user is not trying to create a Grafana Admin without being a Grafana Admin.
	if obj.Spec.GrafanaAdmin && !requester.GetIsGrafanaAdmin() {
		return apierrors.NewForbidden(iamv0alpha1.UserResourceInfo.GroupResource(),
			obj.Name,
			fmt.Errorf("only grafana admins can create grafana admins"))
	}

	if obj.Spec.Login == "" && obj.Spec.Email == "" {
		return apierrors.NewBadRequest("user must have either login or email")
	}

	if err := validateRole(requester, obj); err != nil {
		return err
	}

	namespace := userNamespace(ctx, requester, obj)

	if err := validateEmail(ctx, userSearchClient, namespace, obj.Name, obj.Spec.Email); err != nil {
		return err
	}

	if err := validateLogin(ctx, userSearchClient, namespace, obj.Name, obj.Spec.Login); err != nil {
		return err
	}

	return nil
}

func ValidateOnUpdate(ctx context.Context, userSearchClient resourcepb.ResourceIndexClient, oldObj, newObj *iamv0alpha1.User) error {
	requester, err := identity.GetRequester(ctx)
	if err != nil {
		return apierrors.NewUnauthorized("no identity found")
	}

	isGrafanaAdmin := requester.GetIsGrafanaAdmin()
	isServiceUser := requester.IsIdentityType(types.TypeAccessPolicy)

	if !isGrafanaAdmin {
		if newObj.Spec.Disabled != oldObj.Spec.Disabled {
			return apierrors.NewForbidden(iamv0alpha1.UserResourceInfo.GroupResource(),
				newObj.Name,
				fmt.Errorf("only grafana admins can disable or enable a user"))
		}
		if newObj.Spec.GrafanaAdmin != oldObj.Spec.GrafanaAdmin {
			return apierrors.NewForbidden(iamv0alpha1.UserResourceInfo.GroupResource(),
				newObj.Name,
				fmt.Errorf("only grafana admins can change grafana admin status"))
		}
	}

	if !newObj.Spec.Provisioned && oldObj.Spec.Provisioned {
		return apierrors.NewForbidden(iamv0alpha1.UserResourceInfo.GroupResource(),
			newObj.Name,
			fmt.Errorf("provisioned user cannot be un-provisioned"))
	}

	if !isServiceUser {
		if newObj.Spec.Provisioned && !oldObj.Spec.Provisioned {
			return apierrors.NewForbidden(iamv0alpha1.UserResourceInfo.GroupResource(),
				newObj.Name,
				fmt.Errorf("only service users can provision a user"))
		}
		if newObj.Spec.EmailVerified && !oldObj.Spec.EmailVerified {
			return apierrors.NewForbidden(iamv0alpha1.UserResourceInfo.GroupResource(),
				newObj.Name,
				fmt.Errorf("only service users can verify email"))
		}
	}

	// Only service identities or Grafana admins may update profile fields (login, email, title, etc.).
	// OrgAdmins are allowed through the RBAC gate with "org.users:write" but
	// are restricted to only role updates.
	if !isServiceUser && !isGrafanaAdmin && !onlyAllowedFieldsChanged(oldObj.Spec, newObj.Spec) {
		return apierrors.NewForbidden(iamv0alpha1.UserResourceInfo.GroupResource(),
			newObj.Name,
			fmt.Errorf("updating fields beyond org role requires service identity or grafana admin"))
	}

	if newObj.Spec.Login == "" && newObj.Spec.Email == "" {
		return apierrors.NewBadRequest("user must have either login or email")
	}

	if newObj.Spec.Role != oldObj.Spec.Role {
		if err := validateRole(requester, newObj); err != nil {
			return err
		}
	} else if newObj.Spec.Role == "" {
		return apierrors.NewBadRequest("role is required")
	} else if !identity.RoleType(newObj.Spec.Role).IsValid() {
		return apierrors.NewBadRequest(fmt.Sprintf("invalid role '%s'", newObj.Spec.Role))
	}

	namespace := userNamespace(ctx, requester, newObj)

	if newObj.Spec.Email != oldObj.Spec.Email {
		if err := validateEmail(ctx, userSearchClient, namespace, newObj.Name, newObj.Spec.Email); err != nil {
			return err
		}
	}

	if newObj.Spec.Login != oldObj.Spec.Login {
		if err := validateLogin(ctx, userSearchClient, namespace, newObj.Name, newObj.Spec.Login); err != nil {
			return err
		}
	}

	return nil
}

// allowedFieldsForNonServiceUsers lists the UserSpec fields that non-service users
// are allowed to change. Role is the only one for now. Any field NOT in this set requires a service identity to modify.
var allowedFieldsForNonServiceUsers = map[string]bool{
	"Role": true,
}

// onlyAllowedFieldsChanged iterates over all fields of UserSpec via reflection and
// returns true only if every field that changed is in the allowed set. This is
// forward-compatible: any new field added to UserSpec is automatically restricted
// to service identities without needing to update this function.
func onlyAllowedFieldsChanged(oldSpec, newSpec iamv0alpha1.UserSpec) bool {
	oldVal := reflect.ValueOf(oldSpec)
	newVal := reflect.ValueOf(newSpec)

	for i := range oldVal.NumField() {
		if allowedFieldsForNonServiceUsers[oldVal.Type().Field(i).Name] {
			continue
		}
		if !reflect.DeepEqual(oldVal.Field(i).Interface(), newVal.Field(i).Interface()) {
			return false
		}
	}
	return true
}

func validateRole(requester identity.Requester, obj *iamv0alpha1.User) error {
	if obj.Spec.Role == "" {
		return apierrors.NewBadRequest("role is required")
	}

	requestedRole := identity.RoleType(obj.Spec.Role)
	if !requestedRole.IsValid() {
		return apierrors.NewBadRequest(fmt.Sprintf("invalid role '%s'", obj.Spec.Role))
	}

	if !requester.HasRole(requestedRole) {
		return apierrors.NewForbidden(iamv0alpha1.UserResourceInfo.GroupResource(),
			obj.Name,
			fmt.Errorf("cannot assign a role higher than user's role"))
	}

	return nil
}

func validateEmail(ctx context.Context, searchClient resourcepb.ResourceIndexClient, namespace, name, email string) error {
	return validateUnique(ctx, searchClient, namespace, name, fieldEmail, email, "email")
}

func validateLogin(ctx context.Context, searchClient resourcepb.ResourceIndexClient, namespace, name, login string) error {
	return validateUnique(ctx, searchClient, namespace, name, fieldLogin, login, "login")
}

// userNamespace returns the namespace the user is stored in. The object carries
// it once the generic store has checked it against the request; the legacy store
// validates before that, so fall back to the request namespace.
func userNamespace(ctx context.Context, requester identity.Requester, obj *iamv0alpha1.User) string {
	if ns := obj.GetNamespace(); ns != "" {
		return ns
	}
	if ns := request.NamespaceValue(ctx); ns != "" {
		return ns
	}
	return requester.GetNamespace()
}

// validateUnique rejects a user whose email or login is already used by another
// user in the namespace. Legacy storage enforces this with unique columns, but
// unified-only storage relies on this check alone.
//
// The lookup runs under the service identity rather than the requester: the
// search drops users the requester cannot read, so a requester-scoped lookup
// would report a value as free while another user holds it.
func validateUnique(ctx context.Context, searchClient resourcepb.ResourceIndexClient, namespace, name, field, value, label string) error {
	nsInfo, err := types.ParseNamespace(namespace)
	if err != nil {
		return apierrors.NewInternalError(fmt.Errorf("parse namespace: %w", err))
	}
	ctx = identity.WithServiceIdentityContext(ctx, nsInfo.OrgID)

	gr := iamv0alpha1.UserResourceInfo.GroupResource()
	req := &resourcepb.ResourceSearchRequest{
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{
				Group:     gr.Group,
				Resource:  gr.Resource,
				Namespace: namespace,
			},
			Fields: []*resourcepb.Requirement{
				{
					Key:      field,
					Operator: string(selection.Equals),
					Values:   []string{value},
				},
			},
		},
		Fields:       []string{resource.SEARCH_FIELD_NAME},
		Limit:        2,
		Page:         1,
		ResultFormat: resourcepb.ResourceSearchRequest_FIELD_VALUES,
	}

	resp, err := searchClient.Search(ctx, req)
	if err != nil {
		return err
	}

	resultNames, err := userSearchResultNames(resp)
	if err != nil {
		return err
	}

	// A hit on the user itself isn't a conflict: in Mode 2 the user is written to
	// legacy storage before unified storage validates it. Any other hit, including
	// one beyond the returned page, means the value is taken.
	otherHit := slices.ContainsFunc(resultNames, func(resultName string) bool { return resultName != name })
	if otherHit || resp.GetTotalHits() > int64(len(resultNames)) {
		return apierrors.NewConflict(gr, name, fmt.Errorf("%s '%s' is already taken", label, value))
	}

	return nil
}

func userSearchResultNames(resp *resourcepb.ResourceSearchResponse) ([]string, error) {
	var names []string
	switch resp.GetResultFormat() {
	case resourcepb.ResourceSearchRequest_UNSPECIFIED, resourcepb.ResourceSearchRequest_RESOURCE_TABLE:
		for _, row := range resp.GetResults().GetRows() {
			names = append(names, row.GetKey().GetName())
		}
	case resourcepb.ResourceSearchRequest_FIELD_VALUES:
		for _, row := range resp.GetRows() {
			names = append(names, row.GetKey().GetName())
		}
	default:
		return nil, fmt.Errorf("unsupported search result format %d", resp.GetResultFormat())
	}
	return names, nil
}

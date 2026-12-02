package team

import (
	"context"
	"fmt"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	claims "github.com/grafana/authlib/types"
	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
)

// AuthorizeMembershipChange requires set_permissions (teams.permissions:write)
// on the team `name` when newObj changes spec.members or spec.externalGroups
// relative to oldObj (nil on create). teams:write and teams:create only cover
// team metadata, matching the legacy /api/teams routes.
func AuthorizeMembershipChange(ctx context.Context, ac claims.AccessClient, namespace, name string, oldObj, newObj *iamv0alpha1.Team) error {
	var oldMembers []iamv0alpha1.TeamTeamMember
	var oldGroups []string
	if oldObj != nil {
		oldMembers = oldObj.Spec.Members
		oldGroups = oldObj.Spec.ExternalGroups
	}
	if membersEqual(oldMembers, newObj.Spec.Members) && groupsEqual(oldGroups, newObj.Spec.ExternalGroups) {
		return nil
	}
	return checkSetPermissions(ctx, ac, namespace, name)
}

func checkSetPermissions(ctx context.Context, ac claims.AccessClient, namespace, name string) error {
	gr := teamResource.GroupResource()
	authInfo, ok := claims.AuthInfoFrom(ctx)
	if !ok {
		return apierrors.NewUnauthorized("no identity found")
	}
	if name == "" {
		return apierrors.NewForbidden(gr, name, fmt.Errorf("team name is required to authorize membership changes"))
	}
	if ac == nil {
		return apierrors.NewForbidden(gr, name, fmt.Errorf("no access client to authorize team membership changes"))
	}
	res, err := ac.Check(ctx, authInfo, claims.CheckRequest{
		Verb:      utils.VerbSetPermissions,
		Group:     gr.Group,
		Resource:  gr.Resource,
		Namespace: namespace,
		Name:      name,
	}, "")
	if err != nil {
		return err
	}
	if !res.Allowed {
		return apierrors.NewForbidden(gr, name, fmt.Errorf("changing team members or external groups requires team %s", utils.VerbSetPermissions))
	}
	return nil
}

func membersEqual(a, b []iamv0alpha1.TeamTeamMember) bool {
	if len(a) != len(b) {
		return false
	}
	type key struct{ kind, name string }
	byKey := make(map[key]iamv0alpha1.TeamTeamMember, len(a))
	for _, m := range a {
		byKey[key{m.Kind, m.Name}] = m
	}
	if len(byKey) != len(a) {
		return false
	}
	seen := make(map[key]struct{}, len(b))
	for _, m := range b {
		k := key{m.Kind, m.Name}
		if _, dup := seen[k]; dup {
			return false
		}
		seen[k] = struct{}{}
		have, ok := byKey[k]
		if !ok || have.Permission != m.Permission || have.External != m.External {
			return false
		}
	}
	return true
}

func groupsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as := slices.Clone(a)
	bs := slices.Clone(b)
	slices.Sort(as)
	slices.Sort(bs)
	return slices.Equal(as, bs)
}

package service

import (
	"context"
	"errors"
	"strings"

	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/dashboards/dashboardaccess"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
)

// ClaimFolderForProvisioning implements dashboards.DashboardProvisioningService.
func (dr *DashboardServiceImpl) ClaimFolderForProvisioning(ctx context.Context, f *folder.Folder, foundByTitle bool, managerIdentity string) (*folder.Folder, error) {
	ctx, span := tracer.Start(ctx, "dashboards.service.ClaimFolderForProvisioning")
	defer span.End()

	if f == nil || f.UID == "" || f.UID == folder.GeneralFolderUID {
		return f, nil
	}

	ctx, ident := identity.WithServiceIdentity(ctx, f.OrgID)

	trusted := dr.isTrustedProvisioningFolder(ctx, f)

	// Folder titles are not unique and a title lookup returns whichever match sorts first, so
	// another folder with the same title must not displace one the provisioner can trust.
	if !trusted && foundByTitle {
		sibling, err := dr.findTrustedFolderWithSameTitle(ctx, ident, f)
		if err != nil {
			return nil, err
		}
		if sibling != nil {
			f, trusted = sibling, true
		}
	}

	// Folders inherit the permissions of their ancestors. Title lookups resolve and claim every
	// ancestor first, but a folder named by UID can sit anywhere in the tree.
	if !foundByTitle {
		if err := dr.claimAncestorsForProvisioning(ctx, ident, f); err != nil {
			return nil, err
		}
	}

	if !trusted {
		if err := dr.resetProvisionedFolderPermissions(ctx, ident, f); err != nil {
			return nil, err
		}
	}

	if managerIdentity != "" && f.ManagedBy == "" {
		return dr.UpdateFolderWithManagedByAnnotation(ctx, f, managerIdentity)
	}

	return f, nil
}

// isTrustedProvisioningFolder reports whether provisioned resources may be written into f with its
// current permissions. Whoever creates a folder is granted admin on it, so a folder is trusted only
// when Grafana created it or its creator can manage the permissions of every folder in the org.
func (dr *DashboardServiceImpl) isTrustedProvisioningFolder(ctx context.Context, f *folder.Folder) bool {
	typ, _, _ := strings.Cut(f.CreatedByIdentity, ":")
	switch claims.IdentityType(typ) {
	case "", claims.TypeAccessPolicy, claims.TypeProvisioning:
		return true
	case claims.TypeUser, claims.TypeServiceAccount:
		if f.CreatedBy <= 0 {
			return false
		}
		permissions, err := dr.acService.SearchUserPermissions(ctx, f.OrgID, accesscontrol.SearchOptions{
			UserID: f.CreatedBy,
			Action: folder.ActionFoldersPermissionsWrite,
		})
		if err != nil {
			// A creator who is no longer a member of the org has no basic role to resolve.
			dr.log.Warn("Could not resolve the permissions of a provisioned folder's creator", "folderUID", f.UID, "createdBy", f.CreatedByIdentity, "error", err)
			return false
		}
		evaluator := accesscontrol.EvalPermission(folder.ActionFoldersPermissionsWrite, folder.ScopeFoldersAll)
		return evaluator.Evaluate(accesscontrol.GroupScopesByActionContext(ctx, permissions))
	default:
		return false
	}
}

func (dr *DashboardServiceImpl) findTrustedFolderWithSameTitle(ctx context.Context, ident identity.Requester, f *folder.Folder) (*folder.Folder, error) {
	hits, err := dr.folderService.SearchFolders(ctx, folder.SearchFoldersQuery{
		OrgID:           f.OrgID,
		Title:           f.Title,
		TitleExactMatch: true,
		SignedInUser:    ident,
	})
	if err != nil {
		return nil, err
	}

	for _, hit := range hits {
		if hit.UID == f.UID || !strings.EqualFold(hit.Title, f.Title) || !isSameParentFolder(hit.FolderUID, f.ParentUID) {
			continue
		}

		uid := hit.UID
		candidate, err := dr.folderService.Get(ctx, &folder.GetFolderQuery{UID: &uid, OrgID: f.OrgID, SignedInUser: ident})
		if err != nil {
			if errors.Is(err, dashboards.ErrFolderNotFound) {
				continue
			}
			return nil, err
		}

		if dr.isTrustedProvisioningFolder(ctx, candidate) {
			return candidate, nil
		}
	}

	return nil, nil
}

func (dr *DashboardServiceImpl) claimAncestorsForProvisioning(ctx context.Context, ident identity.Requester, f *folder.Folder) error {
	if folder.IsRootFolderUID(f.ParentUID) {
		return nil
	}

	parents, err := dr.folderService.GetParents(ctx, folder.GetParentsQuery{UID: f.UID, OrgID: f.OrgID})
	if err != nil {
		return err
	}

	for _, p := range parents {
		if p.UID == f.UID {
			continue
		}
		uid := p.UID
		parent, err := dr.folderService.Get(ctx, &folder.GetFolderQuery{UID: &uid, OrgID: f.OrgID, SignedInUser: ident})
		if err != nil {
			return err
		}

		if !dr.isTrustedProvisioningFolder(ctx, parent) {
			if err := dr.resetProvisionedFolderPermissions(ctx, ident, parent); err != nil {
				return err
			}
		}
	}

	return nil
}

// resetProvisionedFolderPermissions replaces the permissions of f with the ones a folder gets when
// file provisioning creates it: the Editor and Viewer basic role grants on a root folder, nothing on a
// nested folder, and no grant for the folder's creator.
func (dr *DashboardServiceImpl) resetProvisionedFolderPermissions(ctx context.Context, ident identity.Requester, f *folder.Folder) error {
	dr.log.Warn("Resetting permissions of a folder used by file provisioning whose creator cannot manage the permissions of every folder",
		"folderUID", f.UID, "folder", f.Title, "org", f.OrgID, "createdBy", f.CreatedByIdentity)

	previous, err := dr.folderPermissions.GetPermissions(ctx, ident, f.UID)
	if err != nil {
		return err
	}

	if err := dr.folderPermissions.DeleteResourcePermissions(ctx, f.OrgID, f.UID); err != nil {
		return err
	}

	if folder.IsRootFolderUID(f.ParentUID) && dr.cfg.RBAC.PermissionsOnCreation("folder") {
		if _, err := dr.folderPermissions.SetPermissions(ctx, f.OrgID, f.UID,
			accesscontrol.SetResourcePermissionCommand{BuiltinRole: string(org.RoleEditor), Permission: dashboardaccess.PERMISSION_EDIT.String()},
			accesscontrol.SetResourcePermissionCommand{BuiltinRole: string(org.RoleViewer), Permission: dashboardaccess.PERMISSION_VIEW.String()},
		); err != nil {
			return err
		}
	}

	for _, p := range previous {
		if p.UserID == 0 || p.IsInherited {
			continue
		}
		dr.acService.ClearUserPermissionCache(&user.SignedInUser{OrgID: f.OrgID, UserID: p.UserID})
		dr.acService.ClearUserPermissionCache(&user.SignedInUser{OrgID: f.OrgID, UserID: p.UserID, IsServiceAccount: true})
	}

	return nil
}

func isSameParentFolder(a, b string) bool {
	if folder.IsRootFolderUID(a) || folder.IsRootFolderUID(b) {
		return folder.IsRootFolderUID(a) && folder.IsRootFolderUID(b)
	}
	return a == b
}

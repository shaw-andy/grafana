package alerting

import (
	"context"
	"errors"
	"fmt"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/folderimpl"
	alert_models "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/util"
)

// alertRuleProvisionerManagerIdentity is the manager identity on the folders alert
// rule file provisioning creates, which marks them as managed by file provisioning.
const alertRuleProvisionerManagerIdentity = "alerting"

type AlertRuleProvisioner interface {
	Provision(ctx context.Context, files []*AlertingFile) error
}

func NewAlertRuleProvisioner(
	logger log.Logger,
	folderService folder.Service,
	dashboardProvService dashboards.DashboardProvisioningService,
	ruleService provisioning.AlertRuleService) AlertRuleProvisioner {
	return &defaultAlertRuleProvisioner{
		logger:               logger,
		folderService:        folderService,
		dashboardProvService: dashboardProvService,
		ruleService:          ruleService,
	}
}

type defaultAlertRuleProvisioner struct {
	logger               log.Logger
	folderService        folder.Service
	dashboardProvService dashboards.DashboardProvisioningService
	ruleService          provisioning.AlertRuleService
}

func (prov *defaultAlertRuleProvisioner) Provision(ctx context.Context,
	files []*AlertingFile) error {
	for _, file := range files {
		for _, group := range file.Groups {
			ctx, u := identity.WithServiceIdentity(ctx, group.OrgID)

			folderUID, err := prov.getOrCreateFolderFullpath(ctx, group.FolderFullpath, group.OrgID, prov.previousFolderUIDs(ctx, u, group.OrgID, group.Rules))
			if err != nil {
				prov.logger.Error("failed to get or create folder", "folder", group.FolderFullpath, "org", group.OrgID, "err", err)
				return err
			}
			prov.logger.Debug("provisioning alert rule group",
				"org", group.OrgID,
				"folder", group.FolderFullpath,
				"folderUID", folderUID,
				"name", group.Title)
			for _, rule := range group.Rules {
				rule.NamespaceUID = folderUID
				rule.RuleGroup = group.Title
				err = prov.provisionRule(ctx, u, rule)
				if err != nil {
					return err
				}
			}
			err = prov.ruleService.UpdateRuleGroup(ctx, u, folderUID, group.Title, group.Interval)
			if err != nil {
				return err
			}
		}
		for _, deleteRule := range file.DeleteRules {
			err := prov.ruleService.DeleteAlertRule(ctx, provisionerUser(deleteRule.OrgID), deleteRule.UID, alert_models.ProvenanceToManagerProperties(alert_models.ProvenanceFile))
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (prov *defaultAlertRuleProvisioner) provisionRule(
	ctx context.Context,
	user identity.Requester,
	rule alert_models.AlertRule) error {
	prov.logger.Debug("provisioning alert rule", "uid", rule.UID, "org", rule.OrgID)
	_, _, err := prov.ruleService.GetAlertRule(ctx, user, rule.UID)
	if err != nil && !errors.Is(err, alert_models.ErrAlertRuleNotFound) {
		return err
	} else if err != nil {
		prov.logger.Debug("creating rule", "uid", rule.UID, "org", rule.OrgID)
		// a nil user is passed in as then the quota logic will only check for
		// the organization quota since we don't have any user scope here.
		_, err = prov.ruleService.CreateAlertRule(ctx, user, rule, alert_models.ProvenanceToManagerProperties(alert_models.ProvenanceFile))
	} else {
		prov.logger.Debug("updating rule", "uid", rule.UID, "org", rule.OrgID)
		_, err = prov.ruleService.UpdateAlertRule(ctx, user, rule, alert_models.ProvenanceToManagerProperties(alert_models.ProvenanceFile))
	}
	return err
}

// previousFolderUIDs returns the UIDs, root first, of the folder that holds one of
// the rules from an earlier run and of its ancestors. Only file provisioning stores
// rules with file provenance, so the provisioner chose these folders, including
// ones it created before it marked its folders as managed by file provisioning.
func (prov *defaultAlertRuleProvisioner) previousFolderUIDs(ctx context.Context, user identity.Requester, orgID int64, rules []alert_models.AlertRule) []string {
	for _, rule := range rules {
		existing, manager, err := prov.ruleService.GetAlertRule(ctx, user, rule.UID)
		if err != nil || manager.Kind != utils.ManagerKindClassicFP { //nolint:staticcheck
			continue
		}
		parents, err := prov.folderService.GetParents(ctx, folder.GetParentsQuery{UID: existing.NamespaceUID, OrgID: orgID})
		if err != nil {
			return nil
		}
		uids := make([]string, 0, len(parents)+1)
		for _, p := range parents {
			uids = append(uids, p.UID)
		}
		return append(uids, existing.NamespaceUID)
	}
	return nil
}

func (prov *defaultAlertRuleProvisioner) getOrCreateFolderFullpath(
	ctx context.Context, folderFullpath string, orgID int64, previousUIDs []string) (string, error) {
	folderTitles := folderimpl.SplitFullpath(folderFullpath)
	if len(folderTitles) == 0 {
		return "", fmt.Errorf("invalid folder fullpath: %s", folderFullpath)
	}
	if len(previousUIDs) != len(folderTitles) {
		previousUIDs = nil
	}

	var folderUID *string
	for i := range folderTitles {
		previousUID := ""
		if previousUIDs != nil {
			previousUID = previousUIDs[i]
		}
		uid, err := prov.getOrCreateFolderByTitle(ctx, folderTitles[i], orgID, folderUID, previousUID)
		if err != nil {
			prov.logger.Error("failed to get or create folder", "folder", folderTitles[i], "org", orgID, "err", err)
			return "", err
		}
		folderUID = &uid
	}
	return *folderUID, nil
}

func (prov *defaultAlertRuleProvisioner) getOrCreateFolderByTitle(
	ctx context.Context, folderName string, orgID int64, parentUID *string, previousUID string) (string, error) {
	ctx, user := identity.WithServiceIdentity(ctx, orgID)

	// Any user who can create folders can create one with this title and keep admin
	// on it, so a title only resolves to a folder file provisioning manages. Users
	// cannot mark a folder that way.
	cmd := &folder.GetFolderQuery{
		Title:        &folderName,
		ParentUID:    parentUID,
		OrgID:        orgID,
		ManagedBy:    utils.ManagerKindClassicFP, //nolint:staticcheck
		SignedInUser: user,
	}

	cmdResult, err := prov.folderService.Get(ctx, cmd)
	if err != nil && !errors.Is(err, dashboards.ErrFolderNotFound) {
		return "", err
	}
	if err == nil && cmdResult != nil && cmdResult.ManagedBy == utils.ManagerKindClassicFP { //nolint:staticcheck
		return cmdResult.UID, nil
	}

	if previousUID != "" {
		previous, err := prov.folderService.Get(ctx, &folder.GetFolderQuery{UID: &previousUID, OrgID: orgID, SignedInUser: user})
		if err != nil && !errors.Is(err, dashboards.ErrFolderNotFound) {
			return "", err
		}
		if err == nil && previous.ManagedBy == "" && previous.Title == folderName && isSameParent(previous.ParentUID, parentUID) {
			marked, err := prov.dashboardProvService.UpdateFolderWithManagedByAnnotation(ctx, previous, alertRuleProvisionerManagerIdentity)
			if err != nil {
				return "", err
			}
			return marked.UID, nil
		}
	}

	createCmd := &folder.CreateFolderCommand{
		OrgID: orgID,
		UID:   util.GenerateShortUID(),
		Title: folderName,
	}

	if parentUID != nil {
		createCmd.ParentUID = *parentUID
	}

	f, err := prov.dashboardProvService.SaveFolderForProvisionedDashboards(ctx, createCmd, alertRuleProvisionerManagerIdentity)
	if err != nil {
		return "", err
	}

	return f.UID, nil
}

func isSameParent(folderParentUID string, parentUID *string) bool {
	if parentUID == nil {
		return folder.IsRootFolderUID(folderParentUID)
	}
	return folderParentUID == *parentUID
}

var provisionerUser = func(orgID int64) identity.Requester {
	// this user has 0 ID and therefore, organization wide quota will be applied
	return accesscontrol.BackgroundUser(
		"alert_provisioner",
		orgID,
		org.RoleAdmin,
		[]accesscontrol.Permission{
			{Action: folder.ActionFoldersRead, Scope: folder.ScopeFoldersAll},
			{Action: accesscontrol.ActionAlertingProvisioningReadSecrets},
			{Action: accesscontrol.ActionAlertingProvisioningWrite},
			{Action: accesscontrol.ActionAlertingReceiversCreate},
			{Action: accesscontrol.ActionAlertingReceiversRead, Scope: alert_models.ScopeReceiversAll},
			{Action: accesscontrol.ActionAlertingReceiversUpdate, Scope: alert_models.ScopeReceiversAll},
			{Action: accesscontrol.ActionAlertingReceiversDelete, Scope: alert_models.ScopeReceiversAll},
			// Required for updating protected fields in contact points
			{Action: accesscontrol.ActionAlertingReceiversUpdateProtected, Scope: alert_models.ScopeReceiversAll},
		},
	)
}

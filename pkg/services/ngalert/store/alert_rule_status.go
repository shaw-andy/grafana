package store

import (
	"context"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
)

// SaveAlertRuleStatus persists the serialized app-platform status subresource for a
// single rule into the alert_rule.k8s_status column.
//
// It updates only that column via raw SQL rather than the xorm alertRule bean: the
// bean's version tag would trigger optimistic-lock version bumping, and status writes
// must never bump the rule's version/updated so that spec change-detection (git sync,
// provisioning) stays blind to status churn.
func (st DBstore) SaveAlertRuleStatus(ctx context.Context, orgID int64, ruleUID string, data []byte) error {
	return st.SQLStore.WithDbSession(ctx, func(sess *db.Session) error {
		_, err := sess.Exec("UPDATE alert_rule SET k8s_status = ? WHERE org_id = ? AND uid = ?", data, orgID, ruleUID)
		return err
	})
}

// SaveAlertRuleStatusInFolder is SaveAlertRuleStatus restricted to a rule that is
// still stored in folderUID. Status writes are authorized against the rule's folder,
// so the folder is part of the update condition: a rule moved to another folder after
// it was authorized is not written. Returns models.ErrAlertRuleNotFound when no rule
// with that org, UID and folder exists.
func (st DBstore) SaveAlertRuleStatusInFolder(ctx context.Context, orgID int64, ruleUID string, folderUID string, data []byte) error {
	return st.SQLStore.WithDbSession(ctx, func(sess *db.Session) error {
		res, err := sess.Exec("UPDATE alert_rule SET k8s_status = ? WHERE org_id = ? AND uid = ? AND namespace_uid = ?", data, orgID, ruleUID, folderUID)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return models.ErrAlertRuleNotFound
		}
		return nil
	})
}

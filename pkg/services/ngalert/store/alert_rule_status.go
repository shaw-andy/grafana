package store

import (
	"context"
	"fmt"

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
//
// The write is restricted to the rule while it is in namespaceUID, the folder the caller
// authorized the write against. If the rule was moved or deleted since, nothing is written
// and a conflict error is returned.
func (st DBstore) SaveAlertRuleStatus(ctx context.Context, orgID int64, ruleUID string, namespaceUID string, data []byte) error {
	return st.SQLStore.WithTransactionalDbSession(ctx, func(sess *db.Session) error {
		res, err := sess.Exec("UPDATE alert_rule SET k8s_status = ? WHERE org_id = ? AND uid = ? AND namespace_uid = ?", data, orgID, ruleUID, namespaceUID)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected > 0 {
			return nil
		}
		// MySQL reports zero affected rows when the stored value is unchanged.
		exists, err := sess.Table("alert_rule").Where("org_id = ? AND uid = ? AND namespace_uid = ?", orgID, ruleUID, namespaceUID).Exist()
		if err != nil {
			return err
		}
		if !exists {
			return models.ErrAlertRuleConflict(ruleUID, orgID, fmt.Errorf("rule does not exist in folder %s", namespaceUID))
		}
		return nil
	})
}

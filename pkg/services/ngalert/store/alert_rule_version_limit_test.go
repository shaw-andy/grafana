package store

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log/logtest"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/setting"
	tutil "github.com/grafana/grafana/pkg/util/testutil"
)

// maxRuleVersionsWhenLimitDisabled is the most alert_rule_version rows one rule
// may keep when rule_version_record_limit is 0. The shipped default is 0, and
// deleteOldAlertRuleVersions treats that as "keep every version".
const maxRuleVersionsWhenLimitDisabled = 20

// maxAlertRuleVersionPayloadBytes is the most bytes of version payload
// (data, labels, annotations, and title) one organization may store.
const maxAlertRuleVersionPayloadBytes = 8 << 20

// versionRetentionUpdates is larger than the cap so an uncapped history fails.
const versionRetentionUpdates = 40

func TestIntegrationAlertRuleVersionRetentionBoundsEditorUpdates(t *testing.T) {
	tutil.SkipIntegrationTestInShortMode(t)

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	appCfg := setting.NewCfg()
	folderService := setupFolderService(t, sqlStore, appCfg, featuremgmt.WithFeatures())
	b := &fakeBus{}

	t.Run("zero limit still bounds versions of one rule", func(t *testing.T) {
		store, gen := newZeroLimitStore(t, sqlStore, folderService, b)
		current := insertGeneratedRule(t, store, gen)

		for i := 0; i < versionRetentionUpdates; i++ {
			before := countAlertRuleVersions(t, sqlStore, current.OrgID, current.UID)
			next := models.CopyRule(current)
			next.Labels = map[string]string{"rev": strconv.Itoa(i)}
			err := store.UpdateAlertRules(context.Background(), &models.AlertingUserUID, []models.UpdateRule{{
				Existing: current,
				New:      *next,
			}})
			after := countAlertRuleVersions(t, sqlStore, current.OrgID, current.UID)
			if err != nil {
				require.Equal(t, before, after, "a rejected update must not keep a new version row")
			} else {
				reloaded, loadErr := store.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{OrgID: current.OrgID, UID: current.UID})
				require.NoError(t, loadErr)
				current = reloaded
			}
			require.LessOrEqual(t, after, maxRuleVersionsWhenLimitDisabled)
		}
	})

	t.Run("zero limit bounds every rule updated in one call", func(t *testing.T) {
		store, gen := newZeroLimitStore(t, sqlStore, folderService, b)
		first := insertGeneratedRule(t, store, gen)
		second := insertGeneratedRule(t, store, gen)

		for i := 0; i < versionRetentionUpdates; i++ {
			beforeFirst := countAlertRuleVersions(t, sqlStore, first.OrgID, first.UID)
			beforeSecond := countAlertRuleVersions(t, sqlStore, second.OrgID, second.UID)
			nextFirst := models.CopyRule(first)
			nextSecond := models.CopyRule(second)
			nextFirst.Labels = map[string]string{"rev": strconv.Itoa(i)}
			nextSecond.Labels = map[string]string{"rev": strconv.Itoa(i)}
			err := store.UpdateAlertRules(context.Background(), &models.AlertingUserUID, []models.UpdateRule{
				{Existing: first, New: *nextFirst},
				{Existing: second, New: *nextSecond},
			})
			afterFirst := countAlertRuleVersions(t, sqlStore, first.OrgID, first.UID)
			afterSecond := countAlertRuleVersions(t, sqlStore, second.OrgID, second.UID)
			if err != nil {
				require.Equal(t, beforeFirst, afterFirst, "a rejected update must not keep a new version row")
				require.Equal(t, beforeSecond, afterSecond, "a rejected update must not keep a new version row")
			} else {
				var loadErr error
				first, loadErr = store.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{OrgID: first.OrgID, UID: first.UID})
				require.NoError(t, loadErr)
				second, loadErr = store.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{OrgID: second.OrgID, UID: second.UID})
				require.NoError(t, loadErr)
			}
			require.LessOrEqual(t, afterFirst, maxRuleVersionsWhenLimitDisabled)
			require.LessOrEqual(t, afterSecond, maxRuleVersionsWhenLimitDisabled)
		}
	})

	t.Run("zero limit bounds stored version payload for one organization", func(t *testing.T) {
		store, gen := newZeroLimitStore(t, sqlStore, folderService, b)
		current := insertGeneratedRule(t, store, gen)
		payload := strings.Repeat("A", 256*1024)

		for i := 0; i < versionRetentionUpdates; i++ {
			before := countAlertRuleVersions(t, sqlStore, current.OrgID, current.UID)
			next := models.CopyRule(current)
			next.Labels = map[string]string{"rev": strconv.Itoa(i)}
			next.Annotations = map[string]string{"body": payload}
			err := store.UpdateAlertRules(context.Background(), &models.AlertingUserUID, []models.UpdateRule{{
				Existing: current,
				New:      *next,
			}})
			after := countAlertRuleVersions(t, sqlStore, current.OrgID, current.UID)
			if err != nil {
				require.Equal(t, before, after, "a rejected update must not keep a new version row")
			} else {
				reloaded, loadErr := store.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{OrgID: current.OrgID, UID: current.UID})
				require.NoError(t, loadErr)
				current = reloaded
			}
			require.LessOrEqual(t, after, maxRuleVersionsWhenLimitDisabled)
			require.LessOrEqual(t, alertRuleVersionPayloadBytes(t, sqlStore, current.OrgID), maxAlertRuleVersionPayloadBytes)
		}
	})
}

func newZeroLimitStore(t *testing.T, sqlStore db.DB, folderService folder.Service, b bus.Bus) (*DBstore, *models.AlertRuleGenerator) {
	t.Helper()
	ua := setting.UnifiedAlertingSettings{
		BaseInterval:           time.Second,
		RuleVersionRecordLimit: 0,
	}
	store := createTestStore(sqlStore, folderService, &logtest.Fake{}, ua, b)
	gen := models.RuleGen.With(
		models.RuleGen.WithIntervalMatching(store.Cfg.BaseInterval),
		models.RuleGen.WithUniqueOrgID(),
	)
	return store, gen
}

func insertGeneratedRule(t *testing.T, store *DBstore, gen *models.AlertRuleGenerator) *models.AlertRule {
	t.Helper()
	inserted, err := store.InsertAlertRules(context.Background(), &models.AlertingUserUID, []models.InsertRule{{
		AlertRule: gen.Generate(),
	}})
	require.NoError(t, err)
	require.Len(t, inserted, 1)
	rule, err := store.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{
		OrgID: inserted[0].OrgID,
		UID:   inserted[0].UID,
	})
	require.NoError(t, err)
	return rule
}

func countAlertRuleVersions(t *testing.T, sqlStore db.DB, orgID int64, ruleUID string) int {
	t.Helper()
	var versions []*alertRuleVersion
	err := sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.Table(alertRuleVersion{}).Where("rule_org_id = ? AND rule_uid = ?", orgID, ruleUID).Find(&versions)
	})
	require.NoError(t, err)
	return len(versions)
}

func alertRuleVersionPayloadBytes(t *testing.T, sqlStore db.DB, orgID int64) int {
	t.Helper()
	var versions []alertRuleVersion
	err := sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.Table(alertRuleVersion{}).Cols("data", "labels", "annotations", "title").Where("rule_org_id = ?", orgID).Find(&versions)
	})
	require.NoError(t, err)
	total := 0
	for _, version := range versions {
		total += len(version.Data) + len(version.Labels) + len(version.Annotations) + len(version.Title)
	}
	return total
}

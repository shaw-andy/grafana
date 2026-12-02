package annotationsimpl

import (
	"context"
	"fmt"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// max_annotations_to_keep is a per-organization retention count. Creating rows in one
// organization must not push another organization's rows of the same type past the cap.
func TestIntegrationAnnotationMaxCountIsRetainedPerOrganization(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore

	const (
		keep         = int64(2)
		victimOrg    = int64(1)
		bystanderOrg = int64(2)
		attackerOrg  = int64(3)
	)

	cases := []struct {
		name    string
		kinds   []string
		setting func(max int64) annotations.CleanupSettings
	}{
		{
			name:  "api annotations",
			kinds: []string{"api"},
			setting: func(max int64) annotations.CleanupSettings {
				return annotations.CleanupSettings{API: setting.AnnotationCleanupSettings{MaxCount: max}}
			},
		},
		{
			name:  "dashboard annotations",
			kinds: []string{"dashboard"},
			setting: func(max int64) annotations.CleanupSettings {
				return annotations.CleanupSettings{Dashboard: setting.AnnotationCleanupSettings{MaxCount: max}}
			},
		},
		{
			name:  "alert annotations",
			kinds: []string{"alert"},
			setting: func(max int64) annotations.CleanupSettings {
				return annotations.CleanupSettings{Alerting: setting.AnnotationCleanupSettings{MaxCount: max}}
			},
		},
		{
			name:  "api dashboard and alert annotations in one run",
			kinds: []string{"api", "dashboard", "alert"},
			setting: func(max int64) annotations.CleanupSettings {
				cap := setting.AnnotationCleanupSettings{MaxCount: max}
				return annotations.CleanupSettings{API: cap, Dashboard: cap, Alerting: cap}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() {
				err := sqlStore.WithDbSession(context.Background(), func(session *db.Session) error {
					_, annotationErr := session.Exec("DELETE FROM annotation")
					_, tagErr := session.Exec("DELETE FROM annotation_tag")
					if annotationErr != nil {
						return annotationErr
					}
					return tagErr
				})
				require.NoError(t, err)
			})

			cfg := setting.NewCfg()
			// One row per batch, so retention has to stay correct across repeated deletes.
			cfg.AnnotationCleanupJobBatchSize = 1
			cfg.AnnotationMaximumTagsLength = 500
			repo := NewXormStore(cfg, log.New("annotation.test"), sqlStore, tagimpl.ProvideService(sqlStore), prometheus.NewRegistry())
			cleaner := ProvideCleanupService(sqlStore, cfg)

			var expectedDeleted int64
			want := map[string]map[int64][]int64{}
			for _, kind := range tc.kinds {
				keptVictim, deletedVictim := insertAnnotationKind(t, sqlStore, repo, victimOrg, kind, int(keep)+2)
				keptBystander, _ := insertAnnotationKind(t, sqlStore, repo, bystanderOrg, kind, 1)
				keptAttacker, deletedAttacker := insertAnnotationKind(t, sqlStore, repo, attackerOrg, kind, int(keep)+3)

				want[kind] = map[int64][]int64{
					victimOrg:    keptVictim,
					bystanderOrg: keptBystander,
					attackerOrg:  keptAttacker,
				}
				expectedDeleted += int64(len(deletedVictim) + len(deletedAttacker))

				// A cap on this type must leave every other type alone, including rows that
				// belong to the organization that created the excess.
				for _, other := range []string{"api", "dashboard", "alert"} {
					if other == kind || containsKind(tc.kinds, other) {
						continue
					}
					sentinel, _ := insertAnnotationKind(t, sqlStore, repo, victimOrg, other, 1)
					if want[other] == nil {
						want[other] = map[int64][]int64{}
					}
					want[other][victimOrg] = append(want[other][victimOrg], sentinel...)
				}
			}

			deleted, _, err := cleaner.Run(context.Background(), tc.setting(keep))
			require.NoError(t, err)
			require.Equal(t, expectedDeleted, deleted)

			for kind, byOrg := range want {
				for orgID, ids := range byOrg {
					require.Equal(t, ids, annotationIDs(t, sqlStore, orgID, kind), "org %d %s annotations", orgID, kind)
				}
			}
		})
	}
}

func containsKind(kinds []string, kind string) bool {
	for _, candidate := range kinds {
		if candidate == kind {
			return true
		}
	}
	return false
}

// insertAnnotationKind writes count rows through the same store the annotation API and
// alert state history use. Rows are inserted oldest first. The returned slices are the
// newest keep rows and the older rows a per-organization cap of 2 must delete.
func insertAnnotationKind(t *testing.T, sqlStore db.DB, repo *xormRepositoryImpl, orgID int64, kind string, count int) (kept []int64, deleted []int64) {
	t.Helper()

	before := annotationIDs(t, sqlStore, orgID, kind)
	items := make([]annotations.Item, count)
	for i := range items {
		items[i] = annotationItem(orgID, kind, i)
	}

	if kind == "alert" {
		require.NoError(t, repo.AddMany(context.Background(), items))
	} else {
		for i := range items {
			require.NoError(t, repo.Add(context.Background(), &items[i]))
		}
	}

	after := annotationIDs(t, sqlStore, orgID, kind)
	require.Len(t, after, len(before)+count)
	inserted := after[len(before):]
	const keep = 2
	if len(inserted) > keep {
		deleted = inserted[:len(inserted)-keep]
		kept = inserted[len(inserted)-keep:]
	} else {
		kept = inserted
	}
	return kept, deleted
}

func annotationItem(orgID int64, kind string, n int) annotations.Item {
	item := annotations.Item{
		OrgID:  orgID,
		UserID: 1,
		Text:   fmt.Sprintf("%s org %d #%d", kind, orgID, n),
	}
	switch kind {
	case "dashboard":
		item.DashboardID = 100 + orgID
		item.DashboardUID = fmt.Sprintf("dash-%d", orgID)
		item.PanelID = 1
	case "alert":
		// State history rows carry both an alert id and, when the rule has a panel, a dashboard id.
		item.AlertID = 1000 + orgID
		item.DashboardID = 200 + orgID
		item.DashboardUID = fmt.Sprintf("alert-dash-%d", orgID)
		item.PanelID = 2
		item.PrevState = "Normal"
		item.NewState = "Alerting"
	case "api":
	default:
		panic("unknown annotation kind " + kind)
	}
	return item
}

func annotationIDs(t *testing.T, sqlStore db.DB, orgID int64, kind string) []int64 {
	t.Helper()

	var cond string
	switch kind {
	case "api":
		cond = "org_id = ? AND alert_id = 0 AND dashboard_id = 0"
	case "dashboard":
		cond = "org_id = ? AND dashboard_id <> 0 AND alert_id = 0"
	case "alert":
		cond = "org_id = ? AND alert_id <> 0"
	default:
		t.Fatalf("unknown annotation kind %s", kind)
	}

	ids := make([]int64, 0)
	err := sqlStore.WithDbSession(context.Background(), func(session *db.Session) error {
		return session.Table("annotation").Where(cond, orgID).OrderBy("id ASC").Cols("id").Find(&ids)
	})
	require.NoError(t, err)
	return ids
}

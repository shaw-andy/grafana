package model

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
)

func TestNewRuleMeta(t *testing.T) {
	logger := log.NewNopLogger()
	dashUID := "abcd-uid"
	panelID := int64(123)

	type testCase struct {
		name      string
		in        models.AlertRule
		expDash   string
		expDashID int64
		expPanel  int64
	}

	cases := []testCase{
		{
			name: "no dash UID",
			in: models.AlertRule{
				OrgID:   1,
				PanelID: &panelID,
			},
			expDash:  "",
			expPanel: 0,
		},
		{
			name: "no panel ID",
			in: models.AlertRule{
				OrgID:        1,
				DashboardUID: &dashUID,
			},
			expDash:  "",
			expPanel: 0,
		},
		{
			name: "dashboard only in annotations",
			in: models.AlertRule{
				OrgID: 1,
				Annotations: map[string]string{
					models.DashboardUIDAnnotation: "abcd-uid",
					models.PanelIDAnnotation:      "123",
					models.DashboardIDAnnotation:  "10",
				},
			},
			expDash:  "",
			expPanel: 0,
		},
		{
			name: "dashboard link that was not authorized",
			in: models.AlertRule{
				OrgID:        1,
				DashboardUID: &dashUID,
				PanelID:      &panelID,
			},
			expDash:   "abcd-uid",
			expDashID: 0,
			expPanel:  123,
		},
		{
			name: "invalid authorized dashboard ID",
			in: models.AlertRule{
				OrgID:        1,
				DashboardUID: &dashUID,
				PanelID:      &panelID,
				Annotations: map[string]string{
					models.DashboardIDAnnotation: "bad-id",
				},
			},
			expDash:   "abcd-uid",
			expDashID: 0,
			expPanel:  123,
		},
		{
			name: "authorized dashboard link",
			in: models.AlertRule{
				OrgID:        1,
				DashboardUID: &dashUID,
				PanelID:      &panelID,
				Annotations: map[string]string{
					models.DashboardIDAnnotation: "10",
				},
			},
			expDash:   "abcd-uid",
			expDashID: 10,
			expPanel:  123,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := NewRuleMeta(&tc.in, logger)
			require.Equal(t, tc.expDash, res.DashboardUID)
			require.Equal(t, tc.expDashID, res.DashboardID)
			require.Equal(t, tc.expPanel, res.PanelID)
		})
	}
}

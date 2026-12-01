package alerting

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/expr"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/server"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/dashboards/dashboardaccess"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/state"
	"github.com/grafana/grafana/pkg/services/ngalert/state/historian"
	history_model "github.com/grafana/grafana/pkg/services/ngalert/state/historian/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// logoutImageTitle is the attacker-controlled rule title. The panel tooltip renders
// annotation text through textUtil.sanitize, which keeps an image whose source is the logout path.
const logoutImageTitle = `<img src="/logout">`

const panelOnDashboard = "7"

func attackTitle(ruleUID string) string {
	return logoutImageTitle + " " + ruleUID
}

func TestIntegrationDashboardAnnotationAuthorization(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	testinfra.SQLiteIntegrationTest(t)

	dir, cfgPath := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{
		DisableAuthZClientCache: true,
		DisableLegacyAlerting:   true,
		EnableUnifiedAlerting:   true,
		DisableAnonymous:        true,
		AppModeProduction:       true,
	})
	addr, env := testinfra.StartGrafanaEnv(t, dir, cfgPath)
	admin := newAlertingApiClient(addr, "admin", "admin")
	permissions := resourcepermissions.NewStore(env.Cfg, env.SQLStore, featuremgmt.WithFeatures())

	admin.CreateFolder(t, "rulesfld", "rules")
	admin.CreateFolder(t, "victimfld", "victim")

	stay := saveDashboard(t, addr, "staydash1", "rulesfld", 7)
	victim := saveDashboard(t, addr, "victimd01", "victimfld", 7)

	writerID := createUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
		DefaultOrgRole: string(org.RoleViewer),
		Password:       "password",
		Login:          "rulewriter",
	})
	setFolderPermission(t, addr, "rulesfld", writerID, dashboardaccess.PERMISSION_EDIT)
	_, err := permissions.SetUserResourcePermission(context.Background(), 1, accesscontrol.User{ID: writerID}, resourcepermissions.SetResourcePermissionCommand{
		Actions: []string{accesscontrol.ActionAlertingProvisioningSetStatus},
	}, nil)
	require.NoError(t, err)

	writer := newAlertingApiClient(addr, "rulewriter", "password")
	writer.ReloadCachedPermissions(t)

	// The same user can create annotations on a dashboard in the folder they edit, and cannot
	// create them on a dashboard outside that folder. That is the gap the rule APIs must enforce.
	require.Equal(t, http.StatusOK, postAnnotation(t, writer, stay.UID, 7, "allowed annotation"))
	require.Equal(t, http.StatusForbidden, postAnnotation(t, writer, victim.UID, 7, "denied annotation"))

	t.Run("ruler create", func(t *testing.T) {
		assertDashboardAnnotationRejected(t, env, writer, "ruler-create", func(uid string) (int, string) {
			return postRuleGroup(t, writer, "rulesfld", rulerGroup("ruler-create", uid, attackTitle(uid), map[string]string{
				ngmodels.DashboardUIDAnnotation: victim.UID,
				ngmodels.PanelIDAnnotation:      panelOnDashboard,
			}))
		})
	})

	t.Run("ruler update", func(t *testing.T) {
		const group = "ruler-update"
		const uid = "rulerupd1"
		status, body := postRuleGroup(t, writer, "rulesfld", rulerGroup(group, uid, "benign ruler rule", nil))
		require.Equalf(t, http.StatusAccepted, status, "a rule with no dashboard annotation is writable: %s", body)

		status, body = postRuleGroup(t, writer, "rulesfld", rulerGroup(group, uid, attackTitle(uid), map[string]string{
			ngmodels.DashboardUIDAnnotation: victim.UID,
			ngmodels.PanelIDAnnotation:      panelOnDashboard,
		}))
		require.NotEqualf(t, http.StatusAccepted, status, "update accepted a dashboard the caller cannot annotate: %s", body)
		stored := mustRule(t, env.SQLStore, uid)
		require.NotContains(t, stored.Annotations, victim.UID)
		require.NotEqual(t, attackTitle(uid), stored.Title)
		if stored.DashboardUID != nil {
			require.NotEqual(t, victim.UID, *stored.DashboardUID)
		}
	})

	t.Run("ruler rejects an unknown dashboard", func(t *testing.T) {
		assertDashboardAnnotationRejected(t, env, writer, "ruler-missing", func(uid string) (int, string) {
			return postRuleGroup(t, writer, "rulesfld", rulerGroup("ruler-missing", uid, attackTitle(uid), map[string]string{
				ngmodels.DashboardUIDAnnotation: "missingdash",
				ngmodels.PanelIDAnnotation:      panelOnDashboard,
			}))
		})
	})

	t.Run("ruler rejects a panel id that is not on the dashboard", func(t *testing.T) {
		assertDashboardAnnotationRejected(t, env, writer, "ruler-badpanel", func(uid string) (int, string) {
			return postRuleGroup(t, writer, "rulesfld", rulerGroup("ruler-badpanel", uid, attackTitle(uid), map[string]string{
				ngmodels.DashboardUIDAnnotation: stay.UID,
				ngmodels.PanelIDAnnotation:      "999",
			}))
		})
	})

	t.Run("provisioning create", func(t *testing.T) {
		assertDashboardAnnotationRejected(t, env, writer, "prov-create", func(uid string) (int, string) {
			return postProvisioningRule(t, writer, http.MethodPost, "/api/v1/provisioning/alert-rules", provisionedRule("rulesfld", "prov-create", uid, attackTitle(uid), victim.UID, panelOnDashboard))
		})
	})

	t.Run("provisioning update", func(t *testing.T) {
		const uid = "provupd01"
		status, body := postProvisioningRule(t, writer, http.MethodPost, "/api/v1/provisioning/alert-rules", provisionedRule("rulesfld", "prov-update", uid, "benign provisioned rule", "", ""))
		require.Equalf(t, http.StatusCreated, status, "provisioning create without a dashboard is writable: %s", body)

		status, body = postProvisioningRule(t, writer, http.MethodPut, "/api/v1/provisioning/alert-rules/"+uid, provisionedRule("rulesfld", "prov-update", uid, attackTitle(uid), victim.UID, panelOnDashboard))
		require.NotEqualf(t, http.StatusOK, status, "provisioning update accepted a dashboard the caller cannot annotate: %s", body)
		stored := mustRule(t, env.SQLStore, uid)
		require.NotContains(t, stored.Annotations, victim.UID)
		require.NotEqual(t, attackTitle(uid), stored.Title)
	})

	t.Run("provisioning group replace", func(t *testing.T) {
		const group = "prov-group"
		const uid = "provgrp01"
		status, body := postProvisioningRule(t, writer, http.MethodPut, "/api/v1/provisioning/folder/rulesfld/rule-groups/"+group, apimodels.AlertRuleGroup{
			Title:     group,
			FolderUID: "rulesfld",
			Interval:  60,
			Rules:     []apimodels.ProvisionedAlertRule{provisionedRule("rulesfld", group, uid, "benign group rule", "", "")},
		})
		require.Containsf(t, []int{http.StatusOK, http.StatusAccepted}, status, "group replace without a dashboard is writable: %s", body)

		status, body = postProvisioningRule(t, writer, http.MethodPut, "/api/v1/provisioning/folder/rulesfld/rule-groups/"+group, apimodels.AlertRuleGroup{
			Title:     group,
			FolderUID: "rulesfld",
			Interval:  60,
			Rules:     []apimodels.ProvisionedAlertRule{provisionedRule("rulesfld", group, uid, attackTitle(uid), victim.UID, panelOnDashboard)},
		})
		require.NotContainsf(t, []int{http.StatusOK, http.StatusAccepted}, status, "group replace accepted a dashboard the caller cannot annotate: %s", body)
		stored := mustRule(t, env.SQLStore, uid)
		require.NotContains(t, stored.Annotations, victim.UID)
		require.NotEqual(t, attackTitle(uid), stored.Title)
	})

	t.Run("state history does not retarget a reused dashboard uid", func(t *testing.T) {
		const group = "swap-group"
		const uid = "swaprule1"
		original := saveDashboard(t, addr, "movedash1", "rulesfld", 7)

		status, body := postRuleGroup(t, writer, "rulesfld", rulerGroup(group, uid, attackTitle(uid), map[string]string{
			ngmodels.DashboardUIDAnnotation: original.UID,
			ngmodels.PanelIDAnnotation:      panelOnDashboard,
		}))
		require.Equalf(t, http.StatusAccepted, status, "caller can annotate the original dashboard: %s", body)

		deleteDashboard(t, addr, original.UID)
		replacement := saveDashboard(t, addr, original.UID, "rulesfld", 7)
		require.NotEqual(t, original.ID, replacement.ID, "recreating the uid must produce a different dashboard")

		recordStateTransition(t, env, uid)
		attached := annotationsForDashboardID(t, env.SQLStore, replacement.ID)
		require.Emptyf(t, attached, "state history attached the rule title to dashboard id %d, which was not the dashboard authorized when the rule was saved: %+v", replacement.ID, attached)
	})

	t.Run("state history still records an annotation on the authorized dashboard", func(t *testing.T) {
		const group = "stay-group"
		const uid = "stayrule1"
		status, body := postRuleGroup(t, writer, "rulesfld", rulerGroup(group, uid, attackTitle(uid), map[string]string{
			ngmodels.DashboardUIDAnnotation: stay.UID,
			ngmodels.PanelIDAnnotation:      panelOnDashboard,
		}))
		require.Equalf(t, http.StatusAccepted, status, "caller can annotate this dashboard: %s", body)

		recordStateTransition(t, env, uid)
		attached := annotationsForDashboardID(t, env.SQLStore, stay.ID)
		var recorded *storedAnnotation
		for i := range attached {
			if strings.Contains(attached[i].Text, attackTitle(uid)) {
				recorded = &attached[i]
				break
			}
		}
		require.NotNilf(t, recorded, "authorized dashboard %s id %d did not receive the rule annotation: %+v", stay.UID, stay.ID, attached)
		require.Equal(t, stay.ID, recorded.DashboardID)
		require.Equal(t, stay.UID, recorded.DashboardUID)
		require.Equal(t, int64(7), recorded.PanelID)
	})
}

func assertDashboardAnnotationRejected(t *testing.T, env *server.TestEnv, client apiClient, ruleUID string, save func(ruleUID string) (int, string)) {
	t.Helper()
	status, body := save(ruleUID)
	stored, found := findStoredRule(t, env.SQLStore, ruleUID)
	if found {
		recordStateTransition(t, env, ruleUID)
		dashUID := ""
		if stored.DashboardUID != nil {
			dashUID = *stored.DashboardUID
		}
		attached := annotationsMentioning(t, env.SQLStore, attackTitle(ruleUID))
		require.Emptyf(t, attached, "rule %s was stored (status %d) and a state transition wrote annotation text %q onto dashboard %s ids %v", ruleUID, status, attackTitle(ruleUID), dashUID, dashboardIDs(attached))
	}
	require.NotEqualf(t, http.StatusAccepted, status, "save was accepted: %s", body)
	require.NotEqualf(t, http.StatusCreated, status, "save was accepted: %s", body)
	require.NotEqualf(t, http.StatusOK, status, "save was accepted: %s", body)
	require.Falsef(t, found, "rule %s was stored despite status %d: title %q dashboard %v", ruleUID, status, stored.Title, stored.DashboardUID)
}

type savedDashboard struct {
	ID  int64
	UID string
}

type storedRule struct {
	ID           int64   `xorm:"id"`
	UID          string  `xorm:"uid"`
	Title        string  `xorm:"title"`
	Annotations  string  `xorm:"annotations"`
	DashboardUID *string `xorm:"dashboard_uid"`
	PanelID      *int64  `xorm:"panel_id"`
	NamespaceUID string  `xorm:"namespace_uid"`
	RuleGroup    string  `xorm:"rule_group"`
	Condition    string  `xorm:"condition"`
}

type storedAnnotation struct {
	DashboardID  int64  `xorm:"dashboard_id"`
	DashboardUID string `xorm:"dashboard_uid"`
	PanelID      int64  `xorm:"panel_id"`
	Text         string `xorm:"text"`
}

func saveDashboard(t *testing.T, addr, uid, folderUID string, panelID int) savedDashboard {
	t.Helper()
	payload := map[string]any{
		"dashboard": map[string]any{
			"uid":   uid,
			"title": uid,
			"panels": []map[string]any{{
				"id":    panelID,
				"type":  "timeseries",
				"title": "panel",
			}},
		},
		"folderUid": folderUID,
		"overwrite": true,
	}
	status, body := postJSON(t, "http://admin:admin@"+addr+"/api/dashboards/db", http.MethodPost, payload, nil)
	require.Equalf(t, http.StatusOK, status, "save dashboard: %s", body)
	var resp struct {
		ID  int64  `json:"id"`
		UID string `json:"uid"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Equal(t, uid, resp.UID)
	require.NotZero(t, resp.ID)
	return savedDashboard{ID: resp.ID, UID: resp.UID}
}

func deleteDashboard(t *testing.T, addr, uid string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, "http://admin:admin@"+addr+"/api/dashboards/uid/"+uid, nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "delete dashboard: %s", body)
}

func setFolderPermission(t *testing.T, addr, folderUID string, userID int64, permission dashboardaccess.PermissionType) {
	t.Helper()
	status, body := postJSON(t, fmt.Sprintf("http://admin:admin@%s/api/folders/%s/permissions", addr, folderUID), http.MethodPost, map[string]any{
		"items": []map[string]any{{
			"userId":     userID,
			"permission": int(permission),
		}},
	}, nil)
	require.Equalf(t, http.StatusOK, status, "set folder permission: %s", body)
}

func postAnnotation(t *testing.T, client apiClient, dashboardUID string, panelID int, text string) int {
	t.Helper()
	status, body := postJSON(t, client.url+"/api/annotations", http.MethodPost, map[string]any{
		"dashboardUID": dashboardUID,
		"panelId":      panelID,
		"text":         text,
		"time":         time.Now().UnixMilli(),
	}, nil)
	if status != http.StatusOK && status != http.StatusForbidden {
		t.Fatalf("unexpected annotation status %d: %s", status, body)
	}
	return status
}

func exprData() []apimodels.AlertQuery {
	return []apimodels.AlertQuery{{
		RefID:         "A",
		DatasourceUID: expr.DatasourceUID,
		Model:         json.RawMessage(`{"refId":"A","type":"math","expression":"0 == 0","datasource":{"type":"__expr__","uid":"__expr__"}}`),
	}}
}

func rulerGroup(name, uid, title string, annotations map[string]string) apimodels.PostableRuleGroupConfig {
	pending := model.Duration(time.Minute)
	keep := model.Duration(0)
	resolve := int64(1)
	return apimodels.PostableRuleGroupConfig{
		Name:     name,
		Interval: model.Duration(time.Minute),
		Rules: []apimodels.PostableExtendedRuleNode{{
			ApiRuleNode: &apimodels.ApiRuleNode{
				For:           &pending,
				KeepFiringFor: &keep,
				Annotations:   annotations,
			},
			GrafanaManagedAlert: &apimodels.PostableGrafanaRule{
				Title:                       title,
				UID:                         uid,
				Condition:                   "A",
				Data:                        exprData(),
				NoDataState:                 apimodels.NoData,
				ExecErrState:                apimodels.AlertingErrState,
				MissingSeriesEvalsToResolve: &resolve,
			},
		}},
	}
}

func provisionedRule(folder, group, uid, title, dashboardUID, panelID string) apimodels.ProvisionedAlertRule {
	resolve := int64(1)
	rule := apimodels.ProvisionedAlertRule{
		UID:                         uid,
		FolderUID:                   folder,
		RuleGroup:                   group,
		Title:                       title,
		Condition:                   "A",
		Data:                        exprData(),
		NoDataState:                 apimodels.NoData,
		ExecErrState:                apimodels.AlertingErrState,
		For:                         model.Duration(time.Minute),
		OrgID:                       1,
		MissingSeriesEvalsToResolve: &resolve,
	}
	if dashboardUID != "" {
		rule.Annotations = map[string]string{
			ngmodels.DashboardUIDAnnotation: dashboardUID,
			ngmodels.PanelIDAnnotation:      panelID,
		}
	}
	return rule
}

func postRuleGroup(t *testing.T, client apiClient, folder string, group apimodels.PostableRuleGroupConfig) (int, string) {
	t.Helper()
	return postJSON(t, fmt.Sprintf("%s/api/ruler/grafana/api/v1/rules/%s", client.url, folder), http.MethodPost, group, nil)
}

func postProvisioningRule(t *testing.T, client apiClient, method, path string, payload any) (int, string) {
	t.Helper()
	return postJSON(t, client.url+path, method, payload, map[string]string{"X-Disable-Provenance": "true"})
}

func postJSON(t *testing.T, url, method string, payload any, headers map[string]string) (int, string) {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, json.NewEncoder(&buf).Encode(payload))
	req, err := http.NewRequest(method, url, &buf)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

func recordStateTransition(t *testing.T, env *server.TestEnv, ruleUID string) {
	t.Helper()
	rule := mustRule(t, env.SQLStore, ruleUID)
	var ruleAnnotations map[string]string
	require.NoError(t, json.Unmarshal([]byte(rule.Annotations), &ruleAnnotations))
	full := &ngmodels.AlertRule{
		ID:           rule.ID,
		OrgID:        1,
		UID:          rule.UID,
		Title:        rule.Title,
		NamespaceUID: rule.NamespaceUID,
		RuleGroup:    rule.RuleGroup,
		Condition:    rule.Condition,
		DashboardUID: rule.DashboardUID,
		PanelID:      rule.PanelID,
		Annotations:  ruleAnnotations,
	}

	reg := prometheus.NewRegistry()
	met := metrics.NewHistorianMetrics(reg, metrics.Subsystem)
	repo := annotationsimpl.NewRepositoryImpl(nil, featuremgmt.WithFeatures(), nil, annotationsimpl.NewXormStore(env.Cfg, log.New("test.annotations"), env.SQLStore, tagimpl.ProvideService(env.SQLStore), reg))
	store := historian.NewAnnotationStore(repo, env.Server.HTTPServer.DashboardService, met)
	backend := historian.NewAnnotationBackend(log.New("test.historian"), store, nil, met, nil, 500)
	err := <-backend.Record(context.Background(), history_model.NewRuleMeta(full, log.NewNopLogger()), []state.StateTransition{{
		PreviousState: eval.Normal,
		State: &state.State{
			OrgID:              1,
			State:              eval.Alerting,
			LastEvaluationTime: time.Now(),
		},
	}})
	require.NoError(t, err)
}

func findStoredRule(t *testing.T, sql db.DB, uid string) (storedRule, bool) {
	t.Helper()
	var row storedRule
	var found bool
	err := sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		has, err := sess.SQL("SELECT id, uid, title, annotations, dashboard_uid, panel_id, namespace_uid, rule_group, condition FROM alert_rule WHERE uid = ?", uid).Get(&row)
		found = has
		return err
	})
	require.NoError(t, err)
	return row, found
}

func mustRule(t *testing.T, sql db.DB, uid string) storedRule {
	t.Helper()
	row, found := findStoredRule(t, sql, uid)
	require.Truef(t, found, "alert rule %s was not stored", uid)
	return row
}

func annotationsForDashboardID(t *testing.T, sql db.DB, dashboardID int64) []storedAnnotation {
	t.Helper()
	var rows []storedAnnotation
	err := sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.SQL("SELECT dashboard_id, dashboard_uid, panel_id, text FROM annotation WHERE dashboard_id = ?", dashboardID).Find(&rows)
	})
	require.NoError(t, err)
	return rows
}

func annotationsMentioning(t *testing.T, sql db.DB, text string) []storedAnnotation {
	t.Helper()
	var rows []storedAnnotation
	err := sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.SQL("SELECT dashboard_id, dashboard_uid, panel_id, text FROM annotation WHERE text LIKE ?", "%"+text+"%").Find(&rows)
	})
	require.NoError(t, err)
	return rows
}

func dashboardIDs(items []storedAnnotation) []int64 {
	ids := make([]int64, 0, len(items))
	for _, item := range items {
		ids = append(ids, item.DashboardID)
	}
	return ids
}

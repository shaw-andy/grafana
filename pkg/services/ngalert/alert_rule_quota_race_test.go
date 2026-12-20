package ngalert

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/util/xorm"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/expr"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	ngapi "github.com/grafana/grafana/pkg/services/ngalert/api"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	ngstore "github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

// orgAlertRuleCap is the organization alert-rule limit registered for these tests.
// The quota service reports the limit reached when usage is greater than or equal to this value,
// so a save must leave the organization strictly below it.
const orgAlertRuleCap int64 = 2

// insertWait is how long an alert_rule insert waits for the other save to reach its own insert.
const insertWait = 4 * time.Second

func TestShippedAlertRuleQuotaDefaults(t *testing.T) {
	path := findDefaultsINI(t)
	cfg := setting.NewCfg()
	require.NoError(t, cfg.Load(setting.CommandLineArgs{
		HomePath: filepath.Dir(filepath.Dir(path)),
		Config:   path,
	}))

	// Quotas are off until an administrator enables them. The shipped organization
	// alert-rule limit is a real cap, so enabling quotas starts enforcing it.
	require.False(t, cfg.Quota.Enabled)
	require.Positive(t, cfg.Quota.Org.AlertRule)
}

func TestAlertRuleQuotaConcurrentSaves(t *testing.T) {
	if !db.IsTestDbPostgres() {
		t.Fatal("GRAFANA_TEST_DB=postgres is required. SQLite allows one writer, so two alert-rule saves cannot insert before either commits, and this test would pass while PostgreSQL and MySQL still let both saves through.")
	}

	sqlStore := db.NewTestStore(t)
	require.Equal(t, "postgres", string(sqlStore.GetDBType()))

	folderUID := util.GenerateShortUID()
	folders := foldertest.NewFakeService()
	folders.AddFolder(&folder.Folder{UID: folderUID, Title: "Alerts", OrgID: 1})

	ruleStore := &ngstore.DBstore{
		SQLStore: sqlStore,
		Cfg: setting.UnifiedAlertingSettings{
			BaseInterval:                  10 * time.Second,
			DefaultRuleEvaluationInterval: 10 * time.Second,
		},
		Logger:         log.New("ngalert.quota-test"),
		FolderService:  folders,
		Bus:            bus.ProvideBus(tracing.InitializeTracerForTest()),
		FeatureToggles: featuremgmt.WithFeatures(),
	}

	cfg := setting.NewCfg()
	cfg.Quota.Enabled = true
	cfg.Quota.Org.AlertRule = orgAlertRuleCap
	cfg.Quota.Global.AlertRule = -1
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaSvc := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(sqlStore), cfgProvider)
	require.NoError(t, RegisterQuotas(cfg, quotaSvc, ruleStore))

	authz := ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures()))
	editorPerms := editorRuleWriterPermissions(t)
	rules := provisioning.NewAlertRuleService(
		ruleStore,
		ruleStore,
		folders,
		quotaSvc,
		sqlStore,
		60,
		10,
		0,
		log.New("ngalert.provisioning.quota-test"),
		allowNotificationSettings{},
		authz,
		provisioning.NoopRuleMutationValidator{},
	)
	ruler := &ngapi.RulerSrv{}
	am := stubAlertmanager{}
	setUnexported(ruler, "xactManager", sqlStore)
	setUnexported(ruler, "provenanceStore", ruleStore)
	setUnexported(ruler, "store", ruleStore)
	setUnexported(ruler, "QuotaService", quotaSvc)
	setUnexported(ruler, "log", log.New("ngalert.ruler.quota-test"))
	setUnexported(ruler, "cfg", &ruleStore.Cfg)
	setUnexported(ruler, "conditionValidator", okConditionValidator{})
	setUnexported(ruler, "authz", authz)
	setUnexported(ruler, "amConfigStore", am)
	setUnexported(ruler, "amRefresher", am)
	setUnexported(ruler, "featureManager", featuremgmt.WithFeatures())

	harness := &quotaHarness{
		t:           t,
		store:       ruleStore,
		quota:       quotaSvc,
		folders:     folders,
		folderUID:   folderUID,
		editorPerms: editorPerms,
		rules:       rules,
		ruler:       ruler,
	}

	t.Run("sequential provisioning create stops at the cap", func(t *testing.T) {
		orgID := harness.nextOrg()
		editor := harness.editor(orgID)
		first := harness.rule(orgID, "seq-a", "first")
		_, err := rules.CreateAlertRule(context.Background(), editor, first, ngmodels.ProvenanceToManagerProperties(ngmodels.ProvenanceAPI))
		require.NoError(t, err)

		second := harness.rule(orgID, "seq-b", "second")
		_, err = rules.CreateAlertRule(context.Background(), editor, second, ngmodels.ProvenanceToManagerProperties(ngmodels.ProvenanceAPI))
		require.ErrorIs(t, err, ngmodels.ErrQuotaReached)
		harness.requireWithinCap(orgID)
	})

	t.Run("create is refused for a folder the editor cannot write", func(t *testing.T) {
		orgID := harness.nextOrg()
		other := folder.ScopeFoldersProvider.GetResourceScopeUID("other-folder")
		narrow := map[string][]string{
			ac.ActionAlertingRuleCreate: {other},
			ac.ActionAlertingRuleRead:   {other},
			ac.ActionAlertingRuleUpdate: {other},
			folder.ActionFoldersRead:    {other},
		}
		user := harness.user(orgID, narrow)
		_, err := rules.CreateAlertRule(context.Background(), user, harness.rule(orgID, "denied", "denied"), ngmodels.ProvenanceToManagerProperties(ngmodels.ProvenanceAPI))
		require.Error(t, err)
		require.NotErrorIs(t, err, ngmodels.ErrQuotaReached)
		require.Zero(t, harness.orgCount(orgID))
	})

	installAlertRuleInsertDelay(t, sqlStore)

	t.Run("overlapping provisioning creates", func(t *testing.T) {
		harness.requireOverlapStaysWithinCap(t, func(orgID int64, editor *user.SignedInUser, suffix string) error {
			_, err := rules.CreateAlertRule(context.Background(), editor, harness.rule(orgID, "create-"+suffix, "rule-"+suffix), ngmodels.ProvenanceToManagerProperties(ngmodels.ProvenanceAPI))
			return err
		})
	})

	t.Run("overlapping provisioning group updates", func(t *testing.T) {
		harness.requireOverlapStaysWithinCap(t, func(orgID int64, editor *user.SignedInUser, suffix string) error {
			groupName := "group-" + suffix
			rule := harness.rule(orgID, groupName, "rule-"+suffix)
			return rules.ReplaceRuleGroup(context.Background(), editor, ngmodels.AlertRuleGroup{
				Title:     groupName,
				FolderUID: harness.folderUID,
				Interval:  60,
				Rules:     []ngmodels.AlertRule{rule},
			}, ngmodels.ProvenanceToManagerProperties(ngmodels.ProvenanceAPI), "")
		})
	})

	t.Run("overlapping ruler group updates", func(t *testing.T) {
		harness.requireOverlapStaysWithinCap(t, func(orgID int64, editor *user.SignedInUser, suffix string) error {
			groupName := "ruler-" + suffix
			rule := harness.rule(orgID, groupName, "rule-"+suffix)
			resp := ruler.RoutePostNameRulesConfig(harness.requestContext(editor), postableGroup(groupName, rule), harness.folderUID)
			if resp.Status() == http.StatusAccepted {
				return nil
			}
			if nr, ok := resp.(*response.NormalResponse); ok && nr.Err() != nil {
				return nr.Err()
			}
			return fmt.Errorf("ruler save status %d: %s", resp.Status(), resp.Body())
		})
	})
}

type quotaHarness struct {
	t           *testing.T
	store       *ngstore.DBstore
	quota       quota.Service
	folders     *foldertest.FakeService
	folderUID   string
	editorPerms map[string][]string
	rules       *provisioning.AlertRuleService
	ruler       *ngapi.RulerSrv
	orgSeq      int64
}

func (h *quotaHarness) nextOrg() int64 {
	h.t.Helper()
	h.orgSeq++
	orgID := 1000 + h.orgSeq
	h.folders.AddFolder(&folder.Folder{UID: h.folderUID, Title: "Alerts", OrgID: orgID})
	return orgID
}

func (h *quotaHarness) editor(orgID int64) *user.SignedInUser {
	return h.user(orgID, h.editorPerms)
}

func (h *quotaHarness) user(orgID int64, perms map[string][]string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:      42,
		OrgID:       orgID,
		OrgRole:     org.RoleEditor,
		IsAnonymous: false,
		Permissions: map[int64]map[string][]string{orgID: perms},
	}
}

func (h *quotaHarness) requestContext(u *user.SignedInUser) *contextmodel.ReqContext {
	uri, err := url.Parse("http://localhost")
	require.NoError(h.t, err)
	req := &http.Request{URL: uri, Header: make(http.Header), Form: make(url.Values)}
	return &contextmodel.ReqContext{
		IsSignedIn:   true,
		SignedInUser: u,
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodPost, httptest.NewRecorder()),
		},
	}
}

func (h *quotaHarness) rule(orgID int64, group, title string) ngmodels.AlertRule {
	return ngmodels.AlertRule{
		OrgID:     orgID,
		Title:     title,
		UID:       util.GenerateShortUID(),
		Condition: "A",
		Data: []ngmodels.AlertQuery{{
			RefID:         "A",
			DatasourceUID: expr.DatasourceUID,
			Model:         json.RawMessage(`{}`),
			RelativeTimeRange: ngmodels.RelativeTimeRange{
				From: ngmodels.Duration(time.Minute),
				To:   0,
			},
		}},
		NamespaceUID:    h.folderUID,
		RuleGroup:       group,
		IntervalSeconds: 60,
		For:             time.Minute,
		NoDataState:     ngmodels.OK,
		ExecErrState:    ngmodels.OkErrState,
	}
}

func (h *quotaHarness) orgCount(orgID int64) int64 {
	h.t.Helper()
	n, err := h.store.Count(context.Background(), orgID)
	require.NoError(h.t, err)
	return n
}

func (h *quotaHarness) scheduled(orgID int64) int {
	h.t.Helper()
	q := &ngmodels.GetAlertRulesForSchedulingQuery{}
	require.NoError(h.t, h.store.GetAlertRulesForScheduling(context.Background(), q))
	n := 0
	for _, rule := range q.ResultRules {
		if rule.OrgID != orgID {
			continue
		}
		require.Equal(h.t, h.folderUID, rule.NamespaceUID, "scheduled rule is not in the folder the editor was allowed to write")
		n++
	}
	keys, err := h.store.GetAlertRulesKeysForScheduling(context.Background())
	require.NoError(h.t, err)
	keyed := 0
	for _, key := range keys {
		if key.OrgID == orgID {
			keyed++
		}
	}
	require.Equal(h.t, n, keyed, "scheduler key listing and full rule listing diverged")
	return n
}

func (h *quotaHarness) requireWithinCap(orgID int64) {
	h.t.Helper()
	count := h.orgCount(orgID)
	scheduled := h.scheduled(orgID)
	require.Equal(h.t, int(count), scheduled, "scheduler loaded a different set of rules than the organization has stored")
	require.Less(h.t, count, orgAlertRuleCap, "stored alert rules reached the configured organization cap")

	reached, err := h.quota.CheckQuotaReached(context.Background(), ngmodels.QuotaTargetSrv, &quota.ScopeParameters{OrgID: orgID})
	require.NoError(h.t, err)
	require.False(h.t, reached, "quota service reports the organization alert-rule cap reached")
}

// requireOverlapStaysWithinCap runs two saves that each add one rule in an organization with room for one.
// The organization must still be under the cap when both have finished, and one of them must be stored:
// the cap limits the total, it does not reject every concurrent save. Several attempts must all stay
// under the cap, because a single attempt can miss the window between the insert and the count.
func (h *quotaHarness) requireOverlapStaysWithinCap(t *testing.T, save func(orgID int64, editor *user.SignedInUser, suffix string) error) {
	t.Helper()
	const attempts = 3
	var lastOrg int64
	for attempt := 1; attempt <= attempts; attempt++ {
		orgID := h.nextOrg()
		editor := h.editor(orgID)
		type outcome struct {
			err               error
			started, finished time.Time
		}
		results := make([]outcome, 2)
		_, _ = h.store.SQLStore.GetEngine().Exec(`DELETE FROM grafana_test_alert_rule_release`)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		for i, suffix := range []string{"a", "b"} {
			go func(i int, suffix string) {
				defer wg.Done()
				<-start
				results[i].started = time.Now()
				results[i].err = save(orgID, editor, suffix)
				results[i].finished = time.Now()
			}(i, suffix)
		}
		released := make(chan bool, 1)
		stop := make(chan struct{})
		go func() {
			released <- h.releaseWhenBothInsertsWait(stop)
		}()
		close(start)
		wg.Wait()
		close(stop)
		<-released

		overlapped := results[0].started.Before(results[1].finished) && results[1].started.Before(results[0].finished)
		if !overlapped {
			t.Logf("attempt %d did not overlap", attempt)
			continue
		}

		stored := 0
		for _, result := range results {
			if result.err == nil {
				stored++
			}
		}
		count := h.orgCount(orgID)
		scheduled := h.scheduled(orgID)
		if count >= orgAlertRuleCap || scheduled >= int(orgAlertRuleCap) {
			t.Fatalf("overlapping saves stored %d alert rules and the scheduler listed %d (cap %d); save errors: %v, %v", count, scheduled, orgAlertRuleCap, results[0].err, results[1].err)
		}
		if stored == 0 || count == 0 {
			t.Fatalf("overlapping saves stored no rules; errors: %v, %v", results[0].err, results[1].err)
		}
		lastOrg = orgID
	}
	h.requireWithinCap(lastOrg)
}

// releaseWhenBothInsertsWait lets both saves reach the quota count before either commits.
// The alert_rule insert waits until both transactions are inserting. Provisioning then writes
// provenance before or after that count; that write waits the same way when both reach it.
func (h *quotaHarness) releaseWhenBothInsertsWait(stop <-chan struct{}) bool {
	engine := h.store.SQLStore.GetEngine()
	// Insert writes the rule, then its version, and only then returns to the quota count.
	// Provisioning group updates count after the provenance write instead.
	if !h.releaseGate(engine, 1, "query ILIKE '%alert_rule%' AND query NOT ILIKE '%alert_rule_version%' AND query NOT ILIKE '%grafana_test%'", stop) {
		return false
	}
	if !h.releaseGate(engine, 3, "query ILIKE '%alert_rule_version%'", stop) {
		return false
	}
	_ = h.releaseGate(engine, 2, "query ILIKE '%provenance_type%'", stop)
	return true
}

func (h *quotaHarness) releaseGate(engine *xorm.Engine, id int, queryMatch string, stop <-chan struct{}) bool {
	deadline := time.Now().Add(insertWait)
	for {
		var waiting int
		_, err := engine.SQL(fmt.Sprintf(`
SELECT count(*) FROM pg_stat_activity
WHERE pid <> pg_backend_pid()
  AND wait_event = 'PgSleep'
  AND %s`, queryMatch)).Get(&waiting)
		if err == nil && waiting >= 2 {
			_, err = engine.Exec(fmt.Sprintf(`
INSERT INTO grafana_test_alert_rule_release (id, release_at)
VALUES (%d, clock_timestamp() + interval '200 milliseconds')
ON CONFLICT (id) DO UPDATE SET release_at = EXCLUDED.release_at`, id))
			return err == nil
		}
		select {
		case <-stop:
			return false
		case <-time.After(5 * time.Millisecond):
			if time.Now().After(deadline) {
				return false
			}
		}
	}
}

func editorRuleWriterPermissions(t *testing.T) map[string][]string {
	t.Helper()
	var writer *ac.RoleRegistration
	for _, reg := range ngaccesscontrol.FixedRoleRegistrations() {
		if strings.HasSuffix(reg.Role.Name, "alerting.rules:writer") {
			regCopy := reg
			writer = &regCopy
			break
		}
	}
	require.NotNil(t, writer, "alerting rules writer role is not registered")
	require.Contains(t, writer.Grants, string(org.RoleEditor), "Editor is not granted the alert rules writer role")

	perms := make(map[string][]string, len(writer.Role.Permissions)+1)
	for _, perm := range writer.Role.Permissions {
		perms[perm.Action] = append(perms[perm.Action], perm.Scope)
	}
	require.Contains(t, perms[ac.ActionAlertingRuleCreate], folder.ScopeFoldersAll)
	// Saving a rule also checks that the editor can read the folder. New folders grant Editors
	// edit access, which includes folders:read, in addition to the alerting writer role above.
	perms[folder.ActionFoldersRead] = append(perms[folder.ActionFoldersRead], folder.ScopeFoldersAll)
	return perms
}

func postableGroup(name string, rule ngmodels.AlertRule) apimodels.PostableRuleGroupConfig {
	forDuration := model.Duration(rule.For)
	keepFiring := model.Duration(0)
	resolveAfter := int64(1)
	return apimodels.PostableRuleGroupConfig{
		Name:     name,
		Interval: model.Duration(time.Duration(rule.IntervalSeconds) * time.Second),
		Rules: []apimodels.PostableExtendedRuleNode{{
			ApiRuleNode: &apimodels.ApiRuleNode{For: &forDuration, KeepFiringFor: &keepFiring},
			GrafanaManagedAlert: &apimodels.PostableGrafanaRule{
				Title:     rule.Title,
				UID:       rule.UID,
				Condition: rule.Condition,
				Data: []apimodels.AlertQuery{{
					RefID:         "A",
					DatasourceUID: expr.DatasourceUID,
					Model:         json.RawMessage(`{}`),
					RelativeTimeRange: apimodels.RelativeTimeRange{
						From: apimodels.Duration(time.Minute),
						To:   0,
					},
				}},
				NoDataState:                 apimodels.OK,
				ExecErrState:                apimodels.OkErrState,
				MissingSeriesEvalsToResolve: &resolveAfter,
			},
		}},
	}
}

type okConditionValidator struct{}

func (okConditionValidator) Validate(eval.EvaluationContext, ngmodels.Condition) error { return nil }

type stubAlertmanager struct{}

func (stubAlertmanager) ApplyConfig(context.Context, int64, *ngmodels.AlertConfiguration) (bool, error) {
	return false, nil
}

func (stubAlertmanager) GetLatestAlertmanagerConfiguration(context.Context, int64) (*ngmodels.AlertConfiguration, error) {
	return &ngmodels.AlertConfiguration{}, nil
}

func setUnexported(target any, name string, value any) {
	field := reflect.ValueOf(target).Elem().FieldByName(name)
	if !field.IsValid() {
		panic("missing field " + name)
	}
	dst := reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
	dst.Set(reflect.ValueOf(value))
}

type allowNotificationSettings struct{}

func (allowNotificationSettings) Validator(context.Context, int64) (notifier.NotificationSettingsValidator, error) {
	return notifier.NoValidation{}, nil
}

func installAlertRuleInsertDelay(t *testing.T, sqlStore db.DB) {
	t.Helper()
	engine := sqlStore.GetEngine()
	_, err := engine.Exec(`
CREATE TABLE IF NOT EXISTS grafana_test_alert_rule_release (
  id integer PRIMARY KEY,
  release_at timestamptz NOT NULL
)`)
	require.NoError(t, err)
	_, err = engine.Exec(fmt.Sprintf(`
CREATE OR REPLACE FUNCTION grafana_test_alert_rule_insert_delay() RETURNS trigger
LANGUAGE plpgsql AS $fn$
DECLARE
  release_at timestamptz;
  gate_id integer := 1;
  deadline timestamptz := clock_timestamp() + interval '%g seconds';
BEGIN
  IF TG_NARGS > 0 THEN
    gate_id := TG_ARGV[0]::integer;
  END IF;
  LOOP
    SELECT r.release_at INTO release_at FROM grafana_test_alert_rule_release r WHERE r.id = gate_id;
    IF release_at IS NULL THEN
      EXIT WHEN clock_timestamp() > deadline;
      PERFORM pg_sleep(0.05);
      CONTINUE;
    END IF;
    EXIT WHEN clock_timestamp() >= release_at;
  END LOOP;
  RETURN NEW;
END;
$fn$;`, insertWait.Seconds()))
	require.NoError(t, err)
	_, err = engine.Exec(`DROP TRIGGER IF EXISTS grafana_test_alert_rule_insert_delay ON alert_rule`)
	require.NoError(t, err)
	_, err = engine.Exec(`
CREATE TRIGGER grafana_test_alert_rule_insert_delay
BEFORE INSERT ON alert_rule
FOR EACH ROW
EXECUTE FUNCTION grafana_test_alert_rule_insert_delay(1)`)
	require.NoError(t, err)
	_, err = engine.Exec(`DROP TRIGGER IF EXISTS grafana_test_alert_rule_version_delay ON alert_rule_version`)
	require.NoError(t, err)
	_, err = engine.Exec(`
CREATE TRIGGER grafana_test_alert_rule_version_delay
BEFORE INSERT ON alert_rule_version
FOR EACH ROW
EXECUTE FUNCTION grafana_test_alert_rule_insert_delay(3)`)
	require.NoError(t, err)
	_, err = engine.Exec(`DROP TRIGGER IF EXISTS grafana_test_provenance_write_delay ON provenance_type`)
	require.NoError(t, err)
	_, err = engine.Exec(`
CREATE TRIGGER grafana_test_provenance_write_delay
BEFORE INSERT ON provenance_type
FOR EACH ROW
EXECUTE FUNCTION grafana_test_alert_rule_insert_delay(2)`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = engine.Exec(`DROP TRIGGER IF EXISTS grafana_test_alert_rule_insert_delay ON alert_rule`)
		_, _ = engine.Exec(`DROP TRIGGER IF EXISTS grafana_test_alert_rule_version_delay ON alert_rule_version`)
		_, _ = engine.Exec(`DROP TRIGGER IF EXISTS grafana_test_provenance_write_delay ON provenance_type`)
		_, _ = engine.Exec(`DROP FUNCTION IF EXISTS grafana_test_alert_rule_insert_delay()`)
		_, _ = engine.Exec(`DROP TABLE IF EXISTS grafana_test_alert_rule_release`)
	})
}

func findDefaultsINI(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		candidate := filepath.Join(dir, "conf", "defaults.ini")
		if _, statErr := os.Stat(candidate); statErr == nil {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("conf/defaults.ini not found")
		}
		dir = parent
	}
}

package schedule

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/api/validation"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
)

// TestCrossOrgEvaluationDoesNotWaitForAnotherOrg locks the scheduler's
// isolation between organizations.
//
// Rules that share a folder UID, folder title, and group name are currently
// linked into one sequence, and the link does not include the organization.
// The rule that sorts later is started from afterEval, which runs only after
// the earlier rule's evaluation returns. These tests fail while that link
// crosses organizations. They pass when a rule's evaluation cannot delay a
// rule that belongs to another organization.
//
// Same-organization ordering for a group that is itself marked sequential is
// preserved: a later rule in the attacker's own group must still wait.
func TestCrossOrgEvaluationDoesNotWaitForAnotherOrg(t *testing.T) {
	const (
		folderUID = "team-alerts"
		groupName = "checkout"
		orgA      = int64(1)
		orgB      = int64(2)
	)

	limits := validation.RuleLimits{
		BaseInterval:                  time.Second,
		DefaultRuleEvaluationInterval: time.Second,
	}

	t.Run("editor label sequences another org behind a slow rule", func(t *testing.T) {
		attackerGroup := validatedGroup(t, limits, orgA, folderUID, groupName, time.Second,
			ruleNode("attacker", "slow", map[string]string{models.ConvertedPrometheusRuleLabel: "true"}, false),
			ruleNode("attacker-next", "next", nil, false),
		)
		attacker, follower := attackerGroup[0], attackerGroup[1]
		victimGroup := validatedGroup(t, limits, orgB, folderUID, groupName, 6*time.Second,
			ruleNode("victim-first", "first", nil, false),
			ruleNode("victim-later", "later", nil, true),
		)
		victimFirst, victimLater := victimGroup[0], victimGroup[1]
		require.True(t, attacker.ImportedPrometheusRule(), "ruler validation kept the converted Prometheus label")
		require.Equal(t, models.RuleTypeRecording, victimLater.Type())
		// Database ids: the attacker's rule is saved after the victim's, so it
		// sorts after the victim's index-1 rule and before every higher index.
		assignIDs(attacker, 1000, follower, 1001, victimFirst, 10, victimLater, 11)

		assertOtherOrgIsNotBlocked(t, crossOrgCase{
			attacker:     attacker,
			follower:     follower,
			victimFirst:  victimFirst,
			victimLater:  victimLater,
			folderUID:    folderUID,
			victimEvery:  6,
			holdAttacker: true,
		})
	})

	t.Run("imported victim group sequences an unlabeled rule from another org", func(t *testing.T) {
		attacker := validatedGroup(t, limits, orgA, folderUID, groupName, time.Second,
			ruleNode("attacker", "slow", nil, false),
		)[0]
		victimGroup := validatedGroup(t, limits, orgB, folderUID, groupName, 6*time.Second,
			ruleNode("victim-first", "first", map[string]string{models.ConvertedPrometheusRuleLabel: "true"}, false),
			ruleNode("victim-later", "later", map[string]string{models.ConvertedPrometheusRuleLabel: "true"}, false),
		)
		victimFirst, victimLater := victimGroup[0], victimGroup[1]
		assignIDs(attacker, 1000, victimFirst, 10, victimLater, 11)

		assertOtherOrgIsNotBlocked(t, crossOrgCase{
			attacker:     attacker,
			victimFirst:  victimFirst,
			victimLater:  victimLater,
			folderUID:    folderUID,
			victimEvery:  6,
			holdAttacker: true,
		})
	})

	t.Run("prometheus rule definition on another org is enough to sequence", func(t *testing.T) {
		attacker := validatedGroup(t, limits, orgA, folderUID, groupName, time.Second,
			ruleNode("attacker", "slow", nil, false),
		)[0]
		victimGroup := validatedGroup(t, limits, orgB, folderUID, groupName, 6*time.Second,
			ruleNode("victim-first", "first", nil, false),
			ruleNode("victim-later", "later", nil, false),
		)
		victimFirst, victimLater := victimGroup[0], victimGroup[1]
		victimFirst.Metadata.PrometheusStyleRule = &models.PrometheusStyleRule{OriginalRuleDefinition: "alert: First\nexpr: up\n"}
		assignIDs(attacker, 1000, victimFirst, 10, victimLater, 11)
		require.True(t, victimFirst.ImportedPrometheusRule())
		require.False(t, attacker.ImportedPrometheusRule())

		assertOtherOrgIsNotBlocked(t, crossOrgCase{
			attacker:     attacker,
			victimFirst:  victimFirst,
			victimLater:  victimLater,
			folderUID:    folderUID,
			victimEvery:  6,
			holdAttacker: true,
		})
	})

	t.Run("missing folder title still does not cross organizations", func(t *testing.T) {
		attackerGroup := validatedGroup(t, limits, orgA, folderUID, groupName, time.Second,
			ruleNode("attacker", "slow", map[string]string{models.ConvertedPrometheusRuleLabel: "true"}, false),
			ruleNode("attacker-next", "next", nil, false),
		)
		attacker, follower := attackerGroup[0], attackerGroup[1]
		victimGroup := validatedGroup(t, limits, orgB, folderUID, groupName, time.Second,
			ruleNode("victim-first", "first", nil, false),
			ruleNode("victim-later", "later", nil, false),
		)
		victimFirst, victimLater := victimGroup[0], victimGroup[1]
		assignIDs(attacker, 1000, follower, 1001, victimFirst, 10, victimLater, 11)

		assertOtherOrgIsNotBlocked(t, crossOrgCase{
			attacker:             attacker,
			follower:             follower,
			victimFirst:          victimFirst,
			victimLater:          victimLater,
			folderUID:            folderUID,
			victimEvery:          1,
			holdAttacker:         true,
			disableGrafanaFolder: true,
		})
	})
}

type crossOrgCase struct {
	attacker             *models.AlertRule
	follower             *models.AlertRule
	victimFirst          *models.AlertRule
	victimLater          *models.AlertRule
	folderUID            string
	victimEvery          int64
	holdAttacker         bool
	disableGrafanaFolder bool
}

func assertOtherOrgIsNotBlocked(t *testing.T, tc crossOrgCase) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })

	gates := newStartGates(ctx, hold, tc.attacker.UID)
	store := newFakeRulesStore()
	for _, rule := range []*models.AlertRule{tc.attacker, tc.follower, tc.victimFirst, tc.victimLater} {
		if rule == nil {
			continue
		}
		store.PutRule(context.Background(), rule)
	}

	sch := setupScheduler(t, store, nil, nil, nil, startGateFactory{gates: gates}, nil)
	sch.alertsSender = nopAlertsSender{}
	sch.jitterEvaluations = JitterByGroup
	sch.minRuleInterval = sch.baseInterval
	sch.disableGrafanaFolder = tc.disableGrafanaFolder
	sch.retryConfig = RetryConfig{
		MaxAttempts:         3,
		InitialRetryDelay:   time.Millisecond,
		MaxRetryDelay:       time.Millisecond,
		RandomizationFactor: 0,
	}

	tick := tickWhenDue(tc.victimFirst, sch.baseInterval, tc.victimEvery, sch.jitterEvaluations)
	group, gctx := errgroup.WithContext(ctx)
	ready, _, _ := sch.processTick(gctx, group, tick)

	wantReady := 2
	if tc.follower != nil {
		wantReady++
	}
	if tc.victimLater != nil {
		wantReady++
	}
	require.Len(t, ready, wantReady, "every rule in the group has to be due on the same tick")

	if !tc.disableGrafanaFolder {
		_, titles := sch.Rules()
		attackerTitle := titles[tc.attacker.GetFolderKey()]
		victimTitle := titles[tc.victimFirst.GetFolderKey()]
		require.NotEmpty(t, attackerTitle)
		require.Equal(t, attackerTitle, victimTitle, "folder full paths must match or the groups would already be distinct")
	}

	require.Eventually(t, gates.seen(tc.attacker.UID), 5*time.Second, 10*time.Millisecond,
		"attacker rule was not evaluated; the tick did not reach the scheduler")

	require.Eventually(t, gates.seen(tc.victimLater.UID), 5*time.Second, 10*time.Millisecond,
		"rule %s in org %d did not start while org %d rule %s was still evaluating; the scheduler is waiting for the other organization",
		tc.victimLater.UID, tc.victimLater.OrgID, tc.attacker.OrgID, tc.attacker.UID)

	if tc.follower != nil {
		require.Never(t, gates.seen(tc.follower.UID), 300*time.Millisecond, 20*time.Millisecond,
			"same-organization rule %s started before the previous rule in its group finished", tc.follower.UID)
	}
}

// tickWhenDue returns a tick on which a rule with victimEvery ticks of interval
// is ready under the given jitter strategy, and a rule whose interval equals
// the base interval is ready as well. Group jitter mixes the organization into
// the hash, but an interval equal to the base interval has frequency 1, so its
// offset is always zero and it is due on every tick.
func tickWhenDue(rule *models.AlertRule, base time.Duration, every int64, strategy JitterStrategy) time.Time {
	offset := jitterOffsetInTicks(rule, base, strategy)
	tickNum := offset
	if tickNum == 0 {
		tickNum = every
	}
	return time.Unix(tickNum*int64(base.Seconds()), 0)
}

func validatedGroup(t *testing.T, limits validation.RuleLimits, orgID int64, namespace, groupName string, interval time.Duration, nodes ...definitions.PostableExtendedRuleNode) []*models.AlertRule {
	t.Helper()
	group := definitions.PostableRuleGroupConfig{
		Name:     groupName,
		Interval: model.Duration(interval),
		Rules:    nodes,
	}
	validated, err := validation.ValidateRuleGroup(&group, orgID, namespace, limits)
	require.NoError(t, err)
	require.Len(t, validated, len(nodes))
	out := make([]*models.AlertRule, len(validated))
	for i, rule := range validated {
		copied := rule.AlertRule
		require.Equal(t, i+1, copied.RuleGroupIndex)
		require.Equal(t, orgID, copied.OrgID)
		require.Equal(t, namespace, copied.NamespaceUID)
		require.Equal(t, groupName, copied.RuleGroup)
		require.Equal(t, int64(interval.Seconds()), copied.IntervalSeconds)
		out[i] = &copied
	}
	return out
}

func assignIDs(pairs ...any) {
	for i := 0; i < len(pairs); i += 2 {
		pairs[i].(*models.AlertRule).ID = int64(pairs[i+1].(int))
	}
}

func ruleNode(uid, title string, labels map[string]string, recording bool) definitions.PostableExtendedRuleNode {
	node := definitions.PostableExtendedRuleNode{
		ApiRuleNode: &definitions.ApiRuleNode{Labels: labels},
		GrafanaManagedAlert: &definitions.PostableGrafanaRule{
			Title:        title,
			UID:          uid,
			Condition:    "A",
			NoDataState:  definitions.NoData,
			ExecErrState: definitions.AlertingErrState,
			Data: []definitions.AlertQuery{{
				RefID:         "A",
				DatasourceUID: "ds",
				Model:         json.RawMessage(`{}`),
			}},
		},
	}
	if recording {
		node.GrafanaManagedAlert.Record = &definitions.Record{Metric: "victim_recorded", From: "A"}
	}
	return node
}

type nopAlertsSender struct{}

func (nopAlertsSender) Send(context.Context, models.AlertRuleKey, definitions.PostableAlerts) {}

type startGate struct {
	once    sync.Once
	started chan struct{}
	hold    <-chan struct{}
	ctx     context.Context
}

func (g *startGate) arrive() {
	if g == nil {
		return
	}
	g.once.Do(func() { close(g.started) })
	if g.hold == nil {
		return
	}
	select {
	case <-g.hold:
	case <-g.ctx.Done():
	}
}

type startGates struct {
	mu    sync.Mutex
	byUID map[string]*startGate
}

func newStartGates(ctx context.Context, hold <-chan struct{}, holdUIDs ...string) *startGates {
	g := &startGates{byUID: map[string]*startGate{}}
	for _, uid := range holdUIDs {
		g.byUID[uid] = &startGate{started: make(chan struct{}), hold: hold, ctx: ctx}
	}
	return g
}

func (g *startGates) gate(uid string) *startGate {
	g.mu.Lock()
	defer g.mu.Unlock()
	if existing, ok := g.byUID[uid]; ok {
		return existing
	}
	created := &startGate{started: make(chan struct{}), ctx: context.Background()}
	g.byUID[uid] = created
	return created
}

func (g *startGates) seen(uid string) func() bool {
	gate := g.gate(uid)
	return func() bool {
		select {
		case <-gate.started:
			return true
		default:
			return false
		}
	}
}

type startGateFactory struct {
	gates *startGates
}

func (f startGateFactory) Create(_ eval.EvaluationContext, condition models.Condition) (eval.ConditionEvaluator, error) {
	return startGateEvaluator{gate: f.gates.gate(condition.Metadata["Uid"])}, nil
}

type startGateEvaluator struct {
	gate *startGate
}

func (e startGateEvaluator) Evaluate(context.Context, time.Time) (eval.Results, error) {
	e.gate.arrive()
	return eval.Results{{
		Instance: data.Labels{"alertname": "cross-org"},
		State:    eval.Normal,
	}}, nil
}

func (e startGateEvaluator) EvaluateRaw(context.Context, time.Time) (*backend.QueryDataResponse, error) {
	e.gate.arrive()
	return &backend.QueryDataResponse{}, nil
}

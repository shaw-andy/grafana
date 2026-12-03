package schedule

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
)

// missedEvaluationMetric is the scheduler counter that records evaluations the
// ruler did not apply. Its series must not grow with rule titles, UIDs, or
// groups that no longer exist.
const missedEvaluationMetric = "grafana_alerting_schedule_rule_evaluations_missed_total"

// missedEvaluationSeriesBound is the most series that counter may keep once
// every rule that missed an evaluation has been removed. One organization and
// the two reasons the scheduler records (slow_evaluation, state_not_warmed)
// fit in it. A series per historical rule does not.
const missedEvaluationSeriesBound = 2

// TestMissedEvaluationMetricsDoNotRetainDeletedRuleTitles locks the scheduler
// behavior the ruler relies on: a missed evaluation is counted, and deleting
// or renaming the rule drops any series that was labeled with that rule.
// The series are what /metrics gathers for the life of the process.
func TestMissedEvaluationMetricsDoNotRetainDeletedRuleTitles(t *testing.T) {
	t.Run("slow evaluation of an alert rule", func(t *testing.T) {
		testSlowEvaluationMissDoesNotRetainRule(t, false)
	})

	t.Run("slow evaluation of a recording rule", func(t *testing.T) {
		testSlowEvaluationMissDoesNotRetainRule(t, true)
	})

	t.Run("state cache is not warmed", func(t *testing.T) {
		testStateNotWarmedMissDoesNotRetainRule(t)
	})

	t.Run("repeating create and delete does not grow the series set", func(t *testing.T) {
		reg, sch, ruleStore, factory, group, ctx := newMissScheduler(t)

		const cycles = 4
		identities := make([]ruleIdentity, 0, cycles)
		for i := range cycles {
			id := ruleIdentity{
				title:     fmt.Sprintf("deleted-rule-title-%d", i),
				uid:       fmt.Sprintf("deleted-rule-uid-%d", i),
				group:     fmt.Sprintf("deleted-rule-group-%d", i),
				namespace: fmt.Sprintf("deleted-rule-folder-%d", i),
			}
			rule := newSlowRule(id, false)
			factory.arm()
			ruleStore.PutRule(ctx, rule)
			sch.processTick(ctx, group, time.Unix(int64(i+1), 0))
			waitForEvaluation(t, factory)
			recordSlowEvaluationMiss(t, sch, rule, factory)

			require.Greater(t, missedCounterValue(t, reg), 0.0, "a missed evaluation has to be counted before the rule is removed")

			ruleStore.DeleteRule(rule)
			sch.processTick(ctx, group, time.Unix(int64(i+1+cycles), 0))
			identities = append(identities, id)
			assertMissedSeriesReclaimed(t, reg, identities...)
		}
	})

	t.Run("renaming a rule drops the previous title", func(t *testing.T) {
		reg, sch, ruleStore, factory, group, ctx := newMissScheduler(t)
		previous := ruleIdentity{
			title:     "title-before-rename",
			uid:       "uid-rename",
			group:     "group-rename",
			namespace: "folder-rename",
		}
		rule := newSlowRule(previous, false)
		factory.arm()
		ruleStore.PutRule(ctx, rule)
		sch.processTick(ctx, group, time.Unix(1, 0))
		waitForEvaluation(t, factory)
		recordSlowEvaluationMiss(t, sch, rule, factory)
		require.Greater(t, missedCounterValue(t, reg), 0.0, "a missed evaluation has to be counted before the title changes")

		renamed := rule.Copy()
		renamed.Title = "title-after-rename"
		renamed.Version = rule.Version + 1
		ruleStore.PutRule(ctx, renamed)
		sch.processTick(ctx, group, time.Unix(2, 0))

		assertTitlesAbsent(t, reg, previous.title)
	})
}

func testSlowEvaluationMissDoesNotRetainRule(t *testing.T, recording bool) {
	t.Helper()
	reg, sch, ruleStore, factory, group, ctx := newMissScheduler(t)
	id := ruleIdentity{
		title:     "slow-rule-title",
		uid:       "slow-rule-uid",
		group:     "slow-rule-group",
		namespace: "slow-rule-folder",
	}
	if recording {
		id.title = "slow-recording-title"
		id.uid = "slow-recording-uid"
		id.group = "slow-recording-group"
		id.namespace = "slow-recording-folder"
	}
	rule := newSlowRule(id, recording)
	factory.arm()
	ruleStore.PutRule(ctx, rule)

	sch.processTick(ctx, group, time.Unix(1, 0))
	waitForEvaluation(t, factory)
	recordSlowEvaluationMiss(t, sch, rule, factory)

	require.Greater(t, missedCounterValue(t, reg), 0.0, "the overlapping tick has to increment the missed-evaluation counter")

	ruleStore.DeleteRule(rule)
	sch.processTick(ctx, group, time.Unix(2, 0))

	assertMissedSeriesReclaimed(t, reg, id)
}

func testStateNotWarmedMissDoesNotRetainRule(t *testing.T) {
	t.Helper()
	// nil factory: the real expression evaluator has to run so the state
	// manager, not the test double, returns the not-ready error.
	reg, sch, ruleStore, group, ctx := newRealEvalScheduler(t, withStateGatingUntilWarm(time.Minute))
	applied := make(chan time.Time, 1)
	sch.evalAppliedFunc = func(_ models.AlertRuleKey, tick time.Time) {
		select {
		case applied <- tick:
		default:
		}
	}

	id := ruleIdentity{
		title:     "cold-cache-rule-title",
		uid:       "cold-cache-rule-uid",
		group:     "cold-cache-rule-group",
		namespace: "cold-cache-rule-folder",
	}
	rule := newSlowRule(id, false)
	rule.Condition = "A"
	rule.Data = []models.AlertQuery{{
		DatasourceUID: "__expr__",
		Model:         []byte(`{"datasourceUid":"__expr__","type":"math","expression":"2 + 1 < 1"}`),
		RelativeTimeRange: models.RelativeTimeRange{
			From: models.Duration(5 * time.Hour),
			To:   models.Duration(3 * time.Hour),
		},
		RefID: "A",
	}}
	ruleStore.PutRule(ctx, rule)

	sch.processTick(ctx, group, time.Unix(1, 0))
	select {
	case <-applied:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the evaluation that misses while the state cache is cold")
	}
	require.Greater(t, missedCounterValue(t, reg), 0.0, "a miss while the state cache is cold has to be counted")

	ruleStore.DeleteRule(rule)
	sch.processTick(ctx, group, time.Unix(2, 0))

	assertMissedSeriesReclaimed(t, reg, id)
}

type ruleIdentity struct {
	title     string
	uid       string
	group     string
	namespace string
}

func newSlowRule(id ruleIdentity, recording bool) *models.AlertRule {
	rule := models.RuleGen.With(
		models.RuleGen.WithOrgID(42),
		models.RuleGen.WithInterval(time.Second),
		models.RuleGen.WithTitle(id.title),
		models.RuleGen.WithIsPaused(false),
		models.RuleGen.WithNamespaceUID(id.namespace),
	).GenerateRef()
	rule.UID = id.uid
	rule.RuleGroup = id.group
	if recording {
		rule.Record = &models.Record{
			Metric:              "recorded_metric",
			From:                "A",
			TargetDatasourceUID: "datasource",
		}
	}
	return rule
}

// holdingFactory blocks the first evaluation of a rule inside the evaluator
// the scheduler calls, which is the same place a datasource query waits.
// arm prepares the gate. release lets that evaluation return.
type holdingFactory struct {
	entered chan struct{}
	release chan struct{}
}

func (f *holdingFactory) arm() {
	f.entered = make(chan struct{}, 1)
	f.release = make(chan struct{})
}

func (f *holdingFactory) Create(eval.EvaluationContext, models.Condition) (eval.ConditionEvaluator, error) {
	return &holdingEvaluator{entered: f.entered, release: f.release}, nil
}

type holdingEvaluator struct {
	entered chan struct{}
	release chan struct{}
}

func (e *holdingEvaluator) Evaluate(ctx context.Context, _ time.Time) (eval.Results, error) {
	if err := e.block(ctx); err != nil {
		return nil, err
	}
	return nil, errors.New("evaluation finished after the next tick was dropped")
}

func (e *holdingEvaluator) EvaluateRaw(ctx context.Context, _ time.Time) (*backend.QueryDataResponse, error) {
	if err := e.block(ctx); err != nil {
		return nil, err
	}
	return nil, errors.New("evaluation finished after the next tick was dropped")
}

func (e *holdingEvaluator) block(ctx context.Context) error {
	if e.entered != nil {
		select {
		case e.entered <- struct{}{}:
		default:
		}
	}
	select {
	case <-e.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func newMissScheduler(t *testing.T, opts ...func(*schedulerOpts)) (*prometheus.Registry, *schedule, *fakeRulesStore, *holdingFactory, *errgroup.Group, context.Context) {
	t.Helper()
	hold := &holdingFactory{}
	hold.arm()
	reg, sch, ruleStore, group, ctx := newSchedulerWithEvaluator(t, hold, opts...)
	return reg, sch, ruleStore, hold, group, ctx
}

func newRealEvalScheduler(t *testing.T, opts ...func(*schedulerOpts)) (*prometheus.Registry, *schedule, *fakeRulesStore, *errgroup.Group, context.Context) {
	t.Helper()
	return newSchedulerWithEvaluator(t, nil, opts...)
}

func newSchedulerWithEvaluator(t *testing.T, factory eval.EvaluatorFactory, opts ...func(*schedulerOpts)) (*prometheus.Registry, *schedule, *fakeRulesStore, *errgroup.Group, context.Context) {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	ruleStore := newFakeRulesStore()
	sch := setupScheduler(t, ruleStore, nil, reg, nil, factory, nil, opts...)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	group, ctx := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		cancel()
		_ = group.Wait()
	})
	return reg, sch, ruleStore, group, ctx
}

func waitForEvaluation(t *testing.T, factory *holdingFactory) {
	t.Helper()
	select {
	case <-factory.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the rule routine to start evaluating")
	}
}

// recordSlowEvaluationMiss overlaps two scheduler ticks while an evaluation is
// still inside the evaluator. The rule routine reads from an unbuffered
// channel, so the first extra tick blocks in Eval and the second tick drops
// it. runJobFn counts that drop as slow_evaluation.
func recordSlowEvaluationMiss(t *testing.T, sch *schedule, rule *models.AlertRule, factory *holdingFactory) {
	t.Helper()
	routine, ok := sch.registry.get(rule.GetKey())
	require.True(t, ok, "the scheduler must be running the rule before a tick can be dropped")

	item := func(sec int64) readyToRunItem {
		return readyToRunItem{
			ruleRoutine: routine,
			Evaluation: Evaluation{
				scheduledAt: time.Unix(sec, 0),
				rule:        rule,
				folderTitle: "TEST-FOLDER-" + rule.NamespaceUID,
			},
		}
	}
	start := func(sec int64) <-chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			sch.runJobFn(item(sec))()
		}()
		return done
	}

	// The routine is inside Evaluate, so this send blocks until a later tick
	// takes it off the channel.
	first := start(10_000)
	time.Sleep(50 * time.Millisecond)
	second := start(10_001)

	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Fatal("the next tick did not drop the evaluation that was still queued")
	}

	close(factory.release)

	select {
	case <-second:
	case <-time.After(5 * time.Second):
		t.Fatal("the tick that dropped an evaluation did not return")
	}
}

func missedSeries(t *testing.T, g prometheus.Gatherer) []*dto.Metric {
	t.Helper()
	families, err := g.Gather()
	require.NoError(t, err)
	for _, family := range families {
		if family.GetName() == missedEvaluationMetric {
			return family.GetMetric()
		}
	}
	return nil
}

func missedCounterValue(t *testing.T, g prometheus.Gatherer) float64 {
	t.Helper()
	var sum float64
	for _, metric := range missedSeries(t, g) {
		sum += metric.GetCounter().GetValue()
	}
	return sum
}

func assertTitlesAbsent(t *testing.T, g prometheus.Gatherer, titles ...string) {
	t.Helper()
	for _, metric := range missedSeries(t, g) {
		for _, label := range metric.GetLabel() {
			for _, title := range titles {
				if label.GetValue() == title {
					t.Fatalf("missed-evaluation series still has %s=%q after the rule title changed", label.GetName(), title)
				}
			}
		}
	}
}

func assertMissedSeriesReclaimed(t *testing.T, g prometheus.Gatherer, gone ...ruleIdentity) {
	t.Helper()
	series := missedSeries(t, g)
	if len(series) > missedEvaluationSeriesBound {
		t.Fatalf("missed-evaluation counter kept %d series after the rules were deleted; more than %d series means a series was retained per rule", len(series), missedEvaluationSeriesBound)
	}
	for _, metric := range series {
		for _, label := range metric.GetLabel() {
			value := label.GetValue()
			for _, id := range gone {
				if value == id.title || value == id.uid || value == id.group || value == id.namespace {
					t.Fatalf("missed-evaluation series still has %s=%q after the rule was deleted", label.GetName(), value)
				}
			}
		}
	}
}

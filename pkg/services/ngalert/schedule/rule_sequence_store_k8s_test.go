package schedule

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/grafana/grafana-app-sdk/resource"
	alertingv0alpha1 "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// fakeClientGenerator implements resource.ClientGenerator, returning a
// preconfigured error to simulate transient init failures.
type fakeClientGenerator struct {
	calls  int
	err    error
	client resource.Client
}

func (f *fakeClientGenerator) ClientFor(_ resource.Kind) (resource.Client, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if f.client != nil {
		return f.client, nil
	}
	// Return nil client; NewRuleSequenceClient wraps it. The resulting
	// RuleSequenceClient cannot serve real requests, but that is fine for
	// testing the lazy-init retry logic (we only check that getClient
	// succeeds, not that the client can list).
	return nil, nil
}

func (f *fakeClientGenerator) GetCustomRouteClient(_ schema.GroupVersion, _ string) (resource.CustomRouteClient, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeClientGenerator) DiscoveryClient() (resource.DiscoveryClient, error) {
	return nil, errors.New("not implemented")
}

// recordingClient records the namespace the store lists in. Only List is
// implemented; the embedded nil interface panics on any other call, so widening
// the store's use of the client surfaces here instead of passing silently.
type recordingClient struct {
	resource.Client
	namespaces []string
}

func (r *recordingClient) List(_ context.Context, namespace string, _ resource.ListOptions) (resource.ListObject, error) {
	r.namespaces = append(r.namespaces, namespace)
	return &alertingv0alpha1.RuleSequenceList{}, nil
}

func TestK8sRuleSequenceStore_getClient_retries_on_failure(t *testing.T) {
	gen := &fakeClientGenerator{err: errors.New("apiserver not ready")}
	store := NewK8sRuleSequenceStore(gen, "", log.NewNopLogger())

	// First call should fail and propagate the error.
	_, err := store.GetRuleSequencesForScheduling(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "apiserver not ready")
	assert.Equal(t, 1, gen.calls)

	// Second call should retry (error is not cached).
	_, err = store.GetRuleSequencesForScheduling(context.Background())
	require.Error(t, err)
	assert.Equal(t, 2, gen.calls, "expected retry after transient failure")

	// Simulate recovery: generator stops returning errors.
	gen.err = nil
	client, err := store.getClient()
	require.NoError(t, err)
	require.NotNil(t, client, "expected non-nil client after recovery")
	assert.Equal(t, 3, gen.calls)

	// After success, client is cached: no more calls to generator.
	client2, err := store.getClient()
	require.NoError(t, err)
	assert.Same(t, client, client2, "expected same cached client")
	assert.Equal(t, 3, gen.calls, "expected cached client, no new generator call")
}

func TestRuleSequenceNamespace(t *testing.T) {
	t.Run("cloud scopes the list to the stack namespace", func(t *testing.T) {
		assert.Equal(t, "stacks-12345", RuleSequenceNamespace(&setting.Cfg{StackID: "12345"}))
	})

	t.Run("on-prem lists across all namespaces so every org is scheduled", func(t *testing.T) {
		assert.Empty(t, RuleSequenceNamespace(&setting.Cfg{}))
		assert.Empty(t, RuleSequenceNamespace(nil))
	})
}

func TestK8sRuleSequenceStore_listsInConfiguredNamespace(t *testing.T) {
	for _, tc := range []struct {
		name      string
		namespace string
	}{
		{name: "cloud lists only its own stack", namespace: "stacks-12345"},
		{name: "on-prem lists across all namespaces", namespace: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := &recordingClient{}
			store := NewK8sRuleSequenceStore(&fakeClientGenerator{client: cli}, tc.namespace, log.NewNopLogger())

			_, err := store.GetRuleSequencesForScheduling(context.Background())
			require.NoError(t, err)
			assert.Equal(t, []string{tc.namespace}, cli.namespaces)
		})
	}
}

// listClient serves a fixed set of sequences, filtered by namespace unless
// the namespace is empty, as the app SDK does for namespaced resources.
type listClient struct {
	resource.Client
	items []alertingv0alpha1.RuleSequence
}

func (c *listClient) List(_ context.Context, namespace string, _ resource.ListOptions) (resource.ListObject, error) {
	out := &alertingv0alpha1.RuleSequenceList{}
	for _, item := range c.items {
		if namespace == "" || item.Namespace == namespace {
			out.Items = append(out.Items, item)
		}
	}
	return out, nil
}

// orgScopedRulesStore keys rules by org and UID, unlike fakeRulesStore which
// keys by UID only and would drop rules that reuse a UID in another org.
type orgScopedRulesStore struct {
	rules map[models.AlertRuleKey]*models.AlertRule
}

func (s *orgScopedRulesStore) GetAlertRulesKeysForScheduling(context.Context) ([]models.AlertRuleKeyWithVersion, error) {
	result := make([]models.AlertRuleKeyWithVersion, 0, len(s.rules))
	for _, rule := range s.rules {
		result = append(result, models.AlertRuleKeyWithVersion{Version: rule.Version, AlertRuleKey: rule.GetKey()})
	}
	return result, nil
}

func (s *orgScopedRulesStore) GetAlertRulesForScheduling(_ context.Context, query *models.GetAlertRulesForSchedulingQuery) error {
	query.ResultFoldersTitles = map[models.FolderKey]string{}
	for _, rule := range s.rules {
		query.ResultRules = append(query.ResultRules, rule)
		query.ResultFoldersTitles[rule.GetFolderKey()] = rule.NamespaceUID
	}
	return nil
}

func TestSchedule_ruleSequenceOnlyAppliesToRulesInItsOrg(t *testing.T) {
	const (
		ruleInterval     int64 = 60
		sequenceInterval int64 = 10
		seqOrgID         int64 = 2
		otherOrgID       int64 = 1
	)
	cfg := setting.NewCfg()
	require.Empty(t, RuleSequenceNamespace(cfg))

	gen := models.RuleGen.With(
		models.RuleGen.WithIntervalSeconds(ruleInterval),
		models.RuleGen.WithGroupIndex(4),
		models.RuleGen.WithVersion(1),
	)
	newRule := func(orgID int64, uid string, recording bool) *models.AlertRule {
		mutators := []models.AlertRuleMutator{
			models.RuleGen.WithOrgID(orgID),
			models.RuleGen.WithUID(uid),
			models.RuleGen.WithGroupName(uid + "-group"),
			models.RuleGen.WithNamespaceUID(uid + "-folder"),
		}
		if recording {
			mutators = append(mutators, models.RuleGen.WithAllRecordingRules())
		}
		return gen.With(mutators...).GenerateRef()
	}

	seqRecording := newRule(seqOrgID, "rec-1", true)
	seqAlert := newRule(seqOrgID, "alert-1", false)
	otherRecording := newRule(otherOrgID, "rec-1", true)
	otherAlert := newRule(otherOrgID, "alert-1", false)
	rules := []*models.AlertRule{seqRecording, seqAlert, otherRecording, otherAlert}

	original := make(map[models.AlertRuleKey]models.AlertRule, len(rules))
	ruleStore := &orgScopedRulesStore{rules: map[models.AlertRuleKey]*models.AlertRule{}}
	for _, rule := range rules {
		original[rule.GetKey()] = *rule
		ruleStore.rules[rule.GetKey()] = rule
	}

	sequences := &listClient{items: []alertingv0alpha1.RuleSequence{{
		ObjectMeta: metav1.ObjectMeta{Name: "seq-1", Namespace: request.GetNamespaceMapper(cfg)(seqOrgID)},
		Spec: alertingv0alpha1.RuleSequenceSpec{
			Trigger: alertingv0alpha1.RuleSequenceIntervalTrigger{
				Interval: alertingv0alpha1.RuleSequencePromDuration("10s"),
			},
			RecordingRules: []alertingv0alpha1.RuleSequenceRuleRef{{Name: "rec-1"}},
			AlertingRules:  []alertingv0alpha1.RuleSequenceRuleRef{{Name: "alert-1"}},
		},
	}}}

	sch := setupScheduler(t, newFakeRulesStore(), nil, nil, nil, nil, nil)
	sch.ruleStore = ruleStore
	sch.ruleSequenceStore = NewK8sRuleSequenceStore(&fakeClientGenerator{client: sequences}, RuleSequenceNamespace(cfg), log.NewNopLogger())
	sch.disableGrafanaFolder = true
	sch.baseInterval = time.Duration(sequenceInterval) * time.Second
	sch.minRuleInterval = sch.baseInterval

	ctx := context.Background()
	dispatcherGroup, ctx := errgroup.WithContext(ctx)
	t.Cleanup(func() {
		for _, rule := range rules {
			sch.deleteAlertRule(context.Background(), rule.GetKey())
		}
		_ = dispatcherGroup.Wait()
	})

	// The first tick is due for the sequence interval but not for the rules' own interval.
	scheduled, _, _ := sch.processTick(ctx, dispatcherGroup, time.Unix(sequenceInterval, 0))
	due := make(map[models.AlertRuleKey]bool, len(scheduled))
	for _, item := range scheduled {
		due[item.rule.GetKey()] = true
	}

	for _, rule := range []*models.AlertRule{otherRecording, otherAlert} {
		key := rule.GetKey()
		got := sch.schedulableAlertRules.get(key)
		require.NotNil(t, got)
		assert.Equal(t, original[key].IntervalSeconds, got.IntervalSeconds)
		assert.Equal(t, original[key].RuleGroup, got.RuleGroup)
		assert.Equal(t, original[key].RuleGroupIndex, got.RuleGroupIndex)
		assert.False(t, due[key], "rule %s in another org must not run on the sequence interval", key)
	}

	for _, rule := range []*models.AlertRule{seqRecording, seqAlert} {
		key := rule.GetKey()
		got := sch.schedulableAlertRules.get(key)
		require.NotNil(t, got)
		assert.Equal(t, sequenceInterval, got.IntervalSeconds)
		assert.Equal(t, sequenceGroupName(t, "seq-1"), got.RuleGroup)
		assert.True(t, due[key], "sequence member %s must run on the sequence interval", key)
	}
	assert.Less(t, sch.schedulableAlertRules.get(seqRecording.GetKey()).RuleGroupIndex, sch.schedulableAlertRules.get(seqAlert.GetKey()).RuleGroupIndex)
}

func TestConvertRuleSequence(t *testing.T) {
	tests := []struct {
		name    string
		seq     alertingv0alpha1.RuleSequence
		want    models.SchedulableRuleSequence
		wantErr string
	}{
		{
			name: "recording and alerting rules converted",
			seq: alertingv0alpha1.RuleSequence{
				ObjectMeta: metav1.ObjectMeta{Name: "seq-1", Namespace: "default"},
				Spec: alertingv0alpha1.RuleSequenceSpec{
					Trigger: alertingv0alpha1.RuleSequenceIntervalTrigger{
						Interval: alertingv0alpha1.RuleSequencePromDuration("30s"),
					},
					RecordingRules: []alertingv0alpha1.RuleSequenceRuleRef{
						{Name: "rec-1"}, {Name: "rec-2"},
					},
					AlertingRules: []alertingv0alpha1.RuleSequenceRuleRef{
						{Name: "alert-1"},
					},
				},
			},
			want: models.SchedulableRuleSequence{
				OrgID:             1,
				UID:               "seq-1",
				IntervalSeconds:   30,
				RecordingRuleRefs: []string{"rec-1", "rec-2"},
				AlertRuleRefs:     []string{"alert-1"},
			},
		},
		{
			name: "recording only sequence with minute interval",
			seq: alertingv0alpha1.RuleSequence{
				ObjectMeta: metav1.ObjectMeta{Name: "seq-rec-only", Namespace: "org-2"},
				Spec: alertingv0alpha1.RuleSequenceSpec{
					Trigger: alertingv0alpha1.RuleSequenceIntervalTrigger{
						Interval: alertingv0alpha1.RuleSequencePromDuration("1m"),
					},
					RecordingRules: []alertingv0alpha1.RuleSequenceRuleRef{
						{Name: "rec-1"},
					},
				},
			},
			want: models.SchedulableRuleSequence{
				OrgID:             2,
				UID:               "seq-rec-only",
				IntervalSeconds:   60,
				RecordingRuleRefs: []string{"rec-1"},
				AlertRuleRefs:     []string{},
			},
		},
		{
			name: "invalid interval returns error",
			seq: alertingv0alpha1.RuleSequence{
				ObjectMeta: metav1.ObjectMeta{Name: "seq-bad", Namespace: "default"},
				Spec: alertingv0alpha1.RuleSequenceSpec{
					Trigger: alertingv0alpha1.RuleSequenceIntervalTrigger{
						Interval: alertingv0alpha1.RuleSequencePromDuration("not-a-duration"),
					},
					RecordingRules: []alertingv0alpha1.RuleSequenceRuleRef{
						{Name: "rec-1"},
					},
				},
			},
			wantErr: "invalid interval",
		},
		{
			name: "cloud stack namespace maps to its organization",
			seq: alertingv0alpha1.RuleSequence{
				ObjectMeta: metav1.ObjectMeta{Name: "seq-stack", Namespace: "stacks-12345"},
				Spec: alertingv0alpha1.RuleSequenceSpec{
					Trigger: alertingv0alpha1.RuleSequenceIntervalTrigger{
						Interval: alertingv0alpha1.RuleSequencePromDuration("10s"),
					},
					AlertingRules: []alertingv0alpha1.RuleSequenceRuleRef{{Name: "alert-1"}},
				},
			},
			want: models.SchedulableRuleSequence{
				OrgID:             1,
				UID:               "seq-stack",
				IntervalSeconds:   10,
				RecordingRuleRefs: []string{},
				AlertRuleRefs:     []string{"alert-1"},
			},
		},
		{
			name: "missing namespace returns error",
			seq: alertingv0alpha1.RuleSequence{
				ObjectMeta: metav1.ObjectMeta{Name: "seq-no-ns"},
				Spec: alertingv0alpha1.RuleSequenceSpec{
					Trigger: alertingv0alpha1.RuleSequenceIntervalTrigger{
						Interval: alertingv0alpha1.RuleSequencePromDuration("10s"),
					},
				},
			},
			wantErr: "does not map to an organization",
		},
		{
			name: "invalid org namespace returns error",
			seq: alertingv0alpha1.RuleSequence{
				ObjectMeta: metav1.ObjectMeta{Name: "seq-bad-ns", Namespace: "org-abc"},
				Spec: alertingv0alpha1.RuleSequenceSpec{
					Trigger: alertingv0alpha1.RuleSequenceIntervalTrigger{
						Interval: alertingv0alpha1.RuleSequencePromDuration("10s"),
					},
				},
			},
			wantErr: "invalid namespace",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := convertRuleSequence(tc.seq)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

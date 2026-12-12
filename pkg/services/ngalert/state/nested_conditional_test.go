package state_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/benbjohnson/clock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/grafana/grafana/pkg/expr"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/state"
)

// nestedConditionalDepth matches the depth that overflows text/template parsing.
// Scheduled evaluation, backtesting, and the rule test API all reach that parser
// through ProcessEvalResults.
const nestedConditionalDepth = 500_000

func TestProcessEvalResultsAllowsShallowTemplates(t *testing.T) {
	transitions, err := processTemplatedRule(t, "{{if true}}ok{{end}}", "{{with true}}ok{{end}}")
	require.NoError(t, err)
	require.NotEmpty(t, transitions)
	require.Equal(t, "ok", transitions[0].State.Annotations["summary"])
	require.Equal(t, "ok", transitions[0].State.Labels["ticket"])
}

func TestProcessEvalResultsRejectsDeeplyNestedTemplates(t *testing.T) {
	for _, kind := range []string{"if", "with"} {
		t.Run("annotation/"+kind, func(t *testing.T) {
			_, err := processTemplatedRule(t, nestedConditionalTemplate(kind, nestedConditionalDepth), "ok")
			require.Error(t, err)
		})
		t.Run("label/"+kind, func(t *testing.T) {
			_, err := processTemplatedRule(t, "ok", nestedConditionalTemplate(kind, nestedConditionalDepth))
			require.Error(t, err)
		})
	}
}

func processTemplatedRule(t *testing.T, annotation, label string) (state.StateTransitions, error) {
	t.Helper()
	now := time.Unix(0, 0)
	mgr := state.NewManager(state.ManagerCfg{
		Clock:  clock.New(),
		Log:    log.NewNopLogger(),
		Tracer: tracing.InitializeTracerForTest(),
		Images: &state.NoopImageService{},
	}, state.NewNoopPersister())

	rule := &models.AlertRule{
		OrgID:        1,
		Title:        "nested-template",
		UID:          "nested-template",
		NamespaceUID: "folder",
		Condition:    "A",
		Data: []models.AlertQuery{{
			RefID:         "A",
			DatasourceUID: expr.DatasourceUID,
		}},
		Annotations:     map[string]string{"summary": annotation},
		Labels:          map[string]string{"ticket": label},
		IntervalSeconds: 60,
		NoDataState:     models.NoData,
		ExecErrState:    models.ErrorErrState,
	}
	return mgr.ProcessEvalResults(context.Background(), now, rule, eval.Results{{
		State:       eval.Normal,
		Instance:    data.Labels{"instance": "a"},
		EvaluatedAt: now,
	}}, nil, nil)
}

func nestedConditionalTemplate(kind string, depth int) string {
	open := "{{if true}}"
	if kind == "with" {
		open = "{{with true}}"
	}
	var b strings.Builder
	b.Grow(depth*(len(open)+len("{{end}}")) + len("ok"))
	for i := 0; i < depth; i++ {
		b.WriteString(open)
	}
	b.WriteString("ok")
	for i := 0; i < depth; i++ {
		b.WriteString("{{end}}")
	}
	return b.String()
}

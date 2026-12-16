package expr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/grafana/grafana/pkg/expr/metrics"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/dsquerierclient"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
)

// nestingChildEnv selects the child process that actually parses the expression.
// Stack overflow in the Go runtime calls throw, which aborts the process, so the
// parent has to observe a separate process.
const nestingChildEnv = "GRAFANA_MATH_NESTING_CHILD"

// nestingStackLimit is the goroutine stack ceiling used in the child. The runtime
// default is 1GB. The expressions below are deeper than that default as well;
// the lower ceiling only keeps the abort from allocating the full default
// before the test reports it.
const nestingStackLimit = 32 << 20

// nestingDepth is large enough that one recursive call per parenthesis, unary
// operator, or function argument overflows a 1GB goroutine stack. Measured
// frames are a few hundred bytes each.
const nestingDepth = 6_000_000

func TestMathExpressionNestingDoesNotAbortTheProcess(t *testing.T) {
	shapes := []string{"parentheses", "unary-minus", "unary-not", "nested-call"}

	if os.Getenv(nestingChildEnv) == "1" {
		debug.SetMaxStack(nestingStackLimit)
		shape := os.Getenv("GRAFANA_MATH_SHAPE")
		if err := exerciseMathExpression(shape); err != nil {
			fmt.Fprintf(os.Stderr, "math expression failed closed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("math expression calls returned")
		os.Exit(0)
	}

	for _, shape := range shapes {
		t.Run(shape, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestMathExpressionNestingDoesNotAbortTheProcess$", "-test.v")
			cmd.Env = childEnv(shape)
			out, err := cmd.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte("math expression calls returned")) {
				// Runtime throws print the whole goroutine stack even when
				// GOTRACEBACK=none. Keep the failure short.
				if len(out) > 512 {
					out = out[:512]
				}
				t.Fatalf("math expression %s aborted the process instead of returning: %v\n%s", shape, err, out)
			}
		})
	}
}

// exerciseMathExpression runs the query and alerting entry points. A shallow
// expression must still evaluate. A deeply nested one must return, whether the
// result is a value or an error; aborting the process is the failure.
func exerciseMathExpression(shape string) error {
	svc := newMathNestingService()
	ctx := context.Background()

	shallow, err := svc.TransformData(ctx, time.Unix(0, 0), mathRequest("40+2"))
	if err != nil {
		return fmt.Errorf("shallow expression: %w", err)
	}
	got, err := scalarValue(shallow, "A")
	if err != nil {
		return fmt.Errorf("shallow expression: %w", err)
	}
	if got != 42 {
		return fmt.Errorf("shallow expression evaluated to %v", got)
	}

	deep := deepMathExpression(shape, nestingDepth)
	// Query execution and alert-rule pipeline builds both parse here. Any
	// ordinary error is a safe return. A stack overflow aborts the process
	// and never reaches the lines below.
	_, _ = svc.TransformData(ctx, time.Unix(0, 0), mathRequest(deep))
	_, _ = svc.BuildPipeline(ctx, mathRequest(deep))
	return nil
}

func childEnv(shape string) []string {
	env := make([]string, 0, len(os.Environ())+3)
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "GOTRACEBACK=") {
			continue
		}
		env = append(env, e)
	}
	return append(env, "GOTRACEBACK=none", nestingChildEnv+"=1", "GRAFANA_MATH_SHAPE="+shape)
}

func deepMathExpression(shape string, depth int) string {
	switch shape {
	case "parentheses":
		return strings.Repeat("(", depth) + "1" + strings.Repeat(")", depth)
	case "unary-minus":
		// Consecutive symbol characters are one lexer token. A space makes each
		// minus its own unary operator, which is the recursive production.
		return strings.Repeat("- ", depth) + "1"
	case "unary-not":
		return strings.Repeat("! ", depth) + "1"
	case "nested-call":
		return strings.Repeat("abs(", depth) + "1" + strings.Repeat(")", depth)
	default:
		panic("unknown shape " + shape)
	}
}

func newMathNestingService() *Service {
	cfg := setting.NewCfg()
	// Default in conf/defaults.ini [expressions] enabled = true.
	cfg.ExpressionsEnabled = true
	tracer := tracing.NewNoopTracerService()
	features := featuremgmt.WithFeatures()
	return &Service{
		cfg:                       cfg,
		features:                  features,
		tracer:                    tracer,
		metrics:                   metrics.NewSSEMetrics(prometheus.NewRegistry()),
		qsDatasourceClientBuilder: dsquerierclient.NewNullQSDatasourceClientBuilder(),
		converter: &ResultConverter{
			Features: features,
			Tracer:   tracer,
		},
	}
}

func mathRequest(expression string) *Request {
	raw, err := json.Marshal(map[string]any{
		"refId":      "A",
		"datasource": map[string]string{"type": "__expr__", "uid": "__expr__"},
		"type":       "math",
		"expression": expression,
	})
	if err != nil {
		panic(err)
	}
	ds, err := DataSourceModelFromNodeType(TypeCMDNode)
	if err != nil {
		panic(err)
	}
	return &Request{
		Queries: []Query{{
			RefID:      "A",
			DataSource: ds,
			JSON:       raw,
			TimeRange:  AbsoluteTimeRange{From: time.Unix(0, 0).UTC(), To: time.Unix(60, 0).UTC()},
		}},
	}
}

func scalarValue(resp *backend.QueryDataResponse, refID string) (float64, error) {
	if resp == nil {
		return 0, fmt.Errorf("nil response")
	}
	res, ok := resp.Responses[refID]
	if !ok {
		return 0, fmt.Errorf("missing response %s", refID)
	}
	if res.Error != nil {
		return 0, res.Error
	}
	if len(res.Frames) == 0 || len(res.Frames[0].Fields) == 0 || res.Frames[0].Fields[0].Len() == 0 {
		return 0, fmt.Errorf("response %s has no value", refID)
	}
	switch n := res.Frames[0].Fields[0].At(0).(type) {
	case *float64:
		if n == nil {
			return 0, fmt.Errorf("nil value")
		}
		return *n, nil
	case float64:
		return n, nil
	default:
		return 0, fmt.Errorf("unexpected value type %T", res.Frames[0].Fields[0].At(0))
	}
}

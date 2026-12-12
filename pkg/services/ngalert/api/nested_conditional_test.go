package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/grafana/grafana/pkg/expr"
	"github.com/grafana/grafana/pkg/infra/log"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	acMock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	"github.com/grafana/grafana/pkg/services/ngalert/eval/eval_mocks"
	fakes "github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/web"
)

// nestedConditionalDepth is large enough that parsing nested if or with blocks
// overflows the goroutine stack. The JSON body limit is larger than a template
// of this depth, and rule validation does not cap annotation or label length.
const nestedConditionalDepth = 500_000

func TestRuleTestRouteAllowsViewerReadPermission(t *testing.T) {
	viewer := acMock.New().WithPermissions([]ac.Permission{
		{Action: ac.ActionAlertingRuleRead, Scope: folder.ScopeFoldersAll},
		{Action: folder.ActionFoldersRead, Scope: folder.ScopeFoldersAll},
	})
	rec := callRuleTestAuthorize(t, viewer)
	require.NotEqual(t, http.StatusForbidden, rec.Code)
	require.NotEqual(t, http.StatusUnauthorized, rec.Code)

	withoutRuleRead := acMock.New().WithPermissions([]ac.Permission{
		{Action: folder.ActionFoldersRead, Scope: folder.ScopeFoldersAll},
	})
	denied := callRuleTestAuthorize(t, withoutRuleRead)
	require.Equal(t, http.StatusForbidden, denied.Code)
}

func TestRouteTestGrafanaRuleConfigAllowsViewerExpressionRule(t *testing.T) {
	body := testRuleBody(t, "{{if true}}ok{{end}}", "{{with true}}ok{{end}}")
	resp := testGrafanaRuleAsViewer(t, body)
	require.Equal(t, http.StatusOK, resp.Status(), string(resp.Body()))

	var alerts []map[string]any
	require.NoError(t, json.Unmarshal(resp.Body(), &alerts))
	require.NotEmpty(t, alerts)
	annotations, ok := alerts[0]["annotations"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "ok", annotations["summary"])
	labels, ok := alerts[0]["labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "ok", labels["ticket"])
}

func TestRouteTestGrafanaRuleConfigRejectsDeeplyNestedTemplates(t *testing.T) {
	for _, kind := range []string{"if", "with"} {
		t.Run("annotation/"+kind, func(t *testing.T) {
			body := testRuleBody(t, nestedConditionalTemplate(kind, nestedConditionalDepth), "ok")
			resp := testGrafanaRuleAsViewer(t, body)
			requireRejectedTemplate(t, resp)
		})
		t.Run("label/"+kind, func(t *testing.T) {
			body := testRuleBody(t, "ok", nestedConditionalTemplate(kind, nestedConditionalDepth))
			resp := testGrafanaRuleAsViewer(t, body)
			requireRejectedTemplate(t, resp)
		})
	}
}

func requireRejectedTemplate(t *testing.T, resp interface {
	Status() int
	Body() []byte
}) {
	t.Helper()
	status := resp.Status()
	require.GreaterOrEqual(t, status, 400, string(resp.Body()))
	require.NotEqual(t, http.StatusUnauthorized, status, string(resp.Body()))
	require.NotEqual(t, http.StatusForbidden, status, string(resp.Body()))
}

func callRuleTestAuthorize(t *testing.T, access *acMock.Mock) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rule/test/grafana", nil)
	rec := httptest.NewRecorder()
	rc := &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodPost, rec),
		},
		SignedInUser: &user.SignedInUser{OrgID: 1},
		Logger:       log.NewNopLogger(),
	}
	handler := (&API{AccessControl: access}).authorize(http.MethodPost, "/api/v1/rule/test/grafana")
	handler.(func(*contextmodel.ReqContext))(rc)
	return rec
}

func testGrafanaRuleAsViewer(t *testing.T, body definitions.PostableExtendedRuleNodeExtended) interface {
	Status() int
	Body() []byte
} {
	t.Helper()
	rc := &contextmodel.ReqContext{
		Context: &web.Context{
			Req: httptest.NewRequest(http.MethodPost, "/api/v1/rule/test/grafana", nil),
		},
		SignedInUser: &user.SignedInUser{OrgID: 1},
		Logger:       log.NewNopLogger(),
	}
	// Viewer can read folders and alert rules, and has no datasource query permission.
	// The only query uses the built-in expression datasource, which skips that check.
	access := acMock.New().WithPermissions([]ac.Permission{
		{Action: ac.ActionAlertingRuleRead, Scope: folder.ScopeFoldersAll},
		{Action: folder.ActionFoldersRead, Scope: folder.ScopeFoldersAll},
	})
	f := randFolder()
	ruleStore := fakes.NewRuleStore(t)
	ruleStore.Folders[rc.OrgID] = []*folder.Folder{f}
	body.NamespaceUID = f.UID

	evaluator := &eval_mocks.ConditionEvaluatorMock{}
	evaluator.EXPECT().Evaluate(mock.Anything, mock.Anything).Return(eval.Results{{
		State:       eval.Normal,
		Instance:    data.Labels{"instance": "a"},
		EvaluatedAt: time.Unix(0, 0),
	}}, nil)

	srv := createTestingApiSrv(t, nil, access, eval_mocks.NewEvaluatorFactory(evaluator), featuremgmt.WithFeatures(), ruleStore)
	return srv.RouteTestGrafanaRuleConfig(rc, body)
}

func testRuleBody(t *testing.T, annotation, label string) definitions.PostableExtendedRuleNodeExtended {
	t.Helper()
	return definitions.PostableExtendedRuleNodeExtended{
		RuleGroup: "nested",
		Rule: definitions.PostableExtendedRuleNode{
			ApiRuleNode: &definitions.ApiRuleNode{
				Annotations: map[string]string{"summary": annotation},
				Labels:      map[string]string{"ticket": label},
			},
			GrafanaManagedAlert: &definitions.PostableGrafanaRule{
				Title:     "nested-template",
				Condition: "A",
				Data: []definitions.AlertQuery{{
					RefID:             "A",
					DatasourceUID:     expr.DatasourceUID,
					RelativeTimeRange: definitions.RelativeTimeRange{From: 600, To: 0},
				}},
				NoDataState:  definitions.NoData,
				ExecErrState: definitions.AlertingErrState,
			},
		},
	}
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

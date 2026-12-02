package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grafana/grafana/pkg/api/response"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/web"
)

// importBodyReadSlack is how far past web.MaxBindBodyBytes a capped reader may
// pull while detecting the limit. http.MaxBytesReader reads one extra byte.
const importBodyReadSlack = 64 << 10

// countingReader yields n bytes of 'A' and then EOF, counting what was consumed.
type countingReader struct {
	remain int
	read   int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	if r.remain <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > r.remain {
		n = r.remain
	}
	for i := 0; i < n; i++ {
		p[i] = 'A'
	}
	r.remain -= n
	r.read += int64(n)
	return n, nil
}

func importRequest(contentType string, body io.Reader) *contextmodel.ReqContext {
	req := httptest.NewRequest(http.MethodPost, "/api/convert/prometheus/config/v1/rules", body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return &contextmodel.ReqContext{Context: &web.Context{Req: req}}
}

// These handlers are the Prometheus-compatible import operations that parse the
// request body through parseJSONOrYAML. Each one must stop at the shared JSON
// binder cap instead of reading the body to completion.
func TestConvertPrometheusImportRejectsOversizedBody(t *testing.T) {
	handler := &ConvertPrometheusApiHandler{}
	cases := []struct {
		name        string
		contentType string
		call        func(*contextmodel.ReqContext) response.Response
	}{
		{
			name: "PostRuleGroups/empty-content-type",
			call: handler.RouteConvertPrometheusPostRuleGroups,
		},
		{
			name:        "PostRuleGroups/application/yaml",
			contentType: "application/yaml",
			call:        handler.RouteConvertPrometheusPostRuleGroups,
		},
		{
			name:        "PostRuleGroups/application/json",
			contentType: "application/json",
			call:        handler.RouteConvertPrometheusPostRuleGroups,
		},
		{
			name: "PostRuleGroup/empty-content-type",
			call: handler.RouteConvertPrometheusPostRuleGroup,
		},
		{
			name: "CortexPostRuleGroups/empty-content-type",
			call: handler.RouteConvertPrometheusCortexPostRuleGroups,
		},
		{
			name: "CortexPostRuleGroup/empty-content-type",
			call: handler.RouteConvertPrometheusCortexPostRuleGroup,
		},
		{
			name: "PostAlertmanagerConfig/empty-content-type",
			call: handler.RouteConvertPrometheusPostAlertmanagerConfig,
		},
		{
			name:        "PostAlertmanagerConfig/application/json",
			contentType: "application/json",
			call:        handler.RouteConvertPrometheusPostAlertmanagerConfig,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := &countingReader{remain: web.MaxBindBodyBytes + importBodyReadSlack + 1}
			ctx := importRequest(tc.contentType, body)

			resp := tc.call(ctx)
			if resp == nil {
				t.Fatal("expected the import handler to reject the oversized body")
			}
			if resp.Status() < 400 {
				t.Fatalf("status = %d, want a client or server error", resp.Status())
			}
			// A fix that buffers the whole body and then rejects it still fails:
			// the reader must not be asked for more than the cap plus detection slack.
			if body.read > int64(web.MaxBindBodyBytes)+importBodyReadSlack {
				t.Fatalf("handler read %d bytes, want at most %d", body.read, int64(web.MaxBindBodyBytes)+importBodyReadSlack)
			}
		})
	}
}

func TestParseJSONOrYAMLAcceptsSmallRuleGroups(t *testing.T) {
	const yamlBody = "prod:\n  - name: group\n    rules:\n      - alert: HighCPU\n        expr: up == 0\n"
	const jsonBody = `{"prod":[{"name":"group","rules":[{"alert":"HighCPU","expr":"up == 0"}]}]}`

	cases := []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "empty-content-type", body: yamlBody},
		{name: "application/yaml", contentType: "application/yaml", body: yamlBody},
		{name: "application/json", contentType: "application/json", body: jsonBody},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := importRequest(tc.contentType, strings.NewReader(tc.body))
			var got map[string][]apimodels.PrometheusRuleGroup
			if err := parseJSONOrYAML(ctx, &got); err != nil {
				t.Fatalf("parseJSONOrYAML: %v", err)
			}
			groups := got["prod"]
			if len(groups) != 1 || groups[0].Name != "group" || len(groups[0].Rules) != 1 || groups[0].Rules[0].Alert != "HighCPU" {
				t.Fatalf("parsed groups = %#v", got)
			}
		})
	}
}

func TestParseJSONOrYAMLAcceptsSmallAlertmanagerConfig(t *testing.T) {
	const yamlBody = "alertmanager_config: |\n  route:\n    receiver: empty\ntemplate_files: {}\n"
	const jsonBody = `{"alertmanager_config":"route:\n  receiver: empty\n","template_files":{}}`

	cases := []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "empty-content-type", body: yamlBody},
		{name: "application/json", contentType: "application/json", body: jsonBody},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := importRequest(tc.contentType, strings.NewReader(tc.body))
			var got apimodels.AlertmanagerUserConfig
			if err := parseJSONOrYAML(ctx, &got); err != nil {
				t.Fatalf("parseJSONOrYAML: %v", err)
			}
			if !strings.Contains(got.AlertmanagerConfig, "receiver: empty") {
				t.Fatalf("alertmanager_config = %q", got.AlertmanagerConfig)
			}
		})
	}
}

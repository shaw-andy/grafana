package historian

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/grafana/alerting/http/instrument/instrumenttest"
	"github.com/grafana/alerting/notify/historian/lokiclient"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
)

// TestMergeServesOnlyObjectInstanceLabels is the state-history query path behind
// GET /api/v1/rules/history when the Loki backend is enabled.
//
// A caller who can push to that Loki can place a line on the state-history stream
// whose JSON has previous and current set but labels null, missing, or not an object.
// Those lines unmarshal into LokiEntry and are currently copied into the dataframe
// unchanged. The history API JSON-encodes that frame for every signed-in user who
// opens the range. Each served line must therefore carry instance labels that are a
// JSON object, and a well-formed sibling line in the same stream must still be served.
func TestMergeServesOnlyObjectInstanceLabels(t *testing.T) {
	const healthyLine = `{"schemaVersion":1,"previous":"Normal","current":"Alerting","labels":{"alertname":"cpu"},"ruleUID":"rule-ok"}`
	poisoned := []struct {
		name string
		line string
	}{
		{name: "null labels", line: `{"schemaVersion":1,"previous":"Normal","current":"Alerting","labels":null,"ruleUID":"rule-null"}`},
		{name: "missing labels", line: `{"schemaVersion":1,"previous":"Pending","current":"Alerting","ruleUID":"rule-missing"}`},
		{name: "numeric labels", line: `{"schemaVersion":1,"previous":"Normal","current":"Pending","labels":1,"ruleUID":"rule-number"}`},
		{name: "array labels", line: `{"schemaVersion":1,"previous":"Normal","current":"Pending","labels":["not","a","map"],"ruleUID":"rule-array"}`},
	}

	for i, tc := range poisoned {
		t.Run(tc.name, func(t *testing.T) {
			// Loki query_range samples are [nanosecond timestamp, log line]. Unmarshal them
			// with the historian client so the line text is whatever that client would hand to merge.
			payload := []byte(`{
				"data": {
					"result": [{
						"stream": {"from":"state-history","orgID":"1","folderUID":"folder-a"},
						"values": [
							["1000000000", ` + jsonString(healthyLine) + `],
							["` + jsonNano(int64(i+2)) + `", ` + jsonString(tc.line) + `]
						]
					}]
				}
			}`)

			var queried lokiclient.QueryRes
			require.NoError(t, json.Unmarshal(payload, &queried))
			require.Len(t, queried.Data.Result[0].Values, 2)
			require.JSONEq(t, tc.line, queried.Data.Result[0].Values[1].V)

			loki := createTestLokiBackend(t, instrumenttest.NewFakeRequester(), metrics.NewHistorianMetrics(prometheus.NewRegistry(), metrics.Subsystem))
			// No folder filter: readers who can see every rule take this path, and a pushed
			// line is not dropped for lack of folderUID.
			frame, err := loki.merge(queried.Data.Result, nil)
			require.NoError(t, err)

			// RouteQueryStateHistory responds with json.Marshal of this frame.
			body, err := json.Marshal(frame)
			require.NoError(t, err)

			lines := historyLineJSON(t, body)
			var servedHealthy bool
			for _, line := range lines {
				labels := requireInstanceLabelsObject(t, line)
				var decoded struct {
					RuleUID string `json:"ruleUID"`
				}
				require.NoError(t, json.Unmarshal(line, &decoded))
				if decoded.RuleUID == "rule-ok" && labels["alertname"] == "cpu" {
					servedHealthy = true
				}
			}
			require.True(t, servedHealthy, "well-formed state transition was dropped while rejecting poisoned labels; body: %s", body)
		})
	}
}

func jsonNano(seconds int64) string {
	return fmt.Sprintf("%d", seconds*int64(time.Second))
}

func jsonString(s string) string {
	encoded, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

func historyLineJSON(t *testing.T, frameJSON []byte) []json.RawMessage {
	t.Helper()
	var wire struct {
		Data struct {
			Values []json.RawMessage `json:"values"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(frameJSON, &wire))
	require.GreaterOrEqual(t, len(wire.Data.Values), 2, "history frame must include time and line columns: %s", frameJSON)

	var column []json.RawMessage
	require.NoError(t, json.Unmarshal(wire.Data.Values[1], &column))
	lines := make([]json.RawMessage, 0, len(column))
	for _, cell := range column {
		lines = append(lines, unwrapJSONString(t, cell))
	}
	return lines
}

// Frame JSON may embed the log line as an object or as a JSON string of that object.
func unwrapJSONString(t *testing.T, raw json.RawMessage) json.RawMessage {
	t.Helper()
	if len(raw) == 0 || raw[0] != '"' {
		return raw
	}
	var decoded string
	require.NoError(t, json.Unmarshal(raw, &decoded))
	return json.RawMessage(decoded)
}

func requireInstanceLabelsObject(t *testing.T, line json.RawMessage) map[string]string {
	t.Helper()
	var payload map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(line, &payload), "served history line is not a JSON object: %s", line)
	raw, ok := payload["labels"]
	require.True(t, ok, "served history line omitted instance labels: %s", line)
	require.Greater(t, len(raw), 0, "served history line has empty labels: %s", line)
	require.Equalf(t, byte('{'), raw[0], "served history line labels must be a JSON object, got %s", raw)

	var labels map[string]string
	require.NoError(t, json.Unmarshal(raw, &labels), "served history line labels are not a string map: %s", raw)
	return labels
}

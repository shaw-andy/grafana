package dashboardsnapshots

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRemoveDashboardLinks(t *testing.T) {
	const stored = `{
		"links": [{"title": "Dashboard link", "url": "/logout"}],
		"panels": [
			{
				"type": "canvas",
				"links": [{"title": "Header", "url": "/logout"}],
				"options": {"root": {"elements": [{"name": "el", "links": [{"url": "/profile/switch-org/2"}]}]}},
				"fieldConfig": {
					"defaults": {"links": [{"url": "/logout"}], "unit": "short"},
					"overrides": [{
						"matcher": {"id": "byName", "options": "Value"},
						"properties": [
							{"id": "unit", "value": "bytes"},
							{"id": "links", "value": [{"url": "/profile/switch-org/2"}]}
						]
					}]
				},
				"targets": [{"refId": "A", "snapshot": [{"schema": {"fields": [{"name": "Value", "config": {"links": [{"url": "/logout"}]}}]}, "data": {"values": [[1]]}}]}]
			},
			{
				"type": "row",
				"collapsed": true,
				"panels": [{"type": "stat", "fieldConfig": {"defaults": {"links": [{"url": "/logout"}]}, "overrides": []}}]
			}
		]
	}`

	var dashboard map[string]any
	require.NoError(t, json.Unmarshal([]byte(stored), &dashboard))
	original, err := json.Marshal(dashboard)
	require.NoError(t, err)

	trimmed := RemoveDashboardLinks(dashboard)

	out, err := json.Marshal(trimmed)
	require.NoError(t, err)
	require.NotContains(t, string(out), "/logout")
	require.NotContains(t, string(out), "/profile/switch-org/")
	require.Contains(t, string(out), `{"id":"unit","value":"bytes"}`)
	require.Contains(t, string(out), `"values":[[1]]`)

	after, err := json.Marshal(dashboard)
	require.NoError(t, err)
	require.JSONEq(t, string(original), string(after), "input must not be modified")

	require.Nil(t, RemoveDashboardLinks(nil))
}

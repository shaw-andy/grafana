package dashboardsnapshots

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemovePanelTransformations(t *testing.T) {
	t.Run("removes transformations from classic panels and panels nested in collapsed rows", func(t *testing.T) {
		var dashboard map[string]any
		require.NoError(t, json.Unmarshal([]byte(`{
			"panels": [
				{"id": 1, "transformations": [{"id": "filterByValue"}], "targets": [{"refId": "A"}]},
				{"id": 2, "type": "row", "collapsed": true, "panels": [
					{"id": 3, "transformations": [{"id": "calculateField"}]}
				]}
			]
		}`), &dashboard))

		RemovePanelTransformations(dashboard)

		panels := dashboard["panels"].([]any)
		assert.NotContains(t, panels[0], "transformations")
		assert.Contains(t, panels[0], "targets")
		nested := panels[1].(map[string]any)["panels"].([]any)
		assert.NotContains(t, nested[0], "transformations")
	})

	t.Run("removes transformations from schema v2 panel query groups", func(t *testing.T) {
		var dashboard map[string]any
		require.NoError(t, json.Unmarshal([]byte(`{
			"elements": {
				"panel-1": {"kind": "Panel", "spec": {"data": {"kind": "QueryGroup", "spec": {
					"queries": [{"kind": "PanelQuery"}],
					"transformations": [{"kind": "Transformation", "group": "organize"}]
				}}}},
				"lib-1": {"kind": "LibraryPanel", "spec": {"id": 2}}
			}
		}`), &dashboard))

		RemovePanelTransformations(dashboard)

		dataSpec := dashboard["elements"].(map[string]any)["panel-1"].(map[string]any)["spec"].(map[string]any)["data"].(map[string]any)["spec"].(map[string]any)
		assert.NotContains(t, dataSpec, "transformations")
		assert.Contains(t, dataSpec, "queries")
	})

	t.Run("ignores missing or malformed panel lists", func(t *testing.T) {
		RemovePanelTransformations(nil)
		RemovePanelTransformations(map[string]any{"panels": "not-a-list", "elements": []any{}})
		RemovePanelTransformations(map[string]any{"panels": []any{"not-a-panel"}, "elements": map[string]any{"x": "y"}})
	})
}

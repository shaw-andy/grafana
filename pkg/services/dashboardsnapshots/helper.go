package dashboardsnapshots

import (
	"fmt"

	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
)

// PrepareLocalSnapshot prepares the command for a local snapshot and returns the snapshot URL.
func PrepareLocalSnapshot(cmd *CreateDashboardSnapshotCommand, originalDashboardURL string) (string, error) {
	cmd.Dashboard.SetNestedField(originalDashboardURL, "snapshot", "originalUrl")

	if cmd.Name == "" {
		cmd.Name = "Unnamed snapshot"
	}

	if cmd.Key == "" {
		key, err := util.GetRandomString(32)
		if err != nil {
			return "", err
		}
		cmd.Key = key
	}

	if cmd.DeleteKey == "" {
		deleteKey, err := util.GetRandomString(32)
		if err != nil {
			return "", err
		}
		cmd.DeleteKey = deleteKey
	}

	return setting.ToAbsUrl("dashboard/snapshot/" + cmd.Key), nil
}

// RemoveVisibilityRules deletes schema v2 layout visibility rules (conditionalRendering) from a snapshot
// dashboard. Snapshots are readable by anyone with the key, and the rules' comparison values and patterns
// are not otherwise part of the dashboard.
func RemoveVisibilityRules(dashboard map[string]any) {
	removeConditionalRendering(dashboard["layout"])
	if spec, ok := dashboard["spec"].(map[string]any); ok {
		removeConditionalRendering(spec["layout"])
	}
}

func removeConditionalRendering(node any) {
	switch v := node.(type) {
	case map[string]any:
		delete(v, "conditionalRendering")
		for _, child := range v {
			removeConditionalRendering(child)
		}
	case []any:
		for _, child := range v {
			removeConditionalRendering(child)
		}
	}
}

func CreateOriginalDashboardURL(cmd *CreateDashboardSnapshotCommand) (string, error) {
	dashUID := cmd.Dashboard.GetNestedString("uid")
	if ok := util.IsValidShortUID(dashUID); !ok {
		return "", fmt.Errorf("invalid dashboard UID")
	}

	return fmt.Sprintf("/d/%v", dashUID), nil
}

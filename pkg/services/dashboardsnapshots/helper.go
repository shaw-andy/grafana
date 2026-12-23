package dashboardsnapshots

import (
	"fmt"

	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
)

// RemovePanelTransformations deletes the transformation list from every panel of a classic or
// schema v2 snapshot dashboard. Snapshots are readable by anyone with the link, and transformation
// options can hold filter values, expressions and field names that are not part of the frozen series.
func RemovePanelTransformations(dashboard map[string]any) {
	if dashboard == nil {
		return
	}

	removeClassicPanelTransformations(dashboard["panels"])

	elements, _ := dashboard["elements"].(map[string]any)
	for _, element := range elements {
		el, _ := element.(map[string]any)
		spec, _ := el["spec"].(map[string]any)
		data, _ := spec["data"].(map[string]any)
		dataSpec, _ := data["spec"].(map[string]any)
		delete(dataSpec, "transformations")
	}
}

func removeClassicPanelTransformations(panels any) {
	list, _ := panels.([]any)
	for _, p := range list {
		panel, ok := p.(map[string]any)
		if !ok {
			continue
		}
		delete(panel, "transformations")
		removeClassicPanelTransformations(panel["panels"])
	}
}

// PrepareLocalSnapshot prepares the command for a local snapshot and returns the snapshot URL.
func PrepareLocalSnapshot(cmd *CreateDashboardSnapshotCommand, originalDashboardURL string) (string, error) {
	if cmd.Dashboard != nil {
		RemovePanelTransformations(cmd.Dashboard.Object)
	}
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

func CreateOriginalDashboardURL(cmd *CreateDashboardSnapshotCommand) (string, error) {
	dashUID := cmd.Dashboard.GetNestedString("uid")
	if ok := util.IsValidShortUID(dashUID); !ok {
		return "", fmt.Errorf("invalid dashboard UID")
	}

	return fmt.Sprintf("/d/%v", dashUID), nil
}

package dashboardsnapshots

// RemoveDashboardLinks returns a copy of a snapshot dashboard with every link list emptied.
// Snapshots can be read without signing in, and a link kept in one runs with the viewer's own
// session, so panel header links, field config data links, `links` override properties and
// links nested in panel options or snapshot data frames are all cleared. This also covers
// snapshots stored before the frontend started trimming field config links.
func RemoveDashboardLinks(dashboard map[string]any) map[string]any {
	if dashboard == nil {
		return nil
	}
	return removeLinks(dashboard).(map[string]any)
}

func removeLinks(value any) any {
	switch node := value.(type) {
	case map[string]any:
		_, hasValue := node["value"]
		isLinksOverrideProperty := hasValue && node["id"] == "links"
		out := make(map[string]any, len(node))
		for key, child := range node {
			_, isList := child.([]any)
			if (key == "links" && isList) || (isLinksOverrideProperty && key == "value") {
				out[key] = []any{}
				continue
			}
			out[key] = removeLinks(child)
		}
		return out
	case []any:
		out := make([]any, len(node))
		for i, child := range node {
			out[i] = removeLinks(child)
		}
		return out
	default:
		return value
	}
}

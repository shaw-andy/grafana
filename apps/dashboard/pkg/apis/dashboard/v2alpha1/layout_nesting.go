package v2alpha1

import (
	json "encoding/json"

	"github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard"
)

// The generated UnmarshalJSON for the layout unions is removed by the
// post-generate-cleanup target in apps/dashboard/Makefile. The generated version
// parses the whole subtree twice at every level, and nothing bounds the nesting.

// UnmarshalJSON implements a custom JSON unmarshalling logic to decode `DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind` from JSON.
func (resource *DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind) UnmarshalJSON(raw []byte) error {
	return unmarshalLayoutUnion(raw, &resource.GridLayoutKind, &resource.AutoGridLayoutKind, &resource.RowsLayoutKind, &resource.TabsLayoutKind)
}

// UnmarshalJSON implements a custom JSON unmarshalling logic to decode `DashboardGridLayoutKindOrAutoGridLayoutKindOrTabsLayoutKindOrRowsLayoutKind` from JSON.
func (resource *DashboardGridLayoutKindOrAutoGridLayoutKindOrTabsLayoutKindOrRowsLayoutKind) UnmarshalJSON(raw []byte) error {
	return unmarshalLayoutUnion(raw, &resource.GridLayoutKind, &resource.AutoGridLayoutKind, &resource.RowsLayoutKind, &resource.TabsLayoutKind)
}

func unmarshalLayoutUnion(raw []byte, grid **DashboardGridLayoutKind, autoGrid **DashboardAutoGridLayoutKind, rows **DashboardRowsLayoutKind, tabs **DashboardTabsLayoutKind) error {
	if raw == nil {
		return nil
	}

	kind, err := dashboard.ScanLayout(raw)
	if err != nil {
		return err
	}

	switch kind {
	case "AutoGridLayout":
		var dashboardAutoGridLayoutKind DashboardAutoGridLayoutKind
		if err := json.Unmarshal(raw, &dashboardAutoGridLayoutKind); err != nil {
			return err
		}
		*autoGrid = &dashboardAutoGridLayoutKind
	case "GridLayout":
		var dashboardGridLayoutKind DashboardGridLayoutKind
		if err := json.Unmarshal(raw, &dashboardGridLayoutKind); err != nil {
			return err
		}
		*grid = &dashboardGridLayoutKind
	case "RowsLayout":
		var dashboardRowsLayoutKind DashboardRowsLayoutKind
		if err := json.Unmarshal(raw, &dashboardRowsLayoutKind); err != nil {
			return err
		}
		*rows = &dashboardRowsLayoutKind
	case "TabsLayout":
		var dashboardTabsLayoutKind DashboardTabsLayoutKind
		if err := json.Unmarshal(raw, &dashboardTabsLayoutKind); err != nil {
			return err
		}
		*tabs = &dashboardTabsLayoutKind
	}

	return nil
}

// ValidateLayoutNesting fails with dashboard.ErrLayoutNestingTooDeep when rows or
// tabs in layout are nested deeper than dashboard.MaxLayoutNestingDepth. It does
// not recurse, so a layout built in memory cannot exhaust the stack.
func ValidateLayoutNesting(layout DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind) error {
	type level struct {
		rows  *DashboardRowsLayoutKind
		tabs  *DashboardTabsLayoutKind
		depth int
	}

	pending := []level{{rows: layout.RowsLayoutKind, tabs: layout.TabsLayoutKind}}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]

		depth := current.depth + 1
		if current.rows != nil {
			for _, row := range current.rows.Spec.Rows {
				if depth > dashboard.MaxLayoutNestingDepth {
					return dashboard.ErrLayoutNestingTooDeep
				}
				pending = append(pending, level{rows: row.Spec.Layout.RowsLayoutKind, tabs: row.Spec.Layout.TabsLayoutKind, depth: depth})
			}
		}
		if current.tabs != nil {
			for _, tab := range current.tabs.Spec.Tabs {
				if depth > dashboard.MaxLayoutNestingDepth {
					return dashboard.ErrLayoutNestingTooDeep
				}
				pending = append(pending, level{rows: tab.Spec.Layout.RowsLayoutKind, tabs: tab.Spec.Layout.TabsLayoutKind, depth: depth})
			}
		}
	}

	return nil
}

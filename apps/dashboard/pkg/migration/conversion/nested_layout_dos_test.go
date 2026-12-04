package conversion

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	kjson "sigs.k8s.io/json"

	dashv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	dashv2 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v2"
	dashv2alpha1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v2alpha1"
	dashv2beta1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v2beta1"
)

// maxDashboardLayoutNesting is the deepest chain of rows or tabs layouts a
// dashboard API object may contain. The leaf grid layout does not count.
// Create, update, and read all decode this chain, and v2 to v1 conversion
// walks it again.
const maxDashboardLayoutNesting = 20

func TestNestedLayoutDecodeAcceptsLimit(t *testing.T) {
	for _, version := range layoutVersions {
		for _, shape := range []layoutShape{layoutRows, layoutTabs} {
			t.Run(version.name+"/"+string(shape), func(t *testing.T) {
				body := nestedLayoutDashboard(version.apiVersion, maxDashboardLayoutNesting, shape)
				for _, dec := range layoutDecoders {
					into := version.newDashboard()
					require.NoError(t, dec.decode(body, into), dec.name)
					require.True(t, version.hasShape(into, shape), dec.name)
				}
			})
		}
	}
}

func TestNestedLayoutDecodeRejectsBeyondLimit(t *testing.T) {
	for _, version := range layoutVersions {
		for _, shape := range []layoutShape{layoutRows, layoutTabs} {
			t.Run(version.name+"/"+string(shape), func(t *testing.T) {
				body := nestedLayoutDashboard(version.apiVersion, maxDashboardLayoutNesting+1, shape)
				for _, dec := range layoutDecoders {
					into := version.newDashboard()
					require.Error(t, dec.decode(body, into), dec.name)
				}
			})
		}
	}
}

// A full decode of this payload is quadratic in the nesting depth. Rejecting
// only after that decode still occupies an API worker, so the deeper document
// must come back as an error without costing several times the shallower one.
func TestNestedLayoutDecodeRejectsDeepPayloadWithoutQuadraticWork(t *testing.T) {
	const shallowDepth = 320
	const deepDepth = shallowDepth * 4

	for _, version := range layoutVersions {
		t.Run(version.name, func(t *testing.T) {
			shallowBody := nestedLayoutDashboard(version.apiVersion, shallowDepth, layoutRows)
			deepBody := nestedLayoutDashboard(version.apiVersion, deepDepth, layoutRows)

			shallowStart := time.Now()
			shallowErr := kjsonUnmarshalStrict(shallowBody, version.newDashboard())
			shallowElapsed := time.Since(shallowStart)

			deepStart := time.Now()
			deepErr := kjsonUnmarshalStrict(deepBody, version.newDashboard())
			deepElapsed := time.Since(deepStart)

			t.Logf("shallow depth=%d bytes=%d elapsed=%s err=%v", shallowDepth, len(shallowBody), shallowElapsed, shallowErr)
			t.Logf("deep depth=%d bytes=%d elapsed=%s err=%v", deepDepth, len(deepBody), deepElapsed, deepErr)

			require.Error(t, shallowErr)
			require.Error(t, deepErr)
			require.Less(t, deepElapsed, shallowElapsed*8+50*time.Millisecond)
		})
	}
}

func TestNestedRowsLayoutConversionAcceptsLimit(t *testing.T) {
	out := &dashv1.Dashboard{}
	require.NoError(t, ConvertDashboard_V2alpha1_to_V1(v2alpha1RowsDashboard(maxDashboardLayoutNesting), out, nil))
	panels, ok := out.Spec.Object["panels"].([]any)
	require.True(t, ok)
	require.Len(t, panels, maxDashboardLayoutNesting)

	out = &dashv1.Dashboard{}
	require.NoError(t, Convert_V2beta1_to_V1(v2beta1RowsDashboard(maxDashboardLayoutNesting), out, nil, nil))
	panels, ok = out.Spec.Object["panels"].([]any)
	require.True(t, ok)
	require.Len(t, panels, maxDashboardLayoutNesting)

	out = &dashv1.Dashboard{}
	require.NoError(t, Convert_V2_to_V1beta1(v2RowsDashboard(maxDashboardLayoutNesting), out, nil, nil))
	panels, ok = out.Spec.Object["panels"].([]any)
	require.True(t, ok)
	require.Len(t, panels, maxDashboardLayoutNesting)
}

func TestNestedTabsLayoutConversionAcceptsLimit(t *testing.T) {
	out := &dashv1.Dashboard{}
	require.NoError(t, ConvertDashboard_V2alpha1_to_V1(v2alpha1TabsDashboard(maxDashboardLayoutNesting), out, nil))
	panels, ok := out.Spec.Object["panels"].([]any)
	require.True(t, ok)
	require.Len(t, panels, maxDashboardLayoutNesting)
}

func TestNestedLayoutConversionRejectsBeyondLimit(t *testing.T) {
	depth := maxDashboardLayoutNesting + 1

	require.Error(t, ConvertDashboard_V2alpha1_to_V1(v2alpha1RowsDashboard(depth), &dashv1.Dashboard{}, nil))
	require.Error(t, ConvertDashboard_V2alpha1_to_V1(v2alpha1TabsDashboard(depth), &dashv1.Dashboard{}, nil))
	require.Error(t, Convert_V2beta1_to_V1(v2beta1RowsDashboard(depth), &dashv1.Dashboard{}, nil, nil))
	require.Error(t, Convert_V2beta1_to_V1(v2beta1TabsDashboard(depth), &dashv1.Dashboard{}, nil, nil))
	require.Error(t, Convert_V2_to_V1beta1(v2RowsDashboard(depth), &dashv1.Dashboard{}, nil, nil))
	require.Error(t, Convert_V2_to_V1beta1(v2TabsDashboard(depth), &dashv1.Dashboard{}, nil, nil))
}

// Built in memory, past the JSON scanner ceiling, so a cap that lives only in
// UnmarshalJSON does not satisfy conversion.
func TestNestedLayoutConversionRejectsDeepWalk(t *testing.T) {
	const deep = 20000

	start := time.Now()
	err := ConvertDashboard_V2alpha1_to_V1(v2alpha1RowsDashboard(deep), &dashv1.Dashboard{}, nil)
	alphaElapsed := time.Since(start)
	t.Logf("v2alpha1 rows conversion depth=%d elapsed=%s err=%v", deep, alphaElapsed, err)

	start = time.Now()
	errBeta := Convert_V2beta1_to_V1(v2beta1RowsDashboard(deep), &dashv1.Dashboard{}, nil, nil)
	betaElapsed := time.Since(start)
	t.Logf("v2beta1 rows conversion depth=%d elapsed=%s err=%v", deep, betaElapsed, errBeta)

	require.Error(t, err)
	require.Less(t, alphaElapsed, time.Second)
	require.Error(t, errBeta)
	require.Less(t, betaElapsed, time.Second)
}

type layoutShape string

const (
	layoutRows layoutShape = "rows"
	layoutTabs layoutShape = "tabs"
)

type layoutDecoder struct {
	name   string
	decode func([]byte, any) error
}

var layoutDecoders = []layoutDecoder{
	{name: "kjson.UnmarshalStrict", decode: kjsonUnmarshalStrict},
	{name: "kjson.UnmarshalCaseSensitivePreserveInts", decode: kjson.UnmarshalCaseSensitivePreserveInts},
	{name: "encoding/json.Unmarshal", decode: json.Unmarshal},
}

func kjsonUnmarshalStrict(data []byte, into any) error {
	_, err := kjson.UnmarshalStrict(data, into)
	return err
}

type layoutVersion struct {
	name         string
	apiVersion   string
	newDashboard func() any
	hasShape     func(dashboard any, shape layoutShape) bool
}

var layoutVersions = []layoutVersion{
	{
		name:         "v2",
		apiVersion:   dashv2.APIVERSION,
		newDashboard: func() any { return &dashv2.Dashboard{} },
		hasShape: func(dashboard any, shape layoutShape) bool {
			dash := dashboard.(*dashv2.Dashboard)
			if shape == layoutTabs {
				return dash.Spec.Layout.TabsLayoutKind != nil
			}
			return dash.Spec.Layout.RowsLayoutKind != nil
		},
	},
	{
		name:         "v2beta1",
		apiVersion:   dashv2beta1.APIVERSION,
		newDashboard: func() any { return &dashv2beta1.Dashboard{} },
		hasShape: func(dashboard any, shape layoutShape) bool {
			dash := dashboard.(*dashv2beta1.Dashboard)
			if shape == layoutTabs {
				return dash.Spec.Layout.TabsLayoutKind != nil
			}
			return dash.Spec.Layout.RowsLayoutKind != nil
		},
	},
	{
		name:         "v2alpha1",
		apiVersion:   dashv2alpha1.APIVERSION,
		newDashboard: func() any { return &dashv2alpha1.Dashboard{} },
		hasShape: func(dashboard any, shape layoutShape) bool {
			dash := dashboard.(*dashv2alpha1.Dashboard)
			if shape == layoutTabs {
				return dash.Spec.Layout.TabsLayoutKind != nil
			}
			return dash.Spec.Layout.RowsLayoutKind != nil
		},
	},
}

func nestedLayoutDashboard(apiVersion string, depth int, shape layoutShape) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `{"apiVersion":%q,"kind":"Dashboard","metadata":{"name":"nested","namespace":"default"},"spec":{"title":"nested","elements":{},"layout":`, apiVersion)
	open := `{"kind":"RowsLayout","spec":{"rows":[{"kind":"RowsLayoutRow","spec":{"layout":`
	close := `}}]}}`
	if shape == layoutTabs {
		open = `{"kind":"TabsLayout","spec":{"tabs":[{"kind":"TabsLayoutTab","spec":{"layout":`
		close = `}}]}}`
	}
	for i := 0; i < depth; i++ {
		b.WriteString(open)
	}
	b.WriteString(`{"kind":"GridLayout","spec":{"items":[]}}`)
	for i := 0; i < depth; i++ {
		b.WriteString(close)
	}
	b.WriteString(`}}`)
	return []byte(b.String())
}

func v2RowsDashboard(depth int) *dashv2.Dashboard {
	grid := &dashv2.DashboardGridLayoutKind{Kind: "GridLayout"}
	rowLayout := dashv2.DashboardGridLayoutKindOrAutoGridLayoutKindOrTabsLayoutKindOrRowsLayoutKind{GridLayoutKind: grid}
	var rows *dashv2.DashboardRowsLayoutKind
	for i := 0; i < depth; i++ {
		rows = &dashv2.DashboardRowsLayoutKind{
			Kind: "RowsLayout",
			Spec: dashv2.DashboardRowsLayoutSpec{
				Rows: []dashv2.DashboardRowsLayoutRowKind{{
					Kind: "RowsLayoutRow",
					Spec: dashv2.DashboardRowsLayoutRowSpec{Layout: rowLayout},
				}},
			},
		}
		rowLayout = dashv2.DashboardGridLayoutKindOrAutoGridLayoutKindOrTabsLayoutKindOrRowsLayoutKind{RowsLayoutKind: rows}
	}
	return &dashv2.Dashboard{
		Spec: dashv2.DashboardSpec{
			Title:    "nested",
			Elements: map[string]dashv2.DashboardElement{},
			Layout:   dashv2.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{RowsLayoutKind: rows},
		},
	}
}

func v2TabsDashboard(depth int) *dashv2.Dashboard {
	grid := &dashv2.DashboardGridLayoutKind{Kind: "GridLayout"}
	tabLayout := dashv2.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{GridLayoutKind: grid}
	var tabs *dashv2.DashboardTabsLayoutKind
	for i := 0; i < depth; i++ {
		tabs = &dashv2.DashboardTabsLayoutKind{
			Kind: "TabsLayout",
			Spec: dashv2.DashboardTabsLayoutSpec{
				Tabs: []dashv2.DashboardTabsLayoutTabKind{{
					Kind: "TabsLayoutTab",
					Spec: dashv2.DashboardTabsLayoutTabSpec{Layout: tabLayout},
				}},
			},
		}
		tabLayout = dashv2.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{TabsLayoutKind: tabs}
	}
	return &dashv2.Dashboard{
		Spec: dashv2.DashboardSpec{
			Title:    "nested",
			Elements: map[string]dashv2.DashboardElement{},
			Layout:   dashv2.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{TabsLayoutKind: tabs},
		},
	}
}

func v2beta1RowsDashboard(depth int) *dashv2beta1.Dashboard {
	grid := &dashv2beta1.DashboardGridLayoutKind{Kind: "GridLayout"}
	rowLayout := dashv2beta1.DashboardGridLayoutKindOrAutoGridLayoutKindOrTabsLayoutKindOrRowsLayoutKind{GridLayoutKind: grid}
	var rows *dashv2beta1.DashboardRowsLayoutKind
	for i := 0; i < depth; i++ {
		rows = &dashv2beta1.DashboardRowsLayoutKind{
			Kind: "RowsLayout",
			Spec: dashv2beta1.DashboardRowsLayoutSpec{
				Rows: []dashv2beta1.DashboardRowsLayoutRowKind{{
					Kind: "RowsLayoutRow",
					Spec: dashv2beta1.DashboardRowsLayoutRowSpec{Layout: rowLayout},
				}},
			},
		}
		rowLayout = dashv2beta1.DashboardGridLayoutKindOrAutoGridLayoutKindOrTabsLayoutKindOrRowsLayoutKind{RowsLayoutKind: rows}
	}
	return &dashv2beta1.Dashboard{
		Spec: dashv2beta1.DashboardSpec{
			Title:    "nested",
			Elements: map[string]dashv2beta1.DashboardElement{},
			Layout:   dashv2beta1.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{RowsLayoutKind: rows},
		},
	}
}

func v2beta1TabsDashboard(depth int) *dashv2beta1.Dashboard {
	grid := &dashv2beta1.DashboardGridLayoutKind{Kind: "GridLayout"}
	tabLayout := dashv2beta1.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{GridLayoutKind: grid}
	var tabs *dashv2beta1.DashboardTabsLayoutKind
	for i := 0; i < depth; i++ {
		tabs = &dashv2beta1.DashboardTabsLayoutKind{
			Kind: "TabsLayout",
			Spec: dashv2beta1.DashboardTabsLayoutSpec{
				Tabs: []dashv2beta1.DashboardTabsLayoutTabKind{{
					Kind: "TabsLayoutTab",
					Spec: dashv2beta1.DashboardTabsLayoutTabSpec{Layout: tabLayout},
				}},
			},
		}
		tabLayout = dashv2beta1.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{TabsLayoutKind: tabs}
	}
	return &dashv2beta1.Dashboard{
		Spec: dashv2beta1.DashboardSpec{
			Title:    "nested",
			Elements: map[string]dashv2beta1.DashboardElement{},
			Layout:   dashv2beta1.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{TabsLayoutKind: tabs},
		},
	}
}

func v2alpha1RowsDashboard(depth int) *dashv2alpha1.Dashboard {
	grid := &dashv2alpha1.DashboardGridLayoutKind{Kind: "GridLayout"}
	rowLayout := dashv2alpha1.DashboardGridLayoutKindOrAutoGridLayoutKindOrTabsLayoutKindOrRowsLayoutKind{GridLayoutKind: grid}
	var rows *dashv2alpha1.DashboardRowsLayoutKind
	for i := 0; i < depth; i++ {
		rows = &dashv2alpha1.DashboardRowsLayoutKind{
			Kind: "RowsLayout",
			Spec: dashv2alpha1.DashboardRowsLayoutSpec{
				Rows: []dashv2alpha1.DashboardRowsLayoutRowKind{{
					Kind: "RowsLayoutRow",
					Spec: dashv2alpha1.DashboardRowsLayoutRowSpec{Layout: rowLayout},
				}},
			},
		}
		rowLayout = dashv2alpha1.DashboardGridLayoutKindOrAutoGridLayoutKindOrTabsLayoutKindOrRowsLayoutKind{RowsLayoutKind: rows}
	}
	return &dashv2alpha1.Dashboard{
		Spec: dashv2alpha1.DashboardSpec{
			Title:    "nested",
			Elements: map[string]dashv2alpha1.DashboardElement{},
			Layout:   dashv2alpha1.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{RowsLayoutKind: rows},
		},
	}
}

func v2alpha1TabsDashboard(depth int) *dashv2alpha1.Dashboard {
	grid := &dashv2alpha1.DashboardGridLayoutKind{Kind: "GridLayout"}
	tabLayout := dashv2alpha1.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{GridLayoutKind: grid}
	var tabs *dashv2alpha1.DashboardTabsLayoutKind
	for i := 0; i < depth; i++ {
		tabs = &dashv2alpha1.DashboardTabsLayoutKind{
			Kind: "TabsLayout",
			Spec: dashv2alpha1.DashboardTabsLayoutSpec{
				Tabs: []dashv2alpha1.DashboardTabsLayoutTabKind{{
					Kind: "TabsLayoutTab",
					Spec: dashv2alpha1.DashboardTabsLayoutTabSpec{Layout: tabLayout},
				}},
			},
		}
		tabLayout = dashv2alpha1.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{TabsLayoutKind: tabs}
	}
	return &dashv2alpha1.Dashboard{
		Spec: dashv2alpha1.DashboardSpec{
			Title:    "nested",
			Elements: map[string]dashv2alpha1.DashboardElement{},
			Layout:   dashv2alpha1.DashboardGridLayoutKindOrRowsLayoutKindOrAutoGridLayoutKindOrTabsLayoutKind{TabsLayoutKind: tabs},
		},
	}
}

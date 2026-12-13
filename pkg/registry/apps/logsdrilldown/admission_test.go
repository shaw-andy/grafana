package logsdrilldown

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"

	logsdrilldownv1alpha1 "github.com/grafana/grafana/apps/logsdrilldown/pkg/apis/logsdrilldown/v1alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

func TestCreateNameValidator(t *testing.T) {
	gvr := schema.GroupVersionResource{
		Group:    logsDrilldownGroupResource.Group,
		Version:  "v1alpha1",
		Resource: logsDrilldownGroupResource.Resource,
	}
	otherGVR := schema.GroupVersionResource{Group: gvr.Group, Version: "v1alpha1", Resource: "logsdrilldowndefaults"}

	tests := []struct {
		name       string
		requester  identity.Requester
		gvr        schema.GroupVersionResource
		op         admission.Operation
		attrName   string
		objectName string
		forbidden  bool
		anonymous  bool
	}{
		{name: "own name is allowed", gvr: gvr, op: admission.Create, objectName: "loki:caller", attrName: "loki:caller"},
		{name: "own name with empty request name is allowed", gvr: gvr, op: admission.Create, objectName: "loki:caller"},
		{name: "another user's name is rejected", gvr: gvr, op: admission.Create, objectName: "loki:victim", attrName: "loki:victim", forbidden: true},
		{name: "object name differing from request name is rejected", gvr: gvr, op: admission.Create, objectName: "loki:victim", attrName: "loki:caller", forbidden: true},
		{name: "malformed name is rejected", gvr: gvr, op: admission.Create, objectName: "loki:caller:extra", forbidden: true},
		{name: "name without service is rejected", gvr: gvr, op: admission.Create, objectName: "caller", forbidden: true},
		{name: "grafana admin cannot create for another user", gvr: gvr, op: admission.Create, objectName: "loki:victim",
			requester: &identity.StaticRequester{Type: "user", UserUID: "caller", IsGrafanaAdmin: true}, forbidden: true},
		{name: "missing requester is rejected", gvr: gvr, op: admission.Create, objectName: "loki:caller", anonymous: true, forbidden: true},
		{name: "other resources are ignored", gvr: otherGVR, op: admission.Create, objectName: "loki:victim"},
		{name: "updates are left to the authorizer", gvr: gvr, op: admission.Update, objectName: "loki:victim"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			requester := tt.requester
			if requester == nil {
				requester = &identity.StaticRequester{Type: "user", UserUID: "caller"}
			}
			if !tt.anonymous {
				ctx = identity.WithRequester(ctx, requester)
			}

			obj := &logsdrilldownv1alpha1.LogsDrilldown{ObjectMeta: metav1.ObjectMeta{Name: tt.objectName, Namespace: "default"}}
			attrs := admission.NewAttributesRecord(obj, nil, logsdrilldownv1alpha1.LogsDrilldownKind().GroupVersionKind(),
				"default", tt.attrName, tt.gvr, "", tt.op, nil, false, nil)

			err := createNameValidator{}.Validate(ctx, attrs, nil)
			if tt.forbidden {
				require.Error(t, err)
				require.True(t, apierrors.IsForbidden(err), "expected forbidden, got %v", err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestAdmissionFactoryChainsInnerPlugin(t *testing.T) {
	plugin, err := newAdmissionFactory(nil)(nil)
	require.NoError(t, err)
	v, ok := plugin.(admission.ValidationInterface)
	require.True(t, ok)
	require.True(t, v.Handles(admission.Create))
}

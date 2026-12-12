package annotation

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	authtypes "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

// oversizedAnnotationBytes matches the legacy API tests: one annotation field
// large enough that persisting it and listing it back is the memory exhaustion
// annotation create and update must refuse. The tests do not require a
// particular limit.
const oversizedAnnotationBytes = 2 << 20

func TestK8sAnnotationPayloadIsRejectedAndNotStored(t *testing.T) {
	ns := "org-1"
	allowAll := &fakeAccessClient{fn: func(authtypes.BatchCheckItem) bool { return true }}

	newCtx := func() context.Context {
		return k8srequest.WithNamespace(identity.WithServiceIdentityContext(t.Context(), 1), ns)
	}

	t.Run("create text", func(t *testing.T) {
		adapter := newTestAdapter(NewMemoryStore(), allowAll)
		ctx := newCtx()
		marker := "OVERSIZED-K8S-TEXT"
		_, err := adapter.Create(ctx, annotationObject(ns, "a-text", oversizedAnnotation(marker), time.Now().UnixMilli(), nil), nil, &metav1.CreateOptions{})
		requireClientError(t, err)
		assertStoredTextAbsent(t, adapter, ctx, marker)
	})

	t.Run("create text on a dashboard", func(t *testing.T) {
		adapter := newTestAdapter(NewMemoryStore(), allowAll)
		ctx := newCtx()
		marker := "OVERSIZED-K8S-DASH"
		dash := "dash-payload"
		_, err := adapter.Create(ctx, annotationObject(ns, "a-dash", oversizedAnnotation(marker), time.Now().UnixMilli(), &dash), nil, &metav1.CreateOptions{})
		requireClientError(t, err)
		assertStoredTextAbsent(t, adapter, ctx, marker)
	})

	t.Run("create legacy data", func(t *testing.T) {
		adapter := newTestAdapter(NewMemoryStore(), allowAll)
		ctx := newCtx()
		marker := "OVERSIZED-K8S-DATA"
		obj := annotationObject(ns, "a-data", "short note", time.Now().UnixMilli(), nil)
		SetLegacyData(obj, oversizedAnnotation(marker))
		_, err := adapter.Create(ctx, obj, nil, &metav1.CreateOptions{})
		requireClientError(t, err)
		assertStoredTextAbsent(t, adapter, ctx, marker)
	})

	t.Run("update text", func(t *testing.T) {
		adapter := newTestAdapter(NewMemoryStore(), allowAll)
		ctx := newCtx()
		now := time.Now().UnixMilli()
		created, err := adapter.Create(ctx, annotationObject(ns, "a-upd", "short note", now, nil), nil, &metav1.CreateOptions{})
		require.NoError(t, err)
		existing := created.(*annotationV0.Annotation)

		marker := "OVERSIZED-K8S-UPDATE"
		incoming := existing.DeepCopy()
		incoming.Spec.Text = oversizedAnnotation(marker)
		_, _, err = adapter.Update(ctx, existing.Name, &updatedObjectInfo{obj: incoming}, nil, nil, false, &metav1.UpdateOptions{})
		requireClientError(t, err)

		got, err := adapter.Get(ctx, existing.Name, &metav1.GetOptions{})
		require.NoError(t, err)
		stored := got.(*annotationV0.Annotation)
		require.Equal(t, "short note", stored.Spec.Text)
		require.NotContains(t, stored.Spec.Text, marker)
	})

	t.Run("update legacy data", func(t *testing.T) {
		adapter := newTestAdapter(NewMemoryStore(), allowAll)
		ctx := newCtx()
		now := time.Now().UnixMilli()
		obj := annotationObject(ns, "a-upd-data", "short note", now, nil)
		SetLegacyData(obj, `{"ok":true}`)
		created, err := adapter.Create(ctx, obj, nil, &metav1.CreateOptions{})
		require.NoError(t, err)
		existing := created.(*annotationV0.Annotation)

		marker := "OVERSIZED-K8S-UPDATE-DATA"
		incoming := existing.DeepCopy()
		SetLegacyData(incoming, oversizedAnnotation(marker))
		_, _, err = adapter.Update(ctx, existing.Name, &updatedObjectInfo{obj: incoming}, nil, nil, false, &metav1.UpdateOptions{})
		requireClientError(t, err)

		got, err := adapter.Get(ctx, existing.Name, &metav1.GetOptions{})
		require.NoError(t, err)
		data, _ := GetLegacyData(got.(metav1.Object))
		require.NotContains(t, data, marker)
		require.Contains(t, data, `"ok":true`)
	})

	t.Run("graphite create", func(t *testing.T) {
		adapter := newTestAdapter(NewMemoryStore(), allowAll)
		ctx := newCtx()
		marker := "OVERSIZED-K8S-GRAPHITE"
		handler := newGraphiteHandler(adapter, testTracer, ProvideMetrics(nil), adapter.logger)
		err := handler(ctx, &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}, newGraphiteRequest(
			`{"what":"deploy","tags":["release"],"when":1700000000,"data":"`+oversizedAnnotation(marker)+`"}`,
		))
		requireClientError(t, err)
		assertStoredTextAbsent(t, adapter, ctx, marker)
	})
}

func annotationObject(namespace, name, text string, timeMs int64, dashboardUID *string) *annotationV0.Annotation {
	return &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: annotationV0.AnnotationSpec{
			Text:         text,
			Time:         timeMs,
			DashboardUID: dashboardUID,
		},
	}
}

func oversizedAnnotation(marker string) string {
	return marker + strings.Repeat("x", oversizedAnnotationBytes)
}

func requireClientError(t *testing.T, err error) {
	t.Helper()
	var status apierrors.APIStatus
	if !errors.As(err, &status) || status.Status().Code < 400 || status.Status().Code >= 500 {
		t.Fatalf("oversized annotation write returned %v; a client error is required so the body is not stored", err)
	}
}

func assertStoredTextAbsent(t *testing.T, adapter *k8sRESTAdapter, ctx context.Context, marker string) {
	t.Helper()
	listed, err := adapter.List(ctx, &internalversion.ListOptions{})
	require.NoError(t, err)
	page := listed.(*annotationV0.AnnotationList)
	for i := range page.Items {
		item := &page.Items[i]
		if strings.Contains(item.Spec.Text, marker) {
			t.Fatalf("oversized annotation text was stored (length %d)", len(item.Spec.Text))
		}
		data, _ := GetLegacyData(item)
		if strings.Contains(data, marker) {
			t.Fatalf("oversized annotation data was stored (length %d)", len(data))
		}
	}
}

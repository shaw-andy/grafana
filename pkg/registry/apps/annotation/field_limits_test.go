package annotation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	authtypes "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
)

// oversizedFieldLen is a multi-megabyte annotation value. It is far above the
// legacy annotation tag cap and still under the API server body limit, so a
// request of this size is one the product accepts and must not persist.
const oversizedFieldLen = 2 << 20

// tagLenUnderIndex is a single tag short enough to be stored in the Postgres
// tag index. The combined payload is what must be rejected.
const tagLenUnderIndex = 2000

const authorizedDashboardUID = "dash-1"

// captureStore records the annotations a write attempted to persist and then
// delegates to the real store, so a refusal that already inserted a row fails.
type captureStore struct {
	Store
	writes []annotationV0.Annotation
}

func (c *captureStore) Create(ctx context.Context, anno *annotationV0.Annotation) (*annotationV0.Annotation, error) {
	c.writes = append(c.writes, *anno.DeepCopy())
	return c.Store.Create(ctx, anno)
}

func (c *captureStore) Update(ctx context.Context, anno *annotationV0.Annotation) (*annotationV0.Annotation, error) {
	c.writes = append(c.writes, *anno.DeepCopy())
	return c.Store.Update(ctx, anno)
}

// authRecord is the organization-annotation and dashboard-annotation checks a
// caller who can create those annotations is allowed to pass.
type authRecord struct {
	checks []authtypes.BatchCheckItem
}

func (r *authRecord) allow(item authtypes.BatchCheckItem) bool {
	r.checks = append(r.checks, item)
	switch item.Verb {
	case utils.VerbCreate, utils.VerbUpdate, utils.VerbGet, utils.VerbList:
	default:
		return false
	}
	if item.Group == "annotation.grafana.app" && item.Resource == "annotations" && item.Name == "organization" {
		return true
	}
	if item.Group == "dashboard.grafana.app" && item.Resource == "dashboards" && item.Subresource == "annotations" && item.Name == authorizedDashboardUID {
		return true
	}
	return false
}

func (r *authRecord) reset() { r.checks = nil }

// TestAnnotationWritesRejectOversizedFields is the in-process spec for the
// annotation create and update API. The same cases run against Postgres in
// TestIntegrationAnnotationWritesRejectOversizedFields.
func TestAnnotationWritesRejectOversizedFields(t *testing.T) {
	runOversizedAnnotationFieldCases(t, NewMemoryStore())
}

// TestIntegrationAnnotationWritesRejectOversizedFields runs the same create,
// update, and graphite cases through the Postgres annotation store.
func TestIntegrationAnnotationWritesRejectOversizedFields(t *testing.T) {
	runOversizedAnnotationFieldCases(t, newTestPostgresStore(t))
}

func runOversizedAnnotationFieldCases(t *testing.T, inner Store) {
	t.Helper()

	store := &captureStore{Store: inner}
	auth := &authRecord{}
	adapter := newTestAdapter(store, &fakeAccessClient{fn: auth.allow})
	adapter.maxScopeCount = defaultMaxScopeCount

	ns := "org-1"
	ctx := k8srequest.WithNamespace(identity.WithServiceIdentityContext(t.Context(), 1), ns)
	big := incompressible(oversizedFieldLen)
	manyTags := distinctTags(tagLenUnderIndex, oversizedFieldLen/tagLenUnderIndex)

	t.Run("modest organization annotation is stored", func(t *testing.T) {
		store.writes = nil
		auth.reset()
		anno := orgAnnotation(ns, "modest", "note", []string{"alpha"})
		anno.Spec.Scopes = []string{"scope-a"}
		SetLegacyData(anno, `{"k":"v"}`)

		created, err := adapter.Create(ctx, anno, nil, &metav1.CreateOptions{})
		require.NoError(t, err)
		got := mustGetAnnotation(t, ctx, adapter, "modest")
		require.Equal(t, "note", got.Spec.Text)
		require.Equal(t, []string{"alpha"}, got.Spec.Tags)
		require.Equal(t, []string{"scope-a"}, got.Spec.Scopes)
		data, ok := GetLegacyData(got)
		require.True(t, ok)
		require.Equal(t, `{"k":"v"}`, data)
		require.Nil(t, got.Spec.DashboardUID)
		assertWritesMatchAuthorization(t, store.writes, auth.checks)
		require.Equal(t, "modest", created.(*annotationV0.Annotation).Name)
	})

	createCases := []struct {
		name   string
		mutate func(*annotationV0.Annotation)
	}{
		{"text", func(a *annotationV0.Annotation) { a.Spec.Text = big }},
		{"combined tags", func(a *annotationV0.Annotation) { a.Spec.Tags = manyTags }},
		{"legacy data", func(a *annotationV0.Annotation) { SetLegacyData(a, big) }},
	}
	for _, tc := range createCases {
		t.Run("create rejects oversized "+tc.name, func(t *testing.T) {
			store.writes = nil
			auth.reset()
			name := "create-" + strings.ReplaceAll(tc.name, " ", "-")
			anno := orgAnnotation(ns, name, "note", []string{"alpha"})
			tc.mutate(anno)

			_, err := adapter.Create(ctx, anno, nil, &metav1.CreateOptions{})
			assertOversizedNotReadable(t, ctx, adapter, name, err)
			assertWritesMatchAuthorization(t, store.writes, auth.checks)
		})
	}

	t.Run("create rejects oversized dashboard annotation text", func(t *testing.T) {
		store.writes = nil
		auth.reset()
		anno := orgAnnotation(ns, "dash-create", big, nil)
		anno.Spec.DashboardUID = new(authorizedDashboardUID)

		_, err := adapter.Create(ctx, anno, nil, &metav1.CreateOptions{})
		assertOversizedNotReadable(t, ctx, adapter, "dash-create", err)
		assertWritesMatchAuthorization(t, store.writes, auth.checks)
	})

	t.Run("unauthorized caller does not persist an oversized annotation", func(t *testing.T) {
		denied := newTestAdapter(store, &fakeAccessClient{fn: func(authtypes.BatchCheckItem) bool { return false }})
		denied.maxScopeCount = defaultMaxScopeCount
		store.writes = nil
		anno := orgAnnotation(ns, "denied", big, []string{big})

		_, err := denied.Create(ctx, anno, nil, &metav1.CreateOptions{})
		require.Error(t, err)
		status, ok := err.(apierrors.APIStatus)
		require.True(t, ok)
		require.GreaterOrEqual(t, status.Status().Code, int32(http.StatusBadRequest))
		require.Less(t, status.Status().Code, int32(http.StatusInternalServerError))
		requireNotStored(t, ctx, adapter, "denied")
		require.Empty(t, store.writes)
	})

	updateCases := []struct {
		name   string
		mutate func(*annotationV0.Annotation)
	}{
		{"text", func(a *annotationV0.Annotation) { a.Spec.Text = big }},
		{"combined tags", func(a *annotationV0.Annotation) { a.Spec.Tags = manyTags }},
		{"legacy data", func(a *annotationV0.Annotation) { SetLegacyData(a, big) }},
	}
	for _, tc := range updateCases {
		t.Run("update rejects oversized "+tc.name, func(t *testing.T) {
			name := "update-" + strings.ReplaceAll(tc.name, " ", "-")
			original := orgAnnotation(ns, name, "note", []string{"alpha"})
			original.Spec.Scopes = []string{"scope-a"}
			SetLegacyData(original, `{"k":"v"}`)
			_, err := adapter.Create(ctx, original, nil, &metav1.CreateOptions{})
			require.NoError(t, err)

			store.writes = nil
			auth.reset()
			updated := original.DeepCopy()
			tc.mutate(updated)
			_, _, err = adapter.Update(ctx, name, &updatedObjectInfo{obj: updated}, nil, nil, false, &metav1.UpdateOptions{})
			require.Error(t, err)

			got := mustGetAnnotation(t, ctx, adapter, name)
			require.Equal(t, "note", got.Spec.Text)
			require.Equal(t, []string{"alpha"}, got.Spec.Tags)
			require.Equal(t, []string{"scope-a"}, got.Spec.Scopes)
			data, ok := GetLegacyData(got)
			require.True(t, ok)
			require.Equal(t, `{"k":"v"}`, data)
			assertWritesMatchAuthorization(t, store.writes, auth.checks)
		})
	}

	t.Run("update rejects oversized dashboard annotation text", func(t *testing.T) {
		original := orgAnnotation(ns, "dash-update", "note", nil)
		original.Spec.DashboardUID = new(authorizedDashboardUID)
		_, err := adapter.Create(ctx, original, nil, &metav1.CreateOptions{})
		require.NoError(t, err)

		store.writes = nil
		auth.reset()
		updated := original.DeepCopy()
		updated.Spec.Text = big
		_, _, err = adapter.Update(ctx, "dash-update", &updatedObjectInfo{obj: updated}, nil, nil, false, &metav1.UpdateOptions{})
		require.Error(t, err)

		got := mustGetAnnotation(t, ctx, adapter, "dash-update")
		require.Equal(t, "note", got.Spec.Text)
		require.NotNil(t, got.Spec.DashboardUID)
		require.Equal(t, authorizedDashboardUID, *got.Spec.DashboardUID)
		assertWritesMatchAuthorization(t, store.writes, auth.checks)
	})

	graphiteCtx := identity.WithServiceIdentityContext(t.Context(), 1)
	graphiteCases := []struct {
		name string
		body map[string]any
	}{
		{"text", map[string]any{"what": big, "when": time.Now().Unix(), "tags": []string{"alpha"}}},
		{"data", map[string]any{"what": "deploy", "data": big, "when": time.Now().Unix(), "tags": []string{"alpha"}}},
		{"combined tags", map[string]any{"what": "deploy", "when": time.Now().Unix(), "tags": manyTags}},
	}
	for i, tc := range graphiteCases {
		t.Run("graphite rejects oversized "+tc.name, func(t *testing.T) {
			store.writes = nil
			auth.reset()
			namespace := fmt.Sprintf("graphite-%d", i)
			raw, err := json.Marshal(tc.body)
			require.NoError(t, err)
			handler := newGraphiteHandler(adapter, testTracer, ProvideMetrics(nil), log.NewNopLogger())
			writer := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
			err = handler(graphiteCtx, writer, graphiteRequest(namespace, string(raw)))
			require.Error(t, err)
			assertNoOversizedAnnotations(t, k8srequest.WithNamespace(graphiteCtx, namespace), adapter)
			assertWritesMatchAuthorization(t, store.writes, auth.checks)
		})
	}

	t.Run("graphite stores a modest event", func(t *testing.T) {
		store.writes = nil
		auth.reset()
		handler := newGraphiteHandler(adapter, testTracer, ProvideMetrics(nil), log.NewNopLogger())
		writer := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
		err := handler(graphiteCtx, writer, graphiteRequest("graphite-ok", `{"what":"deploy","when":1700000000,"tags":["alpha"]}`))
		require.NoError(t, err)
		assertWritesMatchAuthorization(t, store.writes, auth.checks)
		require.NotEmpty(t, store.writes)
		require.Equal(t, "deploy", store.writes[0].Spec.Text)
		require.Nil(t, store.writes[0].Spec.DashboardUID)
	})
}

func orgAnnotation(namespace, name, text string, tags []string) *annotationV0.Annotation {
	return &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: annotationV0.AnnotationSpec{
			Text: text,
			Time: time.Now().UnixMilli(),
			Tags: tags,
		},
	}
}

func incompressible(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]byte, n)
	var x uint64 = 0x123456789abcdef
	for i := range out {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		out[i] = alphabet[x%uint64(len(alphabet))]
	}
	return string(out)
}

func distinctTags(tagLen, count int) []string {
	tags := make([]string, count)
	for i := range tags {
		tags[i] = fmt.Sprintf("%04x%s", i, incompressible(tagLen-4))
	}
	return tags
}

func graphiteRequest(namespace, body string) *app.CustomRouteRequest {
	return &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: namespace},
		Method:             http.MethodPost,
		Body:               io.NopCloser(strings.NewReader(body)),
	}
}

func assertOversizedNotReadable(t *testing.T, ctx context.Context, adapter *k8sRESTAdapter, name string, writeErr error) {
	t.Helper()
	obj, err := adapter.Get(ctx, name, &metav1.GetOptions{})
	if err == nil {
		anno := obj.(*annotationV0.Annotation)
		legacy, _ := GetLegacyData(anno)
		t.Fatalf("annotation %q was stored and is readable: text=%d tags=%d legacy=%d", name, len(anno.Spec.Text), combinedLen(anno.Spec.Tags), len(legacy))
	}
	require.True(t, apierrors.IsNotFound(err), "unexpected read error: %v", err)
	require.Error(t, writeErr)
}

func mustGetAnnotation(t *testing.T, ctx context.Context, adapter *k8sRESTAdapter, name string) *annotationV0.Annotation {
	t.Helper()
	obj, err := adapter.Get(ctx, name, &metav1.GetOptions{})
	require.NoError(t, err)
	anno, ok := obj.(*annotationV0.Annotation)
	require.True(t, ok)
	return anno
}

func requireNotStored(t *testing.T, ctx context.Context, adapter *k8sRESTAdapter, name string) {
	t.Helper()
	_, err := adapter.Get(ctx, name, &metav1.GetOptions{})
	require.Error(t, err)
	require.True(t, apierrors.IsNotFound(err), "oversized annotation %q was stored: %v", name, err)
}

func assertNoOversizedAnnotations(t *testing.T, ctx context.Context, adapter *k8sRESTAdapter) {
	t.Helper()
	obj, err := adapter.List(ctx, &internalversion.ListOptions{Limit: 500})
	require.NoError(t, err)
	list, ok := obj.(*annotationV0.AnnotationList)
	require.True(t, ok)
	for i := range list.Items {
		require.Falsef(t, annotationHasOversizedField(&list.Items[i]), "stored annotation %q exceeds the field size limit", list.Items[i].Name)
	}
}

func annotationHasOversizedField(anno *annotationV0.Annotation) bool {
	if len(anno.Spec.Text) >= oversizedFieldLen {
		return true
	}
	if combinedLen(anno.Spec.Tags) >= oversizedFieldLen {
		return true
	}
	if combinedLen(anno.Spec.Scopes) >= oversizedFieldLen {
		return true
	}
	if data, ok := GetLegacyData(anno); ok && len(data) >= oversizedFieldLen {
		return true
	}
	return false
}

func combinedLen(values []string) int {
	total := 0
	for _, v := range values {
		if len(v) >= oversizedFieldLen {
			return len(v)
		}
		total += len(v)
	}
	return total
}

// assertWritesMatchAuthorization fails when a write persists an annotation
// other than the organization or dashboard annotation the access check allowed.
func assertWritesMatchAuthorization(t *testing.T, writes []annotationV0.Annotation, checks []authtypes.BatchCheckItem) {
	t.Helper()
	allowed := make(map[string]bool, len(checks))
	for _, check := range checks {
		if check.Verb == utils.VerbCreate || check.Verb == utils.VerbUpdate {
			allowed[check.Name] = true
		}
	}
	for _, anno := range writes {
		authorizedName := "organization"
		if anno.Spec.DashboardUID != nil && *anno.Spec.DashboardUID != "" {
			authorizedName = *anno.Spec.DashboardUID
		}
		require.Truef(t, allowed[authorizedName], "annotation %q persisted for %q, which was not authorized", anno.Name, authorizedName)
	}
}

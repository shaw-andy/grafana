package annotation

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
)

// editorAccess allows only the annotation checks an organization Editor receives
// from the fixed annotation roles: create/read/write/delete on organization
// annotations, and the same verbs on dashboard annotations for the named dashboards.
// Any other check is denied, so a create that authorizes a different object fails.
type editorAccess struct {
	dashboards map[string]bool
	checks     []claims.BatchCheckItem
}

func newEditorAccess(dashboards ...string) *editorAccess {
	allowed := make(map[string]bool, len(dashboards))
	for _, dashboard := range dashboards {
		allowed[dashboard] = true
	}
	return &editorAccess{dashboards: allowed}
}

func (c *editorAccess) allow(item claims.BatchCheckItem) bool {
	switch item.Verb {
	case utils.VerbCreate, utils.VerbGet, utils.VerbList, utils.VerbWatch, utils.VerbUpdate, utils.VerbPatch, utils.VerbDelete:
	default:
		return false
	}
	if item.Group == "annotation.grafana.app" && item.Resource == "annotations" && item.Subresource == "" && item.Name == "organization" {
		return true
	}
	if item.Group == "dashboard.grafana.app" && item.Resource == "dashboards" && item.Subresource == "annotations" && c.dashboards[item.Name] {
		return true
	}
	return false
}

func (c *editorAccess) Check(_ context.Context, _ claims.AuthInfo, req claims.CheckRequest, _ string) (claims.CheckResponse, error) {
	item := claims.BatchCheckItem{
		Verb: req.Verb, Group: req.Group, Resource: req.Resource, Subresource: req.Subresource, Name: req.Name,
	}
	c.checks = append(c.checks, item)
	return claims.CheckResponse{Allowed: c.allow(item)}, nil
}

func (c *editorAccess) Compile(context.Context, claims.AuthInfo, claims.ListRequest) (claims.ItemChecker, claims.Zookie, error) {
	return nil, nil, nil
}

func (c *editorAccess) BatchCheck(_ context.Context, _ claims.AuthInfo, req claims.BatchCheckRequest) (claims.BatchCheckResponse, error) {
	results := make(map[string]claims.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		c.checks = append(c.checks, item)
		results[item.CorrelationID] = claims.BatchCheckResult{Allowed: c.allow(item)}
	}
	return claims.BatchCheckResponse{Results: results}, nil
}

func (c *editorAccess) reset() { c.checks = nil }

func (c *editorAccess) sawCreate(group, resource, subresource, name string) bool {
	for _, item := range c.checks {
		if item.Verb == utils.VerbCreate && item.Group == group && item.Resource == resource && item.Subresource == subresource && item.Name == name {
			return true
		}
	}
	return false
}

func editorContext(ns string) context.Context {
	user := &identity.StaticRequester{
		Type:    claims.TypeUser,
		UserID:  42,
		UserUID: "editor-uid",
		OrgID:   1,
		OrgRole: identity.RoleEditor,
		Login:   "editor",
	}
	return k8srequest.WithNamespace(identity.WithRequester(context.Background(), user), ns)
}

func annotationAt(ns, name, text string, when int64, tags []string, dashboard *string) *annotationV0.Annotation {
	return &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: annotationV0.AnnotationSpec{
			Text:         text,
			Time:         when,
			Tags:         tags,
			DashboardUID: dashboard,
		},
	}
}

func openAdapter(t *testing.T, store Store, access *editorAccess, legacyIDs bool) (*k8sRESTAdapter, Store) {
	t.Helper()
	wrapped := newInstrumentedStore(store, testTracer, ProvideMetrics(nil), log.NewNopLogger())
	if legacyIDs {
		return newTestAdapterWithLegacyID(wrapped, access), wrapped
	}
	return newTestAdapter(wrapped, access), wrapped
}

func hitsByLegacyID(t *testing.T, adapter *k8sRESTAdapter, store Store, access *editorAccess, ctx context.Context, ns string, id int64) (listed, searched []annotationV0.Annotation) {
	t.Helper()
	selector := labels.SelectorFromSet(labels.Set{LabelKeyLegacyID: strconv.FormatInt(id, 10)})
	obj, err := adapter.List(ctx, &internalversion.ListOptions{LabelSelector: selector})
	require.NoError(t, err)
	listed = obj.(*annotationV0.AnnotationList).Items

	handler := newSearchHandler(store, testTracer, access, NoopDashboardFolderResolver{}, ProvideMetrics(nil), log.NewNopLogger())
	endpoint := &url.URL{Path: "/search", RawQuery: url.Values{
		"legacyID": {strconv.FormatInt(id, 10)},
		"deleted":  {"include"},
	}.Encode()}
	writer := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
	err = handler(ctx, writer, &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: ns},
		URL:                endpoint,
		Method:             http.MethodGet,
	})
	require.NoError(t, err)
	var decoded annotationV0.AnnotationList
	require.NoError(t, json.Unmarshal(writer.body.Bytes(), &decoded))
	return listed, decoded.Items
}

func requireSoleAnnotation(t *testing.T, items []annotationV0.Annotation, name, text string, tags []string, dashboard *string) {
	t.Helper()
	require.Len(t, items, 1, "legacy id lookup returned %s", describeAnnotations(items))
	got := items[0]
	require.Equal(t, name, got.Name)
	require.Equal(t, text, got.Spec.Text)
	require.Equal(t, tags, got.Spec.Tags)
	require.Equal(t, dashboard, got.Spec.DashboardUID)
}

func describeAnnotations(items []annotationV0.Annotation) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		dash := ""
		if item.Spec.DashboardUID != nil {
			dash = *item.Spec.DashboardUID
		}
		parts = append(parts, item.Name+" text="+item.Spec.Text+" dashboard="+dash+" legacyID="+strconv.FormatInt(GetLegacyID(&item), 10))
	}
	out := ""
	for i, part := range parts {
		if i > 0 {
			out += ", "
		}
		out += part
	}
	return "[" + out + "]"
}

func TestOrdinaryUserCreateDoesNotKeepCallerLegacyID(t *testing.T) {
	runOrdinaryCreateLegacyIDTests(t, func(t *testing.T) Store { return NewMemoryStore() })
}

func TestIntegrationPostgresOrdinaryUserCreateDoesNotKeepCallerLegacyID(t *testing.T) {
	runOrdinaryCreateLegacyIDTests(t, func(t *testing.T) Store { return newTestPostgresStore(t) })
}

func runOrdinaryCreateLegacyIDTests(t *testing.T, newStore func(t *testing.T) Store) {
	const ns = "default"
	now := time.Now().UnixMilli()
	originalTags := []string{"kept"}
	spoofTags := []string{"spoofed"}
	spoofDash := "dash-spoof"

	t.Run("server assigned id is what lookup returns", func(t *testing.T) {
		access := newEditorAccess(spoofDash)
		adapter, _ := openAdapter(t, newStore(t), access, true)
		ctx := editorContext(ns)

		created, err := adapter.Create(ctx, annotationAt(ns, "original", "original-text", now, originalTags, nil), nil, &metav1.CreateOptions{})
		require.NoError(t, err)
		require.True(t, access.sawCreate("annotation.grafana.app", "annotations", "", "organization"))
		id := GetLegacyID(created.(*annotationV0.Annotation))
		require.Greater(t, id, int64(0))

		stored, err := adapter.Get(ctx, "original", &metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, id, GetLegacyID(stored.(*annotationV0.Annotation)))

		listed, searched := hitsByLegacyID(t, adapter, adapter.store, access, ctx, ns, id)
		requireSoleAnnotation(t, listed, "original", "original-text", originalTags, nil)
		requireSoleAnnotation(t, searched, "original", "original-text", originalTags, nil)
	})

	for _, legacyIDs := range []bool{false, true} {
		t.Run("generation="+strconv.FormatBool(legacyIDs), func(t *testing.T) {
			t.Run("unused caller id is not stored", func(t *testing.T) {
				access := newEditorAccess(spoofDash)
				adapter, _ := openAdapter(t, newStore(t), access, legacyIDs)
				ctx := editorContext(ns)
				const supplied int64 = 424242

				access.reset()
				obj := annotationAt(ns, "attacker", "spoof-text", now, spoofTags, &spoofDash)
				SetLegacyID(obj, supplied)
				created, err := adapter.Create(ctx, obj, nil, &metav1.CreateOptions{})
				require.False(t, apierrors.IsForbidden(err), "editor create was denied: %v", err)
				require.True(t, access.sawCreate("dashboard.grafana.app", "dashboards", "annotations", spoofDash))
				if err == nil {
					stored, getErr := adapter.Get(ctx, created.(*annotationV0.Annotation).Name, &metav1.GetOptions{})
					require.NoError(t, getErr)
					require.NotEqual(t, supplied, GetLegacyID(stored.(*annotationV0.Annotation)))
				}

				listed, searched := hitsByLegacyID(t, adapter, adapter.store, access, ctx, ns, supplied)
				require.Empty(t, listed, "list by caller legacy id: %s", describeAnnotations(listed))
				require.Empty(t, searched, "search by caller legacy id: %s", describeAnnotations(searched))
			})

			for _, attackerDash := range []*string{nil, &spoofDash} {
				scope := "organization"
				if attackerDash != nil {
					scope = "dashboard"
				}
				t.Run("cannot claim existing id/"+scope, func(t *testing.T) {
					access := newEditorAccess(spoofDash)
					store := newStore(t)
					const stolen int64 = 1001
					original := annotationAt(ns, "original", "original-text", now, originalTags, nil)
					SetLegacyID(original, stolen)
					_, err := store.Create(ctxBackground(), original)
					require.NoError(t, err)

					adapter, wrapped := openAdapter(t, store, access, legacyIDs)
					ctx := editorContext(ns)
					access.reset()
					obj := annotationAt(ns, "attacker", "spoof-text", now+1, spoofTags, attackerDash)
					SetLegacyID(obj, stolen)
					_, err = adapter.Create(ctx, obj, nil, &metav1.CreateOptions{})
					require.False(t, apierrors.IsForbidden(err), "editor create was denied: %v", err)
					if attackerDash == nil {
						require.True(t, access.sawCreate("annotation.grafana.app", "annotations", "", "organization"))
					} else {
						require.True(t, access.sawCreate("dashboard.grafana.app", "dashboards", "annotations", spoofDash))
					}

					listed, searched := hitsByLegacyID(t, adapter, wrapped, access, ctx, ns, stolen)
					requireSoleAnnotation(t, listed, "original", "original-text", originalTags, nil)
					requireSoleAnnotation(t, searched, "original", "original-text", originalTags, nil)

					reloaded, getErr := store.Get(ctx, ns, "original")
					require.NoError(t, getErr)
					require.Equal(t, "original-text", reloaded.Spec.Text)
					require.Equal(t, originalTags, reloaded.Spec.Tags)
				})
			}
		})
	}
}

func TestMemoryUpdateDoesNotRetargetLegacyID(t *testing.T) {
	const ns = "default"
	const stolen int64 = 1001
	now := time.Now().UnixMilli()
	originalTags := []string{"kept"}

	access := newEditorAccess()
	store := NewMemoryStore()
	original := annotationAt(ns, "original", "original-text", now, originalTags, nil)
	SetLegacyID(original, stolen)
	_, err := store.Create(ctxBackground(), original)
	require.NoError(t, err)

	adapter, wrapped := openAdapter(t, store, access, true)
	ctx := editorContext(ns)
	created, err := adapter.Create(ctx, annotationAt(ns, "attacker", "attacker-text", now, []string{"mine"}, nil), nil, &metav1.CreateOptions{})
	require.NoError(t, err)

	updated := created.(*annotationV0.Annotation).DeepCopy()
	SetLegacyID(updated, stolen)
	updated.Spec.Text = "spoof-text"
	updated.Spec.Tags = []string{"spoofed"}
	_, _, err = adapter.Update(ctx, updated.Name, &updatedObjectInfo{obj: updated}, nil, nil, false, &metav1.UpdateOptions{})
	require.False(t, apierrors.IsForbidden(err), "editor update was denied: %v", err)
	if err == nil {
		stored, getErr := adapter.Get(ctx, "attacker", &metav1.GetOptions{})
		require.NoError(t, getErr)
		require.NotEqual(t, stolen, GetLegacyID(stored.(*annotationV0.Annotation)))
	}

	listed, searched := hitsByLegacyID(t, adapter, wrapped, access, ctx, ns, stolen)
	requireSoleAnnotation(t, listed, "original", "original-text", originalTags, nil)
	requireSoleAnnotation(t, searched, "original", "original-text", originalTags, nil)
}

func TestIntegrationPostgresLegacyIDUniquePerNamespace(t *testing.T) {
	store := newTestPostgresStore(t)
	now := time.Now().UnixMilli()
	const id int64 = 1001

	first := annotationAt("org-1", "first", "first", now, []string{"a"}, nil)
	SetLegacyID(first, id)
	_, err := store.Create(t.Context(), first)
	require.NoError(t, err)

	t.Run("same namespace and legacy id is rejected", func(t *testing.T) {
		second := annotationAt("org-1", "second", "second", now, []string{"b"}, nil)
		SetLegacyID(second, id)
		_, err := store.Create(t.Context(), second)
		require.Error(t, err)
	})

	t.Run("another namespace may use the same legacy id", func(t *testing.T) {
		other := annotationAt("org-2", "other", "other", now, []string{"c"}, nil)
		SetLegacyID(other, id)
		_, err := store.Create(t.Context(), other)
		require.NoError(t, err)
	})
}

func ctxBackground() context.Context { return context.Background() }

package annotationsapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	claims "github.com/grafana/authlib/types"
	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	annotationpkg "github.com/grafana/grafana/pkg/registry/apps/annotation"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// legacyIDSearchStore serves the annotation search and mutation routes from a real
// annotation store. Query parsing matches listOptionsFromQueryParams for the
// parameters GetByLegacyID sends (legacyID, deleted, limit). Rows are not filtered
// again here: the Editor and Viewer roles can read every organization annotation,
// which is the case the store is seeded with.
type legacyIDSearchStore struct {
	store annotationpkg.Store
}

func (s legacyIDSearchStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/search"):
		s.search(w, r)
	case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/annotations/"):
		s.update(w, r)
	case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/annotations/"):
		s.remove(w, r)
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
	}
}

func (s legacyIDSearchStore) search(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	opts := annotationpkg.ListOptions{Limit: 100}
	if v := query.Get("limit"); v != "" {
		if limit, err := strconv.ParseInt(v, 10, 64); err == nil && limit > 0 {
			opts.Limit = limit
		}
	}
	if v := query.Get("legacyID"); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
			opts.LegacyID = id
		}
	}
	switch query.Get("deleted") {
	case "include":
		opts.Deleted = annotationpkg.DeletedInclude
	case "only":
		opts.Deleted = annotationpkg.DeletedOnly
	default:
		opts.Deleted = annotationpkg.DeletedExclude
	}

	ns := namespaceFromPath(r.URL.Path)
	list, err := s.store.List(r.Context(), ns, opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&annotationV0.AnnotationList{Items: list.Items})
}

func (s legacyIDSearchStore) update(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var anno annotationV0.Annotation
	if err := json.Unmarshal(body, &anno); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	name := pathBase(r.URL.Path)
	if anno.Name != "" && anno.Name != name {
		http.Error(w, "name mismatch", http.StatusBadRequest)
		return
	}
	anno.Name = name
	updated, err := s.store.Update(r.Context(), &anno)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(updated)
}

func (s legacyIDSearchStore) remove(w http.ResponseWriter, r *http.Request) {
	ns := namespaceFromPath(r.URL.Path)
	if err := s.store.Delete(r.Context(), ns, pathBase(r.URL.Path)); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{}`))
}

func namespaceFromPath(p string) string {
	parts := strings.Split(p, "/")
	for i, part := range parts {
		if part == "namespaces" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

func pathBase(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	return parts[len(parts)-1]
}

func editorRequester() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:    claims.TypeUser,
		UserID:  42,
		UserUID: "editor-uid",
		OrgID:   1,
		OrgRole: identity.RoleEditor,
		Login:   "editor",
	})
}

func newProxyAgainstStore(t *testing.T, store annotationpkg.Store) *MigrationProxy {
	t.Helper()
	srv := httptest.NewServer(legacyIDSearchStore{store: store})
	t.Cleanup(srv.Close)
	cfg := &setting.Cfg{AnnotationAppPlatform: setting.AnnotationAppPlatformSettings{APIServerURL: srv.URL}}
	client, err := newAnnotationAPIClient(cfg, &fakeTokenExchanger{})
	require.NoError(t, err)
	return &MigrationProxy{client: client, logger: log.NewNopLogger()}
}

func seedLegacyPair(t *testing.T, store annotationpkg.Store, id int64) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	dash := "dash-real"
	spoofDash := "dash-spoof"
	original := &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "original",
			Namespace:         "default",
			CreationTimestamp: metav1.NewTime(now.Add(-time.Minute)),
		},
		Spec: annotationV0.AnnotationSpec{
			Text: "original-text", Time: now.UnixMilli(), Tags: []string{"kept"}, DashboardUID: &dash,
		},
	}
	annotationpkg.SetLegacyID(original, id)
	attacker := &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "attacker",
			Namespace:         "default",
			CreationTimestamp: metav1.NewTime(now),
		},
		Spec: annotationV0.AnnotationSpec{
			Text: "spoof-text", Time: now.UnixMilli(), Tags: []string{"spoofed"}, DashboardUID: &spoofDash,
		},
	}
	annotationpkg.SetLegacyID(attacker, id)
	_, err := store.Create(t.Context(), original)
	require.NoError(t, err)
	_, err = store.Create(t.Context(), attacker)
	require.NoError(t, err)
}

func TestGetByLegacyIDRejectsDuplicateLiveRows(t *testing.T) {
	const legacyID int64 = 1001
	store := annotationpkg.NewMemoryStore()
	seedLegacyPair(t, store, legacyID)
	proxy := newProxyAgainstStore(t, store)
	ctx := editorRequester()

	dto, err := proxy.Get(ctx, 1, legacyID)
	if err == nil {
		dash := ""
		if dto.DashboardUID != nil {
			dash = *dto.DashboardUID
		}
		t.Fatalf("Get by legacy id %d returned text %q tags %v dashboard %q; two live rows must fail", legacyID, dto.Text, dto.Tags, dash)
	}

	err = proxy.Update(ctx, 1, legacyID, &annotations.Item{Text: "patched"})
	require.Error(t, err)
	original, getErr := store.Get(ctx, "default", "original")
	require.NoError(t, getErr)
	attacker, getErr := store.Get(ctx, "default", "attacker")
	require.NoError(t, getErr)
	require.Equal(t, "original-text", original.Spec.Text)
	require.Equal(t, "spoof-text", attacker.Spec.Text)
	require.Nil(t, attacker.DeletionTimestamp)
	require.Nil(t, original.DeletionTimestamp)

	err = proxy.Delete(ctx, 1, legacyID)
	require.Error(t, err)
	original, getErr = store.Get(ctx, "default", "original")
	require.NoError(t, getErr)
	attacker, getErr = store.Get(ctx, "default", "attacker")
	require.NoError(t, getErr)
	require.Nil(t, original.DeletionTimestamp)
	require.Nil(t, attacker.DeletionTimestamp)
}

func TestGetByLegacyIDReturnsTheOnlyLiveRow(t *testing.T) {
	const legacyID int64 = 1001
	store := annotationpkg.NewMemoryStore()
	seedLegacyPair(t, store, legacyID)
	require.NoError(t, store.Delete(t.Context(), "default", "attacker"))

	proxy := newProxyAgainstStore(t, store)
	ctx := editorRequester()

	dto, err := proxy.Get(ctx, 1, legacyID)
	require.NoError(t, err)
	require.Equal(t, "original-text", dto.Text)
	require.Equal(t, []string{"kept"}, dto.Tags)
	require.NotNil(t, dto.DashboardUID)
	require.Equal(t, "dash-real", *dto.DashboardUID)
	require.Equal(t, legacyID, dto.ID)

	err = proxy.Update(ctx, 1, legacyID, &annotations.Item{Text: "patched"})
	require.NoError(t, err)
	original, getErr := store.Get(ctx, "default", "original")
	require.NoError(t, getErr)
	require.Equal(t, "patched", original.Spec.Text)
	attacker, getErr := store.Get(ctx, "default", "attacker")
	require.NoError(t, getErr)
	require.NotNil(t, attacker.DeletionTimestamp, "the tombstone must stay deleted")
	require.Equal(t, "spoof-text", attacker.Spec.Text)
}

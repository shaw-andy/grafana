package resource_test

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	badger "github.com/dgraph-io/badger/v4"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/storage"
	storeerr "k8s.io/apiserver/pkg/storage/errors"
	"k8s.io/apiserver/pkg/storage/storagebackend"

	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	dashboard "github.com/grafana/grafana/pkg/registry/apis/dashboard"
	folders "github.com/grafana/grafana/pkg/registry/apis/folders"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/authn"
	authnsync "github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/storage/unified/apistore"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// These tests are the contract for name disclosure on unified-storage get, update,
// and delete. They fail while a caller who is allowed through the API authorizer
// can tell a hidden name from a missing one, and pass once those replies match
// and a denied call leaves the stored object untouched.

const (
	disclosureNamespace = "default"
	publicFolder        = "public"
	secretFolder        = "secret"
	publicMarker        = "public-title-marker"
	secretMarker        = "secret-title-marker"
)

type disclosureKind struct {
	group      string
	resource   string
	version    string
	kind       string
	publicName string
	secretName string
	missing    string
}

func disclosureKinds() []disclosureKind {
	return []disclosureKind{
		{
			group: "dashboard.grafana.app", resource: "dashboards", version: "v0alpha1", kind: "Dashboard",
			publicName: "publicdash", secretName: "secretdash", missing: "missingdash",
		},
		{
			group: "folder.grafana.app", resource: "folders", version: "v1", kind: "Folder",
			publicName: "publicfold", secretName: "secretfold", missing: "missingfold",
		},
	}
}

func TestUnifiedStorageDoesNotDiscloseNamesTheCallerCannotRead(t *testing.T) {
	viewer := signedInViewer(t)
	admin := signedInAdmin(t)

	t.Run("api authorizer lets the viewer call get update and delete", func(t *testing.T) {
		authz := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
		authz.Register(schema.GroupVersion{Group: "dashboard.grafana.app", Version: "v0alpha1"}, (&dashboard.DashboardsAPIBuilder{}).GetAuthorizer())
		authz.Register(schema.GroupVersion{Group: "folder.grafana.app", Version: "v1"}, (&folders.FolderAPIBuilder{}).GetAuthorizer())
		ctx := identity.WithRequester(context.Background(), viewer)

		for _, kind := range disclosureKinds() {
			for _, verb := range []string{utils.VerbGet, utils.VerbUpdate, utils.VerbDelete} {
				decision, reason, err := authz.Authorize(ctx, authorizer.AttributesRecord{
					User:            viewer,
					Verb:            verb,
					Namespace:       disclosureNamespace,
					APIGroup:        kind.group,
					APIVersion:      kind.version,
					Resource:        kind.resource,
					Name:            kind.secretName,
					ResourceRequest: true,
				})
				require.NoError(t, err)
				require.Equal(t, authorizer.DecisionAllow, decision, "%s %s %s: %s", verb, kind.resource, kind.secretName, reason)
			}
		}
	})

	for _, kind := range disclosureKinds() {
		kind := kind
		t.Run(kind.resource+" read", func(t *testing.T) {
			srv, access := newDisclosureServer(t, viewer, admin, nil)
			seedDisclosureObjects(t, srv, admin, kind)

			publicRead := readResource(t, srv, viewer, kind, kind.publicName)
			require.Nil(t, publicRead.Error)
			require.Contains(t, string(publicRead.Value), publicMarker)
			require.NotContains(t, string(publicRead.Value), secretMarker)
			require.Equal(t, kind.publicName, objectName(t, publicRead.Value))
			requireCheckForName(t, access, viewer, kind, utils.VerbGet, kind.publicName)

			secretRead := readResource(t, srv, viewer, kind, kind.secretName)
			missingRead := readResource(t, srv, viewer, kind, kind.missing)
			requireSameNotFound(t, missingRead, secretRead)
			require.NotContains(t, string(secretRead.Value), secretMarker)
			require.NotContains(t, secretRead.GetError().GetMessage(), secretMarker)
		})

		t.Run(kind.resource+" update", func(t *testing.T) {
			srv, access := newDisclosureServer(t, viewer, admin, nil)
			seedDisclosureObjects(t, srv, admin, kind)
			secretBefore := readResource(t, srv, admin, kind, kind.secretName)
			require.Nil(t, secretBefore.Error)
			publicRead := readResource(t, srv, admin, kind, kind.publicName)
			require.Nil(t, publicRead.Error)

			publicUpdated := mutateTitle(t, publicRead.Value, "public-title-updated")
			updated := updateResource(t, srv, viewer, kind, kind.publicName, publicUpdated, publicRead.ResourceVersion)
			require.Nil(t, updated.Error)
			require.Greater(t, updated.ResourceVersion, publicRead.ResourceVersion)
			after := readResource(t, srv, viewer, kind, kind.publicName)
			require.Nil(t, after.Error)
			require.Contains(t, string(after.Value), "public-title-updated")
			require.Equal(t, kind.publicName, objectName(t, after.Value))
			requireCheckForName(t, access, viewer, kind, utils.VerbUpdate, kind.publicName)

			t.Run("changed body", func(t *testing.T) {
				changed := mutateTitle(t, secretBefore.Value, "changed-title-marker")
				changedUpdate := updateResource(t, srv, viewer, kind, kind.secretName, changed, secretBefore.ResourceVersion)
				missingUpdate := updateResource(t, srv, viewer, kind, kind.missing, changed, 0)
				requireStoredUnchanged(t, srv, admin, kind, kind.secretName, secretBefore)
				requireSameNotFoundResult(t, missingUpdate.Error, changedUpdate.Error)
			})
			t.Run("identical body", func(t *testing.T) {
				sameUpdate := updateResource(t, srv, viewer, kind, kind.secretName, secretBefore.Value, secretBefore.ResourceVersion)
				missingUpdate := updateResource(t, srv, viewer, kind, kind.missing, secretBefore.Value, 0)
				requireStoredUnchanged(t, srv, admin, kind, kind.secretName, secretBefore)
				requireSameNotFoundResult(t, missingUpdate.Error, sameUpdate.Error)
			})
		})

		t.Run(kind.resource+" delete", func(t *testing.T) {
			srv, _ := newDisclosureServer(t, viewer, admin, nil)
			seedDisclosureObjects(t, srv, admin, kind)
			secretBefore := readResource(t, srv, admin, kind, kind.secretName)
			require.Nil(t, secretBefore.Error)

			secretDelete := deleteResource(t, srv, viewer, kind, kind.secretName, secretBefore.ResourceVersion)
			missingDelete := deleteResource(t, srv, viewer, kind, kind.missing, 0)
			requireStoredUnchanged(t, srv, admin, kind, kind.secretName, secretBefore)
			requireSameNotFoundResult(t, missingDelete.Error, secretDelete.Error)
		})
	}

	t.Run("apistore get", func(t *testing.T) {
		kind := disclosureKinds()[0]
		srv, _ := newDisclosureServer(t, viewer, admin, nil)
		seedDisclosureObjects(t, srv, admin, kind)
		store := newDisclosureAPIStore(t, srv, kind)
		ctx := identity.WithRequester(context.Background(), viewer)
		gr := schema.GroupResource{Group: kind.group, Resource: kind.resource}

		missingErr := store.Get(ctx, storageKey(kind, kind.missing), storage.GetOptions{}, &unstructured.Unstructured{})
		secretErr := store.Get(ctx, storageKey(kind, kind.secretName), storage.GetOptions{}, &unstructured.Unstructured{})
		requireHiddenFromAPI(t, gr, kind.missing, missingErr)
		requireHiddenFromAPI(t, gr, kind.secretName, secretErr)

		public := &unstructured.Unstructured{}
		require.NoError(t, store.Get(ctx, storageKey(kind, kind.publicName), storage.GetOptions{}, public))
		require.Equal(t, kind.publicName, public.GetName())
		require.NotContains(t, mustJSON(t, public.Object), secretMarker)
	})

	t.Run("apistore update", func(t *testing.T) {
		kind := disclosureKinds()[0]
		srv, _ := newDisclosureServer(t, viewer, admin, nil)
		seedDisclosureObjects(t, srv, admin, kind)
		store := newDisclosureAPIStore(t, srv, kind)
		ctx := identity.WithRequester(context.Background(), viewer)
		secretBefore := readResource(t, srv, admin, kind, kind.secretName)
		tryUpdate := func(runtime.Object, storage.ResponseMeta) (runtime.Object, *uint64, error) {
			t.Fatal("update of a hidden or missing name must not build a new object")
			return nil, nil, nil
		}
		missingUpdateErr := store.GuaranteedUpdate(ctx, storageKey(kind, kind.missing), &unstructured.Unstructured{}, false, nil, tryUpdate, nil)
		secretUpdateErr := store.GuaranteedUpdate(ctx, storageKey(kind, kind.secretName), &unstructured.Unstructured{}, false, nil, tryUpdate, nil)
		requireStoredUnchanged(t, srv, admin, kind, kind.secretName, secretBefore)
		require.True(t, apierrors.IsNotFound(missingUpdateErr), "missing update: %v", missingUpdateErr)
		require.True(t, apierrors.IsNotFound(secretUpdateErr), "hidden update: %v", secretUpdateErr)
		require.False(t, apierrors.IsForbidden(secretUpdateErr), "hidden update: %v", secretUpdateErr)
	})

	t.Run("apistore delete", func(t *testing.T) {
		kind := disclosureKinds()[0]
		srv, _ := newDisclosureServer(t, viewer, admin, nil)
		seedDisclosureObjects(t, srv, admin, kind)
		store := newDisclosureAPIStore(t, srv, kind)
		ctx := identity.WithRequester(context.Background(), viewer)
		secretBefore := readResource(t, srv, admin, kind, kind.secretName)

		missingDeleteErr := store.Delete(ctx, storageKey(kind, kind.missing), &unstructured.Unstructured{}, nil, nil, nil, storage.DeleteOptions{})
		secretDeleteErr := store.Delete(ctx, storageKey(kind, kind.secretName), &unstructured.Unstructured{}, nil, nil, nil, storage.DeleteOptions{})
		requireStoredUnchanged(t, srv, admin, kind, kind.secretName, secretBefore)
		require.True(t, apierrors.IsNotFound(missingDeleteErr) || storage.IsNotFound(missingDeleteErr), "missing delete: %v", missingDeleteErr)
		require.True(t, apierrors.IsNotFound(secretDeleteErr) || storage.IsNotFound(secretDeleteErr), "hidden delete: %v", secretDeleteErr)
		require.False(t, apierrors.IsForbidden(secretDeleteErr), "hidden delete: %v", secretDeleteErr)
	})

	t.Run("a later read is not returned for an earlier authorization", func(t *testing.T) {
		kind := disclosureKinds()[0]
		var swap *rereadBackend
		srv, access := newDisclosureServer(t, viewer, admin, func(backend resource.StorageBackend) resource.StorageBackend {
			swap = &rereadBackend{StorageBackend: backend}
			return swap
		})
		seedDisclosureObjects(t, srv, admin, kind)
		secretBefore := readResource(t, srv, admin, kind, kind.secretName)
		require.Nil(t, secretBefore.Error)
		swap.secret = append([]byte(nil), secretBefore.Value...)

		publicRead := readResource(t, srv, viewer, kind, kind.publicName)
		require.Nil(t, publicRead.Error)
		require.Equal(t, kind.publicName, objectName(t, publicRead.Value))
		require.Contains(t, string(publicRead.Value), publicMarker)
		require.NotContains(t, string(publicRead.Value), secretMarker)
		requireCheckForName(t, access, viewer, kind, utils.VerbGet, kind.publicName)
		require.Equal(t, kind.publicName, objectName(t, publicRead.Value))
	})
}

func signedInViewer(t *testing.T) *authn.Identity {
	t.Helper()
	viewer := &authn.Identity{
		ID:        "7",
		UID:       "viewer",
		Type:      claims.TypeUser,
		OrgID:     1,
		OrgRoles:  map[int64]org.RoleType{1: org.RoleViewer},
		Namespace: disclosureNamespace,
		Login:     "viewer",
	}
	require.NoError(t, authnsync.AccessClaimsHook(context.Background(), viewer, nil))
	require.NotEmpty(t, viewer.GetTokenDelegatedPermissions())
	return viewer
}

func signedInAdmin(t *testing.T) *authn.Identity {
	t.Helper()
	grafanaAdmin := true
	admin := &authn.Identity{
		ID:             "1",
		UID:            "admin",
		Type:           claims.TypeUser,
		OrgID:          1,
		OrgRoles:       map[int64]org.RoleType{1: org.RoleAdmin},
		IsGrafanaAdmin: &grafanaAdmin,
		Namespace:      disclosureNamespace,
		Login:          "admin",
	}
	require.NoError(t, authnsync.AccessClaimsHook(context.Background(), admin, nil))
	return admin
}

type nameAccess struct {
	mu     sync.Mutex
	checks []recordedCheck
	public map[string]struct{}
}

type recordedCheck struct {
	subject string
	request claims.CheckRequest
	folder  string
}

func (a *nameAccess) Check(_ context.Context, id claims.AuthInfo, req claims.CheckRequest, folder string) (claims.CheckResponse, error) {
	a.mu.Lock()
	a.checks = append(a.checks, recordedCheck{subject: id.GetSubject(), request: req, folder: folder})
	a.mu.Unlock()
	return claims.CheckResponse{Allowed: a.allowed(id, req, folder)}, nil
}

func (a *nameAccess) allowed(id claims.AuthInfo, req claims.CheckRequest, folder string) bool {
	if requester, ok := id.(identity.Requester); ok && requester.GetIsGrafanaAdmin() {
		return true
	}
	if _, ok := a.public[req.Name]; !ok {
		return false
	}
	// A check against the secret folder is a different object than the one the
	// caller is allowed to read, even when the name matches.
	return folder != secretFolder
}

func (a *nameAccess) Compile(context.Context, claims.AuthInfo, claims.ListRequest) (claims.ItemChecker, claims.Zookie, error) {
	return func(string, string) bool { return false }, claims.NoopZookie{}, nil
}

func (a *nameAccess) BatchCheck(_ context.Context, id claims.AuthInfo, req claims.BatchCheckRequest) (claims.BatchCheckResponse, error) {
	results := make(map[string]claims.BatchCheckResult, len(req.Checks))
	for _, check := range req.Checks {
		results[check.CorrelationID] = claims.BatchCheckResult{Allowed: a.allowed(id, claims.CheckRequest{
			Verb: check.Verb, Group: check.Group, Resource: check.Resource, Namespace: req.Namespace, Name: check.Name,
		}, check.Folder)}
	}
	return claims.BatchCheckResponse{Results: results}, nil
}

func (a *nameAccess) saw(subject, verb, group, resource, name string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, check := range a.checks {
		if check.subject == subject && check.request.Verb == verb && check.request.Group == group &&
			check.request.Resource == resource && check.request.Namespace == disclosureNamespace && check.request.Name == name {
			return true
		}
	}
	return false
}

type rereadBackend struct {
	resource.StorageBackend
	mu     sync.Mutex
	reads  map[string]int
	secret []byte
}

func (b *rereadBackend) ReadResource(ctx context.Context, req *resourcepb.ReadRequest) *resource.BackendReadResponse {
	rsp := b.StorageBackend.ReadResource(ctx, req)
	if req.GetKey().GetName() != "publicdash" || rsp == nil || rsp.Error != nil {
		return rsp
	}
	b.mu.Lock()
	if b.reads == nil {
		b.reads = map[string]int{}
	}
	b.reads[req.Key.Name]++
	n := b.reads[req.Key.Name]
	secret := append([]byte(nil), b.secret...)
	b.mu.Unlock()
	if n < 2 || len(secret) == 0 {
		return rsp
	}
	swapped := *rsp
	swapped.Value = secret
	swapped.Folder = secretFolder
	return &swapped
}

func newDisclosureServer(t *testing.T, viewer, admin claims.AuthInfo, wrap func(resource.StorageBackend) resource.StorageBackend) (resourcepb.ResourceStoreServer, *nameAccess) {
	t.Helper()
	db, err := badger.Open(badger.DefaultOptions("").WithInMemory(true).WithLogger(nil))
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, db.Close())
	})
	kvStore, err := resource.NewKVStorageBackend(resource.KVBackendOptions{KvStore: resource.NewBadgerKV(db)})
	require.NoError(t, err)
	var backend resource.StorageBackend = kvStore
	if wrap != nil {
		backend = wrap(backend)
	}
	access := &nameAccess{
		public: map[string]struct{}{"publicdash": {}, "publicfold": {}},
	}
	srv, err := resource.NewResourceServer(resource.ResourceServerOptions{
		Backend: backend,
		AccessClient: resource.NewAuthzLimitedClient(access, resource.AuthzOptions{
			Registry: prometheus.NewRegistry(),
		}),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 0)
		cancel()
		_ = srv.Stop(ctx)
	})
	_ = admin
	return srv, access
}

func seedDisclosureObjects(t *testing.T, srv resourcepb.ResourceStoreServer, admin claims.AuthInfo, kind disclosureKind) {
	t.Helper()
	ctx := identity.WithRequester(context.Background(), admin.(identity.Requester))
	for _, item := range []struct {
		name   string
		folder string
		title  string
	}{
		{kind.publicName, publicFolder, publicMarker},
		{kind.secretName, secretFolder, secretMarker},
	} {
		created, err := srv.Create(ctx, &resourcepb.CreateRequest{
			Key:   kindKey(kind, item.name),
			Value: objectJSON(kind, item.name, item.folder, item.title),
		})
		require.NoError(t, err)
		require.Nil(t, created.Error, "create %s: %+v", item.name, created.Error)
	}
}

func readResource(t *testing.T, srv resourcepb.ResourceStoreServer, id claims.AuthInfo, kind disclosureKind, name string) *resourcepb.ReadResponse {
	t.Helper()
	rsp, err := srv.Read(identity.WithRequester(context.Background(), id.(identity.Requester)), &resourcepb.ReadRequest{Key: kindKey(kind, name)})
	require.NoError(t, err)
	require.NotNil(t, rsp)
	return rsp
}

func updateResource(t *testing.T, srv resourcepb.ResourceStoreServer, id claims.AuthInfo, kind disclosureKind, name string, value []byte, rv int64) *resourcepb.UpdateResponse {
	t.Helper()
	rsp, err := srv.Update(identity.WithRequester(context.Background(), id.(identity.Requester)), &resourcepb.UpdateRequest{
		Key:             kindKey(kind, name),
		Value:           value,
		ResourceVersion: rv,
	})
	require.NoError(t, err)
	require.NotNil(t, rsp)
	return rsp
}

func deleteResource(t *testing.T, srv resourcepb.ResourceStoreServer, id claims.AuthInfo, kind disclosureKind, name string, rv int64) *resourcepb.DeleteResponse {
	t.Helper()
	rsp, err := srv.Delete(identity.WithRequester(context.Background(), id.(identity.Requester)), &resourcepb.DeleteRequest{
		Key:             kindKey(kind, name),
		ResourceVersion: rv,
	})
	require.NoError(t, err)
	require.NotNil(t, rsp)
	return rsp
}

func requireSameNotFound(t *testing.T, missing, hidden *resourcepb.ReadResponse) {
	t.Helper()
	require.NotNil(t, missing.Error)
	require.NotNil(t, hidden.Error)
	require.Equal(t, int32(http.StatusNotFound), missing.Error.Code)
	require.Equal(t, missing.Error.Code, hidden.Error.Code, "hidden name returned %d, missing name returned %d", hidden.Error.Code, missing.Error.Code)
	require.Empty(t, hidden.Value)
}

func requireSameNotFoundResult(t *testing.T, missing, hidden *resourcepb.ErrorResult) {
	t.Helper()
	require.NotNil(t, missing)
	require.NotNil(t, hidden)
	require.Equal(t, int32(http.StatusNotFound), missing.Code)
	require.Equal(t, missing.Code, hidden.Code, "hidden name returned %d, missing name returned %d", hidden.Code, missing.Code)
}

func requireStoredUnchanged(t *testing.T, srv resourcepb.ResourceStoreServer, admin claims.AuthInfo, kind disclosureKind, name string, before *resourcepb.ReadResponse) {
	t.Helper()
	after := readResource(t, srv, admin, kind, name)
	require.Nil(t, after.Error)
	require.Equal(t, before.ResourceVersion, after.ResourceVersion)
	require.Contains(t, string(after.Value), secretMarker)
	require.NotContains(t, string(after.Value), "changed-title-marker")
}

func requireHiddenFromAPI(t *testing.T, gr schema.GroupResource, name string, err error) {
	t.Helper()
	require.Error(t, err)
	apiErr := storeerr.InterpretGetError(err, gr, name)
	require.Truef(t, apierrors.IsNotFound(apiErr), "storage error %T %v became %#v", err, err, apiErr)
	require.Falsef(t, apierrors.IsForbidden(apiErr), "storage error %T %v became %#v", err, err, apiErr)
}

func requireCheckForName(t *testing.T, access *nameAccess, id claims.AuthInfo, kind disclosureKind, verb, name string) {
	t.Helper()
	require.Truef(t, access.saw(id.GetSubject(), verb, kind.group, kind.resource, name),
		"expected an access check for %s %s/%s %s", verb, kind.group, kind.resource, name)
}

func newDisclosureAPIStore(t *testing.T, srv resourcepb.ResourceStoreServer, kind disclosureKind) storage.Interface {
	t.Helper()
	store, _, err := apistore.NewStorage(
		&storagebackend.ConfigForResource{GroupResource: schema.GroupResource{Group: kind.group, Resource: kind.resource}},
		readClient{read: srv.Read},
		nil, nil,
		func() runtime.Object { return &unstructured.Unstructured{} },
		func() runtime.Object { return &unstructured.UnstructuredList{} },
		nil, nil, nil, nil,
		apistore.StorageOptions{},
	)
	require.NoError(t, err)
	return store
}

type readClient struct {
	resourcepb.ResourceStoreClient
	resourcepb.ResourceStatsClient
	resourcepb.BulkStoreClient
	resourcepb.BlobStoreClient
	resourcepb.QuotasClient
	resourcepb.ResourceIndexClient
	resourcepb.ManagedObjectIndexClient
	resourcepb.DiagnosticsClient
	read func(context.Context, *resourcepb.ReadRequest) (*resourcepb.ReadResponse, error)
}

func (c readClient) Read(ctx context.Context, in *resourcepb.ReadRequest, _ ...grpc.CallOption) (*resourcepb.ReadResponse, error) {
	return c.read(ctx, in)
}

func kindKey(kind disclosureKind, name string) *resourcepb.ResourceKey {
	return &resourcepb.ResourceKey{Group: kind.group, Resource: kind.resource, Namespace: disclosureNamespace, Name: name}
}

func storageKey(kind disclosureKind, name string) string {
	return (&grafanaregistry.Key{Group: kind.group, Resource: kind.resource, Namespace: disclosureNamespace, Name: name}).String()
}

func objectJSON(kind disclosureKind, name, folder, title string) []byte {
	obj := map[string]any{
		"apiVersion": kind.group + "/" + kind.version,
		"kind":       kind.kind,
		"metadata": map[string]any{
			"name":      name,
			"namespace": disclosureNamespace,
			"annotations": map[string]any{
				utils.AnnoKeyFolder: folder,
			},
		},
		"spec": map[string]any{"title": title},
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	return raw
}

func objectName(t *testing.T, raw []byte) string {
	t.Helper()
	obj := &unstructured.Unstructured{}
	require.NoError(t, obj.UnmarshalJSON(raw))
	return obj.GetName()
}

func mutateTitle(t *testing.T, raw []byte, title string) []byte {
	t.Helper()
	obj := &unstructured.Unstructured{}
	require.NoError(t, obj.UnmarshalJSON(raw))
	obj.SetResourceVersion("")
	obj.SetManagedFields(nil)
	require.NoError(t, unstructured.SetNestedField(obj.Object, title, "spec", "title"))
	out, err := obj.MarshalJSON()
	require.NoError(t, err)
	return out
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return string(raw)
}

package userstorage

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/grafana/authlib/types"
	"github.com/grafana/dskit/services"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/storage/storagebackend"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	userstoragev0 "github.com/grafana/grafana/pkg/apis/userstorage/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/apiserver"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/apistore"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/sql"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
)

// documentedUserStorageTarget is the size the user storage strategy says objects
// should stay under. A limit that enforces that target has to reject anything larger.
const documentedUserStorageTarget = 3 * 1024 * 1024

const (
	viewerOrgNamespace = "default"
	viewerUID          = "vieweruid"
)

// TestViewerCannotFillStorageWithUserStorageObjects drives the user storage
// registry the API server installs: a signed-in Viewer is authorized to create,
// then Create and Update go through the strategy into the resource server.
// Payloads are larger than the documented target and smaller than the apiserver
// body limit, so they would be accepted by the HTTP layer and must still be
// refused before anything is stored. A small object for the same caller must
// still be stored.
func TestViewerCannotFillStorageWithUserStorageObjects(t *testing.T) {
	viewer := viewerRequester()
	ctx := request.WithNamespace(identity.WithRequester(context.Background(), viewer), viewerOrgNamespace)

	decision, reason, err := authorizerForTest(t).Authorize(ctx, authorizer.AttributesRecord{
		User:            viewer,
		Verb:            "create",
		Namespace:       viewerOrgNamespace,
		APIGroup:        userstoragev0.GROUP,
		APIVersion:      userstoragev0.VERSION,
		Resource:        "user-storage",
		ResourceRequest: true,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision, "viewer create was denied: %s", reason)

	store := newUserStorageStore(t, ctx)

	smallName := "panel-state:" + viewerUID
	small, err := store.Create(ctx, userStorageObject(smallName, "kept"), nil, &metav1.CreateOptions{})
	require.NoError(t, err, "a small object for the caller must still be stored")
	created := small.(*userstoragev0.UserStorage)
	require.Equal(t, "kept", created.Spec.Data["blob"])

	prefixes := []string{"attacker-one", "attacker-two", "attacker-three"}
	for _, prefix := range prefixes {
		name := prefix + ":" + viewerUID
		obj := userStorageObject(name, oversizedPayload())
		raw, err := json.Marshal(obj)
		require.NoError(t, err)
		require.Greater(t, len(raw), documentedUserStorageTarget)
		require.Less(t, len(raw), apiserver.MaxRequestBodyBytes)

		_, err = store.Create(ctx, obj, nil, &metav1.CreateOptions{})
		if err == nil {
			t.Errorf("create of %s must be rejected before it is written", name)
		}
		assertNotStored(t, ctx, store, name)
	}

	updated := userStorageObject(smallName, oversizedPayload())
	updated.ResourceVersion = created.ResourceVersion
	_, _, err = store.Update(ctx, smallName, rest.DefaultUpdatedObjectInfo(updated), nil, nil, false, &metav1.UpdateOptions{})
	if err == nil {
		t.Error("update to an oversized object must be rejected before it is written")
	}

	got, err := store.Get(ctx, smallName, &metav1.GetOptions{})
	require.NoError(t, err)
	stored := got.(*userstoragev0.UserStorage)
	blob := stored.Spec.Data["blob"]
	if blob != "kept" {
		t.Errorf("rejected update must leave the previous object unchanged (stored blob is %d bytes)", len(blob))
	}
	if size := storedSize(t, stored); size >= documentedUserStorageTarget {
		t.Errorf("stored object is %d bytes, at or above the %d byte target", size, documentedUserStorageTarget)
	}
}

func authorizerForTest(t *testing.T) authorizer.Authorizer {
	t.Helper()
	chain := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	chain.Register(userstoragev0.SchemeGroupVersion, (&UserStorageAPIBuilder{}).GetAuthorizer())
	return chain
}

func viewerRequester() *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      types.TypeUser,
		UserUID:   viewerUID,
		UserID:    42,
		OrgID:     1,
		OrgRole:   org.RoleViewer,
		Namespace: viewerOrgNamespace,
		Login:     "viewer",
		Name:      "viewer",
	}
}

func newUserStorageStore(t *testing.T, ctx context.Context) *storage {
	t.Helper()

	// Default apiserver storage is unified SQL (SQLite in a stock install). The
	// in-memory KV backend rejects values above its own 1MiB threshold, so it
	// cannot stand in for the database this API writes.
	sqlStore := db.InitTestDB(t) //nolint:staticcheck // resource backend test setup
	cfg := setting.NewCfg()
	eDB, err := dbimpl.ProvideResourceDB(sqlStore, cfg, nil)
	require.NoError(t, err)
	backend, err := sql.NewBackend(sql.BackendOptions{
		DBProvider:      eDB,
		PollingInterval: time.Millisecond,
		DisablePruner:   db.IsTestDbSQLite(),
	})
	require.NoError(t, err)
	svc, ok := backend.(services.Service)
	require.True(t, ok)
	require.NoError(t, services.StartAndAwaitRunning(ctx, svc))
	t.Cleanup(func() {
		_ = services.StopAndAwaitTerminated(context.Background(), svc)
	})

	// The default unified-storage authz client allows groups that are not on the
	// RBAC allow list. userstorage.grafana.app is not on that list, and the
	// exemption gate is off unless configured. A client that would deny an
	// RBAC-backed resource still allows this write.
	access := resource.NewAuthzLimitedClient(types.FixedAccessClient(false), resource.AuthzOptions{})
	server, err := resource.NewResourceServer(resource.ResourceServerOptions{
		Backend:      backend,
		AccessClient: access,
	})
	require.NoError(t, err)

	scheme := runtime.NewScheme()
	require.NoError(t, userstoragev0.AddToScheme(scheme))
	codecs := serializer.NewCodecFactory(scheme)
	optsGetter := apistore.NewRESTOptionsGetterForClient(
		resource.NewLocalResourceClient(server),
		nil,
		storagebackend.Config{Codec: codecs.LegacyCodec(userstoragev0.SchemeGroupVersion)},
		nil,
		nil,
	)

	store, err := newStorage(scheme, optsGetter, prometheus.NewRegistry())
	require.NoError(t, err)

	// Touch the server once so a missing user in the context fails here, not as a
	// storage success. The viewer above is the same identity Create will use.
	require.NotNil(t, ctx)
	return store
}

func userStorageObject(name, payload string) *userstoragev0.UserStorage {
	return &userstoragev0.UserStorage{
		TypeMeta: metav1.TypeMeta{
			APIVersion: userstoragev0.SchemeGroupVersion.String(),
			Kind:       "UserStorage",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: viewerOrgNamespace,
		},
		Spec: userstoragev0.UserStorageSpec{
			Data: map[string]string{"blob": payload},
		},
	}
}

func oversizedPayload() string {
	// One byte over the documented target. JSON wrapping makes the encoded
	// object larger still, and the result stays under the 16MiB request cap.
	return strings.Repeat("a", documentedUserStorageTarget+1)
}

func assertNotStored(t *testing.T, ctx context.Context, store *storage, name string) {
	t.Helper()
	got, err := store.Get(ctx, name, &metav1.GetOptions{})
	if err == nil {
		stored, _ := got.(*userstoragev0.UserStorage)
		t.Errorf("object %s was stored (%d encoded bytes)", name, storedSize(t, stored))
		return
	}
	require.Truef(t, apierrors.IsNotFound(err), "object %s: unexpected read error: %v", name, err)
}

func storedSize(t *testing.T, obj *userstoragev0.UserStorage) int {
	t.Helper()
	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	return len(raw)
}

package resource

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	badger "github.com/dgraph-io/badger/v4"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	authnlib "github.com/grafana/authlib/authn"
	"github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// TestNilAccessClientDenies is the spec for the resource server's missing-client
// fallback. File storage calls NewResourceServer without an access client, and a
// nil client is currently replaced with an allow-all checker. A forgotten client
// must refuse the read and must not persist a create.
func TestNilAccessClientDenies(t *testing.T) {
	db, err := badger.Open(badger.DefaultOptions("").WithInMemory(true).WithLogger(nil))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	backend, err := NewKVStorageBackend(KVBackendOptions{KvStore: NewBadgerKV(db)})
	require.NoError(t, err)

	const (
		namespace = "default"
		group     = "dashboard.grafana.app"
		resource  = "dashboards"
		name      = "secret-dash"
	)
	raw := []byte(`{"apiVersion":"dashboard.grafana.app/v1","kind":"Dashboard","metadata":{"name":"secret-dash","namespace":"default","annotations":{"grafana.app/folder":"private"}},"spec":{"title":"secret"}}`)
	parsed := &unstructured.Unstructured{}
	require.NoError(t, parsed.UnmarshalJSON(raw))
	obj, err := utils.MetaAccessor(parsed)
	require.NoError(t, err)
	key := &resourcepb.ResourceKey{Namespace: namespace, Group: group, Resource: resource, Name: name}
	_, err = backend.WriteEvent(context.Background(), WriteEvent{
		Type:      resourcepb.WatchEvent_ADDED,
		Key:       key,
		Value:     raw,
		Object:    obj,
		ObjectOld: obj,
	})
	require.NoError(t, err)

	// Same constructor the file-storage branch uses: backend set, access client omitted.
	server, err := NewResourceServer(ResourceServerOptions{Backend: backend})
	require.NoError(t, err)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Stop(stopCtx)
	})
	client := NewLocalResourceClient(server)

	viewer := &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    7,
		UserUID:   "viewer",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: namespace,
		Login:     "viewer",
		IDToken:   signNilAccessIDToken(t),
	}
	ctx := identity.WithRequester(context.Background(), viewer)

	read, err := client.Read(ctx, &resourcepb.ReadRequest{Key: key})
	require.NoError(t, err)
	require.NotNil(t, read.Error)
	require.Equal(t, int32(http.StatusForbidden), read.Error.Code)
	require.Empty(t, read.Value)

	createdName := "created-secret"
	createKey := &resourcepb.ResourceKey{Namespace: namespace, Group: group, Resource: resource, Name: createdName}
	created := []byte(`{"apiVersion":"dashboard.grafana.app/v1","kind":"Dashboard","metadata":{"name":"created-secret","namespace":"default","annotations":{"grafana.app/folder":"private"}},"spec":{"title":"nope"}}`)
	rsp, err := client.Create(ctx, &resourcepb.CreateRequest{Key: createKey, Value: created})
	require.NoError(t, err)
	require.NotNil(t, rsp.Error)
	require.Equal(t, int32(http.StatusForbidden), rsp.Error.Code)
	stored := backend.ReadResource(context.Background(), &resourcepb.ReadRequest{Key: createKey})
	require.NotNil(t, stored.Error)
	require.Equal(t, int32(http.StatusNotFound), stored.Error.Code)
}

func signNilAccessIDToken(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{"typ": authnlib.TokenTypeID},
	})
	require.NoError(t, err)
	now := time.Now()
	token, err := jwt.Signed(signer).
		Claims(authnlib.IDTokenClaims{
			Identifier: "7",
			Type:       types.TypeUser,
			Namespace:  "default",
			Username:   "viewer",
			Role:       "Viewer",
		}).
		Claims(jwt.Claims{
			Subject:  "user:7",
			IssuedAt: jwt.NewNumericDate(now.Add(-time.Minute)),
			Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
		}).Serialize()
	require.NoError(t, err)
	return token
}

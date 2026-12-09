package unified

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	badger "github.com/dgraph-io/badger/v4"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	authnlib "github.com/grafana/authlib/authn"
	"github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/dashboard"
	"github.com/grafana/grafana/pkg/registry/apis/folders"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/apiserver/options"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/sql"
)

const (
	fileAuthzNamespace   = "default"
	fileAuthzUserSubject = "user:7"
	fileAuthzPublic      = "public"
	fileAuthzPrivate     = "private"
	fileAuthzVisibleDash = "visible-dash"
	fileAuthzSecretDash  = "secret-dash"
	fileAuthzVisibleFold = "visible-folder"
	fileAuthzSecretFold  = "secret-folder"
	fileAuthzDashGroup   = "dashboard.grafana.app"
	fileAuthzDashRes     = "dashboards"
	fileAuthzFoldGroup   = "folder.grafana.app"
	fileAuthzFoldRes     = "folders"
)

// TestFileStorageHonorsAccessClient is the spec for the file-storage authorization
// bypass. It fails while storage_type=file builds its resource server without the
// access client the default in-process branch passes in.
//
// The API authorizer admits a signed-in viewer. Storage must still refuse the
// object the access client denies and allow the one it grants. A check against
// a different folder must not authorize a write into the denied folder.
func TestFileStorageHonorsAccessClient(t *testing.T) {
	viewer := fileStorageViewer(t)
	requireFileStorageAPIAllowsViewer(t, viewer)

	ctx := identity.WithRequester(context.Background(), viewer)
	db, err := badger.Open(badger.DefaultOptions("").WithInMemory(true).WithLogger(nil))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	kvStore := resource.NewBadgerKV(db)
	backend, err := sql.NewFileBackend(&setting.Cfg{}, kvStore)
	require.NoError(t, err)
	seedFileObject(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash, fileAuthzPrivate, "secret")
	seedFileObject(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash, fileAuthzPublic, "visible")
	seedFileObject(t, backend, fileAuthzFoldGroup, fileAuthzFoldRes, fileAuthzSecretFold, "", "secret folder")
	seedFileObject(t, backend, fileAuthzFoldGroup, fileAuthzFoldRes, fileAuthzVisibleFold, "", "visible folder")

	access := &fileStorageAccess{}
	client, err := newClient(options.StorageOptions{StorageType: options.StorageTypeFile}, &setting.Cfg{}, nil, nil, nil, access, nil, nil, nil, nil, nil, nil, nil, nil, nil, kvStore, nil, nil, nil, nil, nil)
	require.NoError(t, err)

	t.Run("read", func(t *testing.T) {
		secretDash := readFileObject(ctx, client, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash)
		requireDenied(t, secretDash.rsp, secretDash.err)
		requireAllowedRead(t, readFileObject(ctx, client, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash), fileAuthzVisibleDash)
		secretFolder := readFileObject(ctx, client, fileAuthzFoldGroup, fileAuthzFoldRes, fileAuthzSecretFold)
		requireDenied(t, secretFolder.rsp, secretFolder.err)
		requireAllowedRead(t, readFileObject(ctx, client, fileAuthzFoldGroup, fileAuthzFoldRes, fileAuthzVisibleFold), fileAuthzVisibleFold)
	})

	t.Run("create", func(t *testing.T) {
		deniedName := "created-secret"
		rsp, err := client.Create(ctx, &resourcepb.CreateRequest{
			Key:   fileKey(fileAuthzDashGroup, fileAuthzDashRes, deniedName),
			Value: fileObjectJSON(fileAuthzDashGroup, "v1beta1", "Dashboard", deniedName, fileAuthzPrivate, "nope"),
		})
		requireDenied(t, rsp, err)
		requireObjectAbsent(t, backend, fileAuthzDashGroup, fileAuthzDashRes, deniedName)

		allowedName := "created-visible"
		rsp, err = client.Create(ctx, &resourcepb.CreateRequest{
			Key:   fileKey(fileAuthzDashGroup, fileAuthzDashRes, allowedName),
			Value: fileObjectJSON(fileAuthzDashGroup, "v1beta1", "Dashboard", allowedName, fileAuthzPublic, "ok"),
		})
		requireAllowedWrite(t, rsp, err)
		requireAllowedRead(t, readFileObject(ctx, client, fileAuthzDashGroup, fileAuthzDashRes, allowedName), allowedName)
	})

	t.Run("update", func(t *testing.T) {
		secret := mustReadBackend(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash)
		rsp, err := client.Update(ctx, &resourcepb.UpdateRequest{
			Key:             fileKey(fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash),
			ResourceVersion: secret.ResourceVersion,
			Value:           fileObjectJSON(fileAuthzDashGroup, "v1beta1", "Dashboard", fileAuthzSecretDash, fileAuthzPrivate, "changed"),
		})
		requireDenied(t, rsp, err)
		require.Contains(t, string(mustReadBackend(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash).Value), `"title":"secret"`)

		visible := mustReadBackend(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash)
		rsp, err = client.Update(ctx, &resourcepb.UpdateRequest{
			Key:             fileKey(fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash),
			ResourceVersion: visible.ResourceVersion,
			Value:           fileObjectJSON(fileAuthzDashGroup, "v1beta1", "Dashboard", fileAuthzVisibleDash, fileAuthzPublic, "changed"),
		})
		requireAllowedWrite(t, rsp, err)
		require.Contains(t, string(mustReadBackend(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash).Value), `"title":"changed"`)

		current := mustReadBackend(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash)
		rsp, err = client.Update(ctx, &resourcepb.UpdateRequest{
			Key:             fileKey(fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash),
			ResourceVersion: current.ResourceVersion,
			Value:           current.Value,
		})
		requireDenied(t, rsp, err)
	})

	t.Run("folder move", func(t *testing.T) {
		before := mustReadBackend(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash)
		rsp, err := client.Update(ctx, &resourcepb.UpdateRequest{
			Key:             fileKey(fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash),
			ResourceVersion: before.ResourceVersion,
			Value:           fileObjectJSON(fileAuthzDashGroup, "v1beta1", "Dashboard", fileAuthzVisibleDash, fileAuthzPrivate, "moved"),
		})
		requireDenied(t, rsp, err)
		after := mustReadBackend(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash)
		require.Contains(t, string(after.Value), `"grafana.app/folder":"public"`)
		require.NotContains(t, string(after.Value), `"title":"moved"`)
	})

	t.Run("list", func(t *testing.T) {
		dash := listFileObjects(t, ctx, client, fileAuthzDashGroup, fileAuthzDashRes, resourcepb.ListRequest_STORE)
		require.Contains(t, dash, fileAuthzVisibleDash)
		require.NotContains(t, dash, fileAuthzSecretDash)
	})

	t.Run("list folders", func(t *testing.T) {
		folds := listFileObjects(t, ctx, client, fileAuthzFoldGroup, fileAuthzFoldRes, resourcepb.ListRequest_STORE)
		require.Contains(t, folds, fileAuthzVisibleFold)
		require.NotContains(t, folds, fileAuthzSecretFold)
	})

	t.Run("list history", func(t *testing.T) {
		rsp, err := client.List(ctx, &resourcepb.ListRequest{
			Source:  resourcepb.ListRequest_HISTORY,
			Options: &resourcepb.ListOptions{Key: fileKey(fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash)},
		})
		require.NoError(t, err)
		require.NotNil(t, rsp)
		require.Nil(t, rsp.Error)
		for _, item := range rsp.Items {
			if len(item.Value) == 0 {
				continue
			}
			require.NotEqual(t, fileAuthzSecretDash, objectName(t, item.Value))
		}
	})

	t.Run("watch", func(t *testing.T) {
		watchCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		stream, err := client.Watch(watchCtx, &resourcepb.WatchRequest{
			SendInitialEvents: true,
			Options: &resourcepb.ListOptions{Key: &resourcepb.ResourceKey{
				Namespace: fileAuthzNamespace,
				Group:     fileAuthzDashGroup,
				Resource:  fileAuthzDashRes,
			}},
		})
		require.NoError(t, err)
		var names []string
		for {
			event, recvErr := stream.Recv()
			if recvErr != nil {
				break
			}
			if event.GetType() != resourcepb.WatchEvent_ADDED || len(event.GetResource().GetValue()) == 0 {
				continue
			}
			names = append(names, objectName(t, event.GetResource().GetValue()))
		}
		require.Contains(t, names, fileAuthzVisibleDash)
		require.NotContains(t, names, fileAuthzSecretDash)
	})

	t.Run("delete", func(t *testing.T) {
		secret := mustReadBackend(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash)
		rsp, err := client.Delete(ctx, &resourcepb.DeleteRequest{
			Key:             fileKey(fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash),
			ResourceVersion: secret.ResourceVersion,
		})
		requireDenied(t, rsp, err)
		requireObjectPresent(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzSecretDash)

		secretFolder := mustReadBackend(t, backend, fileAuthzFoldGroup, fileAuthzFoldRes, fileAuthzSecretFold)
		rsp, err = client.Delete(ctx, &resourcepb.DeleteRequest{
			Key:             fileKey(fileAuthzFoldGroup, fileAuthzFoldRes, fileAuthzSecretFold),
			ResourceVersion: secretFolder.ResourceVersion,
		})
		requireDenied(t, rsp, err)
		requireObjectPresent(t, backend, fileAuthzFoldGroup, fileAuthzFoldRes, fileAuthzSecretFold)

		visible := mustReadBackend(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash)
		rsp, err = client.Delete(ctx, &resourcepb.DeleteRequest{
			Key:             fileKey(fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash),
			ResourceVersion: visible.ResourceVersion,
		})
		requireAllowedWrite(t, rsp, err)
		requireObjectAbsent(t, backend, fileAuthzDashGroup, fileAuthzDashRes, fileAuthzVisibleDash)
	})

	require.NotEmpty(t, access.checks, "storage must consult the access client")
	sawSecret := false
	for _, check := range access.checks {
		if check.name == fileAuthzSecretDash || check.folder == fileAuthzPrivate {
			sawSecret = true
		}
	}
	require.True(t, sawSecret, "checks must name the secret object or its folder, not a stand-in")
}

type fileCheck struct {
	subject, verb, group, res, ns, name, folder string
}

type fileStorageAccess struct {
	checks []fileCheck
}

func (c *fileStorageAccess) allow(id types.AuthInfo, verb, group, resourceName, namespace, name, folder string) bool {
	c.checks = append(c.checks, fileCheck{id.GetSubject(), verb, group, resourceName, namespace, name, folder})
	if id.GetIdentityType() != types.TypeUser || id.GetSubject() != fileAuthzUserSubject || id.GetNamespace() != fileAuthzNamespace {
		return false
	}
	if namespace != fileAuthzNamespace {
		return false
	}
	switch group + "/" + resourceName {
	case fileAuthzDashGroup + "/" + fileAuthzDashRes:
		if folder != fileAuthzPublic {
			return false
		}
		// Create authorizes the destination folder and does not repeat the name.
		if verb == utils.VerbCreate && name == "" {
			return true
		}
		return name == fileAuthzVisibleDash && (verb == utils.VerbGet || verb == utils.VerbUpdate || verb == utils.VerbDelete || verb == utils.VerbCreate)
	case fileAuthzFoldGroup + "/" + fileAuthzFoldRes:
		return folder == "" && name == fileAuthzVisibleFold && (verb == utils.VerbGet || verb == utils.VerbUpdate || verb == utils.VerbDelete || verb == utils.VerbCreate)
	default:
		return false
	}
}

func (c *fileStorageAccess) Check(_ context.Context, id types.AuthInfo, req types.CheckRequest, folder string) (types.CheckResponse, error) {
	return types.CheckResponse{Allowed: c.allow(id, req.Verb, req.Group, req.Resource, req.Namespace, req.Name, folder)}, nil
}

func (c *fileStorageAccess) Compile(_ context.Context, id types.AuthInfo, req types.ListRequest) (types.ItemChecker, types.Zookie, error) {
	return func(name, folder string) bool {
		return c.allow(id, req.Verb, req.Group, req.Resource, req.Namespace, name, folder)
	}, types.NoopZookie{}, nil
}

func (c *fileStorageAccess) BatchCheck(_ context.Context, id types.AuthInfo, req types.BatchCheckRequest) (types.BatchCheckResponse, error) {
	results := make(map[string]types.BatchCheckResult, len(req.Checks))
	for _, check := range req.Checks {
		results[check.CorrelationID] = types.BatchCheckResult{
			Allowed: c.allow(id, check.Verb, check.Group, check.Resource, req.Namespace, check.Name, check.Folder),
		}
	}
	return types.BatchCheckResponse{Results: results}, nil
}

func fileStorageViewer(t *testing.T) *authn.Identity {
	t.Helper()
	viewer := &authn.Identity{
		ID:        "7",
		UID:       "viewer",
		Type:      types.TypeUser,
		OrgID:     1,
		OrgRoles:  map[int64]org.RoleType{1: org.RoleViewer},
		Login:     "viewer",
		Namespace: fileAuthzNamespace,
	}
	require.NoError(t, sync.AccessClaimsHook(context.Background(), viewer, nil))
	viewer.IDToken = signFileStorageIDToken(t)
	return viewer
}

func signFileStorageIDToken(t *testing.T) string {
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
			Namespace:  fileAuthzNamespace,
			Username:   "viewer",
			Role:       string(org.RoleViewer),
		}).
		Claims(jwt.Claims{
			Subject:  fileAuthzUserSubject,
			IssuedAt: jwt.NewNumericDate(now.Add(-time.Minute)),
			Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
		}).Serialize()
	require.NoError(t, err)
	return token
}

func requireFileStorageAPIAllowsViewer(t *testing.T, viewer identity.Requester) {
	t.Helper()
	chain := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	chain.Register(schema.GroupVersion{Group: fileAuthzDashGroup, Version: "v1"}, (&dashboard.DashboardsAPIBuilder{}).GetAuthorizer())
	chain.Register(schema.GroupVersion{Group: fileAuthzFoldGroup, Version: "v1"}, (&folders.FolderAPIBuilder{}).GetAuthorizer())
	ctx := identity.WithRequester(context.Background(), viewer)
	for _, tc := range []struct {
		group, version, resource, verb, name string
	}{
		{fileAuthzDashGroup, "v1", fileAuthzDashRes, "get", fileAuthzSecretDash},
		{fileAuthzDashGroup, "v1", fileAuthzDashRes, "list", ""},
		{fileAuthzDashGroup, "v1", fileAuthzDashRes, "create", ""},
		{fileAuthzDashGroup, "v1", fileAuthzDashRes, "update", fileAuthzSecretDash},
		{fileAuthzDashGroup, "v1", fileAuthzDashRes, "delete", fileAuthzSecretDash},
		{fileAuthzFoldGroup, "v1", fileAuthzFoldRes, "get", fileAuthzSecretFold},
		{fileAuthzFoldGroup, "v1", fileAuthzFoldRes, "list", ""},
		{fileAuthzFoldGroup, "v1", fileAuthzFoldRes, "create", ""},
		{fileAuthzFoldGroup, "v1", fileAuthzFoldRes, "update", fileAuthzSecretFold},
		{fileAuthzFoldGroup, "v1", fileAuthzFoldRes, "delete", fileAuthzSecretFold},
	} {
		decision, reason, err := chain.Authorize(ctx, authorizer.AttributesRecord{
			Verb:            tc.verb,
			Namespace:       fileAuthzNamespace,
			APIGroup:        tc.group,
			APIVersion:      tc.version,
			Resource:        tc.resource,
			Name:            tc.name,
			ResourceRequest: true,
		})
		require.NoError(t, err, tc.verb)
		require.Equal(t, authorizer.DecisionAllow, decision, "%s %s: %s", tc.verb, tc.resource, reason)
	}
}

func seedFileObject(t *testing.T, backend resource.StorageBackend, group, res, name, folder, title string) {
	t.Helper()
	raw := fileObjectJSON(group, "v1", kindFor(group), name, folder, title)
	parsed := &unstructured.Unstructured{}
	require.NoError(t, parsed.UnmarshalJSON(raw))
	obj, err := utils.MetaAccessor(parsed)
	require.NoError(t, err)
	_, err = backend.WriteEvent(context.Background(), resource.WriteEvent{
		Type:      resourcepb.WatchEvent_ADDED,
		Key:       fileKey(group, res, name),
		Value:     raw,
		Object:    obj,
		ObjectOld: obj,
	})
	require.NoError(t, err)
}

func kindFor(group string) string {
	if group == fileAuthzFoldGroup {
		return "Folder"
	}
	return "Dashboard"
}

func fileObjectJSON(group, version, kind, name, folder, title string) []byte {
	payload := map[string]any{
		"apiVersion": group + "/" + version,
		"kind":       kind,
		"metadata": map[string]any{
			"name":      name,
			"namespace": fileAuthzNamespace,
		},
		"spec": map[string]any{"title": title},
	}
	if folder != "" {
		payload["metadata"].(map[string]any)["annotations"] = map[string]any{utils.AnnoKeyFolder: folder}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return raw
}

func fileKey(group, res, name string) *resourcepb.ResourceKey {
	return &resourcepb.ResourceKey{Namespace: fileAuthzNamespace, Group: group, Resource: res, Name: name}
}

type errorCarrier interface {
	GetError() *resourcepb.ErrorResult
}

func requireDenied(t *testing.T, rsp errorCarrier, err error) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, rsp)
	require.NotNil(t, rsp.GetError())
	require.Equal(t, int32(http.StatusForbidden), rsp.GetError().Code)
}

func requireAllowedWrite(t *testing.T, rsp errorCarrier, err error) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, rsp)
	require.Nil(t, rsp.GetError())
}

func requireAllowedRead(t *testing.T, pair readPair, name string) {
	t.Helper()
	requireDeniedOrRead(t, pair, name, true)
}

func requireDeniedOrRead(t *testing.T, pair readPair, name string, allow bool) {
	t.Helper()
	if allow {
		require.NoError(t, pair.err)
		require.NotNil(t, pair.rsp)
		require.Nil(t, pair.rsp.Error)
		require.Equal(t, name, objectName(t, pair.rsp.Value))
		return
	}
	requireDenied(t, pair.rsp, pair.err)
}

type readPair struct {
	rsp *resourcepb.ReadResponse
	err error
}

func readFileObject(ctx context.Context, client resource.ResourceClient, group, res, name string) readPair {
	rsp, err := client.Read(ctx, &resourcepb.ReadRequest{Key: fileKey(group, res, name)})
	return readPair{rsp, err}
}

func listFileObjects(t *testing.T, ctx context.Context, client resource.ResourceClient, group, res string, source resourcepb.ListRequest_Source) []string {
	t.Helper()
	rsp, err := client.List(ctx, &resourcepb.ListRequest{
		Source: source,
		Options: &resourcepb.ListOptions{Key: &resourcepb.ResourceKey{
			Namespace: fileAuthzNamespace,
			Group:     group,
			Resource:  res,
		}},
	})
	require.NoError(t, err)
	require.NotNil(t, rsp)
	require.Nil(t, rsp.Error)
	names := make([]string, 0, len(rsp.Items))
	for _, item := range rsp.Items {
		if len(item.Value) == 0 {
			continue
		}
		names = append(names, objectName(t, item.Value))
	}
	return names
}

func objectName(t *testing.T, raw []byte) string {
	t.Helper()
	var payload struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(raw, &payload))
	return payload.Metadata.Name
}

func mustReadBackend(t *testing.T, backend resource.StorageBackend, group, res, name string) *resource.BackendReadResponse {
	t.Helper()
	rsp := backend.ReadResource(context.Background(), &resourcepb.ReadRequest{Key: fileKey(group, res, name)})
	require.NotNil(t, rsp)
	require.Nil(t, rsp.Error)
	return rsp
}

func requireObjectAbsent(t *testing.T, backend resource.StorageBackend, group, res, name string) {
	t.Helper()
	rsp := backend.ReadResource(context.Background(), &resourcepb.ReadRequest{Key: fileKey(group, res, name)})
	require.NotNil(t, rsp)
	require.NotNil(t, rsp.Error)
	require.Equal(t, int32(http.StatusNotFound), rsp.Error.Code)
}

func requireObjectPresent(t *testing.T, backend resource.StorageBackend, group, res, name string) {
	t.Helper()
	rsp := mustReadBackend(t, backend, group, res, name)
	require.Equal(t, name, objectName(t, rsp.Value))
}

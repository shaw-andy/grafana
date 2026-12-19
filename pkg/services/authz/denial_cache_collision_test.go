package authz

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/apimachinery/validation"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// Names from the reported collision: joining name and folder with an underscore
// makes billing_acme/prod and billing/acme_prod the same denial-cache entry.
const (
	collisionNamespace = "org-12"
	collisionVictim    = "victim"
	deniedDash         = "billing_acme"
	deniedFolder       = "prod"
	allowedDash        = "billing"
	allowedFolder      = "acme_prod"
	moveFolder         = "acme_other"
	dashGroup          = "dashboard.grafana.app"
	dashResource       = "dashboards"
)

func TestDenialCacheDoesNotCollapseDistinctDashboardAndFolder(t *testing.T) {
	for _, name := range []string{deniedDash, deniedFolder, allowedDash, allowedFolder, moveFolder} {
		require.Emptyf(t, validation.IsValidGrafanaName(name), "resource name %q must be one a user can save", name)
	}

	t.Run("get", func(t *testing.T) {
		srv, _, ctx := newCollisionFixture(t)
		requireAllowedRead(t, srv, ctx, allowedDash)
		requireDeniedRead(t, srv, ctx, deniedDash)
		// The denial was for a different name and folder. Reading it again
		// refreshes that cache entry; the granted dashboard stays readable.
		requireAllowedRead(t, srv, ctx, allowedDash)
		requireDeniedRead(t, srv, ctx, deniedDash)
		requireAllowedRead(t, srv, ctx, allowedDash)
	})

	t.Run("update", func(t *testing.T) {
		srv, backend, ctx := newCollisionFixture(t)
		requireAllowedUpdate(t, srv, ctx, backend, allowedDash)
		requireDeniedUpdate(t, srv, ctx, backend, deniedDash)
		requireAllowedUpdate(t, srv, ctx, backend, allowedDash)
		requireDeniedUpdate(t, srv, ctx, backend, deniedDash)
		requireAllowedUpdate(t, srv, ctx, backend, allowedDash)
	})

	t.Run("delete", func(t *testing.T) {
		control, _, controlCtx := newCollisionFixture(t)
		requireAllowedDelete(t, control, controlCtx, allowedDash)

		srv, _, ctx := newCollisionFixture(t)
		requireDeniedDelete(t, srv, ctx, deniedDash)
		requireAllowedDelete(t, srv, ctx, allowedDash)
	})

	t.Run("folder move", func(t *testing.T) {
		control, controlBackend, controlCtx := newCollisionFixture(t)
		requireAllowedMove(t, control, controlCtx, controlBackend, allowedDash, allowedFolder, moveFolder)

		srv, backend, ctx := newCollisionFixture(t)
		// An update denial for the other dashboard must not block moving the
		// granted dashboard out of its own folder.
		requireDeniedUpdate(t, srv, ctx, backend, deniedDash)
		requireAllowedMove(t, srv, ctx, backend, allowedDash, allowedFolder, moveFolder)
	})
}

func newCollisionFixture(t *testing.T) (dashboardServer, *dashboardBackend, context.Context) {
	t.Helper()
	svc := rbac.NewTestService(collisionVictim, victimDashboardPermissions(), []store.Folder{
		{UID: deniedFolder},
		{UID: allowedFolder},
		{UID: moveFolder},
	})
	backend := newDashboardBackend(t)
	srv := newDashboardResourceServer(t, backend, newInProcDashboardAccessClient(t, svc))
	return srv, backend, victimContext()
}

func victimDashboardPermissions() []accesscontrol.Permission {
	var perms []accesscontrol.Permission
	for _, action := range []string{"dashboards:read", "dashboards:write", "dashboards:delete"} {
		perms = append(perms, accesscontrol.Permission{
			Action: action,
			Scope:  "folders:uid:" + allowedFolder,
		})
	}
	// Creating the dashboard in the destination folder is a separate grant.
	// The move is refused only when the source-folder update check is served
	// from the other dashboard's denial.
	perms = append(perms, accesscontrol.Permission{
		Action: "dashboards:create",
		Scope:  "folders:uid:" + moveFolder,
	})
	return perms
}

func victimContext() context.Context {
	// Session users have no access token. The auth hook fills delegated
	// permissions so the in-process client will ask the authorization service
	// instead of answering from the token alone.
	return types.WithAuthInfo(context.Background(), &identity.StaticRequester{
		Type:      types.TypeUser,
		UserUID:   collisionVictim,
		Namespace: collisionNamespace,
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	})
}

func newInProcDashboardAccessClient(t *testing.T, svc *rbac.Service) types.AccessClient {
	t.Helper()
	channel := &inprocgrpc.Channel{}
	authenticate := func(ctx context.Context) (context.Context, error) {
		ctx = types.WithAuthInfo(ctx, authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				Namespace:   "*",
				Permissions: []string{userPermissionsDelegatedGrant},
			},
		}))
		return ctx, nil
	}
	authInterceptor := grpcAuth.UnaryServerInterceptor(authenticate)
	channel.WithServerUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return authInterceptor(inProcessContextWithClientSpan(ctx), req, info, handler)
	})
	authzv1.RegisterAuthzServiceServer(channel, svc)

	client := authzlib.NewClient(channel,
		authzlib.WithCacheClientOption(&NoopCache{}),
		authzlib.WithTracerClientOption(tracing.NewNoopTracerService()),
	)
	return resource.NewAuthzLimitedClient(client, resource.AuthzOptions{})
}

type dashboardServer interface {
	Read(context.Context, *resourcepb.ReadRequest) (*resourcepb.ReadResponse, error)
	Update(context.Context, *resourcepb.UpdateRequest) (*resourcepb.UpdateResponse, error)
	Delete(context.Context, *resourcepb.DeleteRequest) (*resourcepb.DeleteResponse, error)
	Stop(context.Context) error
}

func newDashboardResourceServer(t *testing.T, backend resource.StorageBackend, access types.AccessClient) dashboardServer {
	t.Helper()
	srv, err := resource.NewResourceServer(resource.ResourceServerOptions{
		Backend:      backend,
		AccessClient: access,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = srv.Stop(stopCtx)
	})
	return srv
}

type storedDashboard struct {
	folder string
	value  []byte
	rv     int64
}

type dashboardBackend struct {
	resource.UnimplementedStorageBackend
	mu     sync.Mutex
	objs   map[string]*storedDashboard
	events chan *resource.WrittenEvent
}

func newDashboardBackend(t *testing.T) *dashboardBackend {
	t.Helper()
	events := make(chan *resource.WrittenEvent)
	t.Cleanup(func() { close(events) })
	b := &dashboardBackend{objs: map[string]*storedDashboard{}, events: events}
	b.put(deniedDash, deniedFolder, dashboardJSON(deniedDash, deniedFolder))
	b.put(allowedDash, allowedFolder, dashboardJSON(allowedDash, allowedFolder))
	return b
}

func (b *dashboardBackend) put(name, folder string, value []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.objs[name] = &storedDashboard{folder: folder, value: append([]byte(nil), value...), rv: 1}
}

func (b *dashboardBackend) get(name string) (storedDashboard, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	obj, ok := b.objs[name]
	if !ok {
		return storedDashboard{}, false
	}
	return storedDashboard{folder: obj.folder, value: append([]byte(nil), obj.value...), rv: obj.rv}, true
}

func (b *dashboardBackend) ReadResource(_ context.Context, req *resourcepb.ReadRequest) *resource.BackendReadResponse {
	obj, ok := b.get(req.GetKey().GetName())
	if !ok {
		return &resource.BackendReadResponse{
			Key: req.GetKey(),
			Error: &resourcepb.ErrorResult{
				Code:    http.StatusNotFound,
				Message: "not found",
			},
		}
	}
	return &resource.BackendReadResponse{
		Key:             req.GetKey(),
		Folder:          obj.folder,
		Value:           obj.value,
		ResourceVersion: obj.rv,
	}
}

func (b *dashboardBackend) WriteEvent(_ context.Context, event resource.WriteEvent) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	obj := b.objs[event.Key.GetName()]
	if obj == nil {
		obj = &storedDashboard{}
		b.objs[event.Key.GetName()] = obj
	}
	obj.value = append([]byte(nil), event.Value...)
	if event.Object != nil && event.Object.GetFolder() != "" {
		obj.folder = event.Object.GetFolder()
	}
	obj.rv++
	return obj.rv, nil
}

func (b *dashboardBackend) WatchWriteEvents(context.Context) (<-chan *resource.WrittenEvent, error) {
	return b.events, nil
}

func dashboardJSON(name, folder string) []byte {
	return []byte(`{"apiVersion":"` + dashGroup + `/v1","kind":"Dashboard","metadata":{"name":"` + name + `","namespace":"` + collisionNamespace + `","annotations":{"` + utils.AnnoKeyFolder + `":"` + folder + `"}}}`)
}

func dashKey(name string) *resourcepb.ResourceKey {
	return &resourcepb.ResourceKey{
		Group:     dashGroup,
		Resource:  dashResource,
		Namespace: collisionNamespace,
		Name:      name,
	}
}

func requireAllowedRead(t *testing.T, srv dashboardServer, ctx context.Context, name string) {
	t.Helper()
	rsp, err := srv.Read(ctx, &resourcepb.ReadRequest{Key: dashKey(name)})
	require.NoError(t, err)
	require.Nilf(t, rsp.GetError(), "read %s: %v", name, rsp.GetError())
	require.NotEmpty(t, rsp.GetValue())
}

func requireDeniedRead(t *testing.T, srv dashboardServer, ctx context.Context, name string) {
	t.Helper()
	rsp, err := srv.Read(ctx, &resourcepb.ReadRequest{Key: dashKey(name)})
	require.NoError(t, err)
	require.NotNil(t, rsp.GetError())
	require.Equal(t, int32(http.StatusForbidden), rsp.GetError().GetCode(), rsp.GetError().GetMessage())
}

func requireAllowedUpdate(t *testing.T, srv dashboardServer, ctx context.Context, backend *dashboardBackend, name string) {
	t.Helper()
	obj, ok := backend.get(name)
	require.True(t, ok)
	rsp, err := srv.Update(ctx, &resourcepb.UpdateRequest{
		Key:             dashKey(name),
		ResourceVersion: obj.rv,
		Value:           obj.value,
	})
	require.NoError(t, err)
	require.Nilf(t, rsp.GetError(), "update %s: %v", name, rsp.GetError())
}

func requireDeniedUpdate(t *testing.T, srv dashboardServer, ctx context.Context, backend *dashboardBackend, name string) {
	t.Helper()
	obj, ok := backend.get(name)
	require.True(t, ok)
	rsp, err := srv.Update(ctx, &resourcepb.UpdateRequest{
		Key:             dashKey(name),
		ResourceVersion: obj.rv,
		Value:           obj.value,
	})
	require.NoError(t, err)
	require.NotNil(t, rsp.GetError())
	require.Equal(t, int32(http.StatusForbidden), rsp.GetError().GetCode(), rsp.GetError().GetMessage())
}

func requireAllowedMove(t *testing.T, srv dashboardServer, ctx context.Context, backend *dashboardBackend, name, from, to string) {
	t.Helper()
	obj, ok := backend.get(name)
	require.True(t, ok)
	require.Equal(t, from, obj.folder)
	rsp, err := srv.Update(ctx, &resourcepb.UpdateRequest{
		Key:             dashKey(name),
		ResourceVersion: obj.rv,
		Value:           dashboardJSON(name, to),
	})
	require.NoError(t, err)
	require.Nilf(t, rsp.GetError(), "move %s from %s to %s: %v", name, from, to, rsp.GetError())
}

func requireAllowedDelete(t *testing.T, srv dashboardServer, ctx context.Context, name string) {
	t.Helper()
	rsp, err := srv.Delete(ctx, &resourcepb.DeleteRequest{Key: dashKey(name)})
	require.NoError(t, err)
	require.Nilf(t, rsp.GetError(), "delete %s: %v", name, rsp.GetError())
}

func requireDeniedDelete(t *testing.T, srv dashboardServer, ctx context.Context, name string) {
	t.Helper()
	rsp, err := srv.Delete(ctx, &resourcepb.DeleteRequest{Key: dashKey(name)})
	require.NoError(t, err)
	require.NotNil(t, rsp.GetError())
	require.Equal(t, int32(http.StatusForbidden), rsp.GetError().GetCode(), rsp.GetError().GetMessage())
}

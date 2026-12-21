package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	rbacstore "github.com/grafana/grafana/pkg/services/authz/rbac/store"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql/dualwrite"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

const (
	libraryPanelGroup    = "dashboard.grafana.app"
	libraryPanelResource = "librarypanels"
	libraryPanelVersion  = "v0alpha1"
	authzNamespace       = "default"

	generalFolder = accesscontrol.GeneralFolderUID
	privateFolder = "private"

	generalPanelName = "general-panel"
	privatePanelName = "private-panel"
	generalDashName  = "general-dash"
	privateDashName  = "private-dash"

	// Markers carried in the stored documents. They are not credentials.
	generalPanelQuery = "folder-general-panel-query"
	privatePanelQuery = "folder-private-panel-query"
	generalDashQuery  = "folder-general-dashboard-query"
	privateDashQuery  = "folder-private-dashboard-query"
)

// TestSignedInUserCannotReadLibraryPanelsOutsideGrantedFolders exercises the
// dashboard API read path for library panels stored in unified storage.
//
// A signed-in viewer is granted library.panels:read only on the general folder,
// which is the built-in reader role. The same user can read a panel in that
// folder. A panel stored in another folder, including the query saved on it,
// must not be returned by get, list, or watch. The same client still enforces
// that split for dashboards, which are already in the unified storage
// authorization allowlist.
func TestSignedInUserCannotReadLibraryPanelsOutsideGrantedFolders(t *testing.T) {
	user := signedInViewer(t)
	ctx := identity.WithRequester(context.Background(), user)
	srv := newLibraryPanelResourceServer(t, user)

	t.Run("get", func(t *testing.T) {
		general, err := readThroughDashboardAPI(t, ctx, srv, libraryPanelResource, generalPanelName)
		require.NoError(t, err)
		require.Contains(t, string(general), generalPanelQuery)

		private, err := readThroughDashboardAPI(t, ctx, srv, libraryPanelResource, privatePanelName)
		require.Error(t, err)
		require.NotContains(t, string(private), privatePanelQuery)
	})

	t.Run("list", func(t *testing.T) {
		body := listThroughDashboardAPI(t, ctx, srv, libraryPanelResource)
		require.Contains(t, string(body), generalPanelQuery)
		require.NotContains(t, string(body), privatePanelQuery)
	})

	t.Run("watch", func(t *testing.T) {
		body := watchThroughDashboardAPI(t, ctx, srv, libraryPanelResource)
		require.Contains(t, string(body), generalPanelQuery)
		require.NotContains(t, string(body), privatePanelQuery)
	})

	t.Run("dashboards stay folder scoped", func(t *testing.T) {
		general, err := readThroughDashboardAPI(t, ctx, srv, "dashboards", generalDashName)
		require.NoError(t, err)
		require.Contains(t, string(general), generalDashQuery)

		private, err := readThroughDashboardAPI(t, ctx, srv, "dashboards", privateDashName)
		require.Error(t, err)
		require.NotContains(t, string(private), privateDashQuery)
	})
}

// TestStandaloneLibraryPanelStorageDoesNotReturnUnreadablePanels covers the
// standalone dashboard API, which always reads library panels from unified
// storage through libraryPanelAccessStorage.
func TestStandaloneLibraryPanelStorageDoesNotReturnUnreadablePanels(t *testing.T) {
	user := signedInViewer(t)
	ctx := identity.WithRequester(context.Background(), user)
	srv := newLibraryPanelResourceServer(t, user)
	store := newLibraryPanelAccessStorage(
		&resourceREST{server: srv},
		(&DashboardsAPIBuilder{accessClient: srv.accessClient()}).authorizeLibraryPanel,
		(&DashboardsAPIBuilder{accessClient: srv.accessClient()}).authorizeLibraryPanelUpdate,
		func(context.Context, string, string) error { return nil },
		func(context.Context, runtime.Object) error { return nil },
	)

	t.Run("get", func(t *testing.T) {
		obj, err := store.Get(ctx, generalPanelName, &metav1.GetOptions{})
		require.NoError(t, err)
		require.Contains(t, objectBytes(obj), generalPanelQuery)

		obj, err = store.Get(ctx, privatePanelName, &metav1.GetOptions{})
		require.Error(t, err)
		require.NotContains(t, objectBytes(obj), privatePanelQuery)
	})

	t.Run("list", func(t *testing.T) {
		list, err := store.List(ctx, &internalversion.ListOptions{})
		require.NoError(t, err)
		listed := objectBytes(list)
		require.Contains(t, listed, generalPanelQuery)
		require.NotContains(t, listed, privatePanelQuery)
	})

	t.Run("watch", func(t *testing.T) {
		watcher, err := store.Watch(ctx, &internalversion.ListOptions{})
		require.NoError(t, err)
		t.Cleanup(watcher.Stop)
		watched := readWatchBodies(t, watcher)
		require.Contains(t, watched, generalPanelQuery)
		require.NotContains(t, watched, privatePanelQuery)
	})
}

// TestUnifiedStorageModeLibraryPanelReadsDoNotBypassFolderPermissions covers an
// embedded server once library panels are switched to unified storage. Mode 4
// and mode 5 both read the unified store. Mode 0 keeps the legacy store, which
// already refuses the panel.
func TestUnifiedStorageModeLibraryPanelReadsDoNotBypassFolderPermissions(t *testing.T) {
	user := signedInViewer(t)
	ctx := identity.WithRequester(context.Background(), user)
	srv := newLibraryPanelResourceServer(t, user)
	gr := schema.GroupResource{Group: libraryPanelGroup, Resource: libraryPanelResource}

	unified := &routingPanelStore{get: func(ctx context.Context, name string) (runtime.Object, error) {
		return (&resourceREST{server: srv}).Get(ctx, name, &metav1.GetOptions{})
	}}
	legacy := &routingPanelStore{get: func(context.Context, string) (runtime.Object, error) {
		return nil, authorizerDenied()
	}}

	for _, mode := range []grafanarest.DualWriterMode{grafanarest.Mode4, grafanarest.Mode5} {
		t.Run("mode "+strconv.Itoa(int(mode)), func(t *testing.T) {
			store := newModeStorage(t, gr, mode, legacy, unified)
			obj, err := store.Get(ctx, generalPanelName, &metav1.GetOptions{})
			require.NoError(t, err)
			require.Contains(t, objectBytes(obj), generalPanelQuery)

			obj, err = store.Get(ctx, privatePanelName, &metav1.GetOptions{})
			require.Error(t, err)
			require.NotContains(t, objectBytes(obj), privatePanelQuery)
		})
	}

	t.Run("mode 0 stays on the legacy permission check", func(t *testing.T) {
		store := newModeStorage(t, gr, grafanarest.Mode0, legacy, unified)
		obj, err := store.Get(ctx, privatePanelName, &metav1.GetOptions{})
		require.Error(t, err)
		require.NotContains(t, objectBytes(obj), privatePanelQuery)
	})
}

func signedInViewer(t *testing.T) *authn.Identity {
	t.Helper()
	user := &authn.Identity{
		ID:        "1",
		UID:       "viewer-1",
		Type:      types.TypeUser,
		OrgID:     1,
		Login:     "viewer",
		Namespace: authzNamespace,
		OrgRoles:  map[int64]org.RoleType{1: org.RoleViewer},
	}
	// Session logins have no access token. The authn hook copies the service
	// delegated permissions onto the user so the API authorizer can allow the
	// call and leave object checks to storage.
	require.NoError(t, sync.AccessClaimsHook(context.Background(), user, nil))
	require.NotEmpty(t, user.GetTokenDelegatedPermissions())
	return user
}

func viewerPermissions() []accesscontrol.Permission {
	general := accesscontrol.NewScopeProvider("folders").GetResourceScopeUID(generalFolder)
	return []accesscontrol.Permission{
		{Action: "library.panels:read", Scope: general, Kind: "folders", Attribute: "uid", Identifier: generalFolder},
		{Action: "dashboards:read", Scope: general, Kind: "folders", Attribute: "uid", Identifier: generalFolder},
	}
}

type libraryPanelServer struct {
	resourceServer
	client types.AccessClient
}

type resourceServer interface {
	Read(context.Context, *resourcepb.ReadRequest) (*resourcepb.ReadResponse, error)
	List(context.Context, *resourcepb.ListRequest) (*resourcepb.ListResponse, error)
	Watch(*resourcepb.WatchRequest, resourcepb.ResourceStore_WatchServer) error
	Init(context.Context) error
	Stop(context.Context) error
}

func (s libraryPanelServer) accessClient() types.AccessClient { return s.client }

func newLibraryPanelResourceServer(t *testing.T, user *authn.Identity) libraryPanelServer {
	t.Helper()
	svc := rbac.NewTestService(user.GetIdentifier(), viewerPermissions(), []rbacstore.Folder{
		{UID: generalFolder},
		{UID: privateFolder},
	})
	// Same stack the unified storage SQL server installs: the RBAC access
	// client wrapped by the limited client, with the allowlist gate enabled
	// (authz exemption stays off, which is the default).
	inner := newInProcRBACClient(t, svc)
	limited := resource.NewAuthzLimitedClient(inner, resource.AuthzOptions{Registry: prometheus.NewRegistry()})

	srv, err := resource.NewUninitializedResourceServer(resource.ResourceServerOptions{
		Backend:      newPanelBackend(),
		AccessClient: limited,
	})
	require.NoError(t, err)
	require.NoError(t, srv.Init(context.Background()))
	t.Cleanup(func() {
		_ = srv.Stop(context.Background())
	})
	return libraryPanelServer{resourceServer: srv, client: limited}
}

func newInProcRBACClient(t *testing.T, svc *rbac.Service) types.AccessClient {
	t.Helper()
	channel := &inprocgrpc.Channel{}
	authenticate := func(ctx context.Context) (context.Context, error) {
		// The in-process authz server authorizes the namespace with its own
		// service identity. The user being checked is the request subject.
		ctx = types.WithAuthInfo(ctx, authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				Namespace:   "*",
				Permissions: []string{"authz.grafana.app/userpermissions:get"},
			},
		}))
		return ctx, nil
	}
	authInterceptor := grpcAuth.UnaryServerInterceptor(authenticate)
	channel.WithServerUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return authInterceptor(ctx, req, info, handler)
	})
	channel.WithServerStreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		wrapped := &contextStream{ServerStream: stream, ctx: stream.Context()}
		return grpcAuth.StreamServerInterceptor(authenticate)(srv, wrapped, info, handler)
	})
	authzv1.RegisterAuthzServiceServer(channel, svc)
	return authzlib.NewClient(channel, authzlib.WithTracerClientOption(trace.NewNoopTracerProvider().Tracer("test")))
}

type contextStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *contextStream) Context() context.Context { return s.ctx }

func readThroughDashboardAPI(t *testing.T, ctx context.Context, srv libraryPanelServer, resourceName, name string) ([]byte, error) {
	t.Helper()
	if !dashboardAPIAllows(t, ctx, "get", resourceName, name) {
		return nil, authorizerDenied()
	}
	rsp, err := srv.Read(ctx, &resourcepb.ReadRequest{Key: panelKey(resourceName, name)})
	require.NoError(t, err)
	if rsp.GetError() != nil && rsp.GetError().GetCode() != http.StatusOK {
		return rsp.GetValue(), authorizerDenied()
	}
	return rsp.GetValue(), nil
}

func listThroughDashboardAPI(t *testing.T, ctx context.Context, srv libraryPanelServer, resourceName string) []byte {
	t.Helper()
	if !dashboardAPIAllows(t, ctx, "list", resourceName, "") {
		return nil
	}
	rsp, err := srv.List(ctx, &resourcepb.ListRequest{
		Source: resourcepb.ListRequest_STORE,
		Options: &resourcepb.ListOptions{
			Key: panelKey(resourceName, ""),
		},
	})
	require.NoError(t, err)
	require.Nil(t, rsp.GetError())
	var body []byte
	for _, item := range rsp.GetItems() {
		body = append(body, item.GetValue()...)
	}
	return body
}

func watchThroughDashboardAPI(t *testing.T, ctx context.Context, srv libraryPanelServer, resourceName string) []byte {
	t.Helper()
	if !dashboardAPIAllows(t, ctx, "watch", resourceName, "") {
		return nil
	}
	watchCtx, cancel := context.WithCancel(ctx)
	stream := &recordingWatch{ctx: watchCtx, cancel: cancel}
	done := make(chan error, 1)
	go func() {
		done <- srv.Watch(&resourcepb.WatchRequest{
			Options:             &resourcepb.ListOptions{Key: panelKey(resourceName, "")},
			SendInitialEvents:   true,
			AllowWatchBookmarks: true,
		}, stream)
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("watch did not finish the initial events")
	}
	var body []byte
	for _, ev := range stream.events {
		if ev.GetResource() != nil {
			body = append(body, ev.GetResource().GetValue()...)
		}
	}
	return body
}

func dashboardAPIAllows(t *testing.T, ctx context.Context, verb, resourceName, name string) bool {
	t.Helper()
	ga := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	ga.Register(
		schema.GroupVersion{Group: libraryPanelGroup, Version: libraryPanelVersion},
		(&DashboardsAPIBuilder{}).GetAuthorizer(),
	)
	decision, _, err := ga.Authorize(ctx, attributesFor(t, verb, resourceName, name))
	require.NoError(t, err)
	return decision == authorizer.DecisionAllow
}

func attributesFor(t *testing.T, verb, resourceName, name string) authorizer.Attributes {
	t.Helper()
	path := "/apis/" + libraryPanelGroup + "/" + libraryPanelVersion + "/namespaces/" + authzNamespace + "/" + resourceName
	if name != "" {
		path += "/" + name
	}
	method := http.MethodGet
	factory := &request.RequestInfoFactory{
		APIPrefixes:          sets.NewString("apis"),
		GrouplessAPIPrefixes: sets.NewString(),
	}
	if verb == "watch" {
		path += "?watch=true"
	}
	req, err := http.NewRequest(method, path, nil)
	require.NoError(t, err)
	info, err := factory.NewRequestInfo(req)
	require.NoError(t, err)
	require.Equal(t, verb, info.Verb)
	return authorizer.AttributesRecord{
		User:            &identity.StaticRequester{},
		Verb:            info.Verb,
		Namespace:       info.Namespace,
		APIGroup:        info.APIGroup,
		APIVersion:      info.APIVersion,
		Resource:        info.Resource,
		Name:            info.Name,
		ResourceRequest: info.IsResourceRequest,
		Path:            path,
	}
}

func panelKey(resourceName, name string) *resourcepb.ResourceKey {
	return &resourcepb.ResourceKey{
		Namespace: authzNamespace,
		Group:     libraryPanelGroup,
		Resource:  resourceName,
		Name:      name,
	}
}

func authorizerDenied() error {
	return errDenied{}
}

type errDenied struct{}

func (errDenied) Error() string { return "denied" }

type storedPanel struct {
	name     string
	folder   string
	resource string
	body     []byte
}

func newPanelBackend() *panelBackend {
	panels := []storedPanel{
		{name: generalPanelName, folder: generalFolder, resource: libraryPanelResource, body: panelDocument(generalPanelName, generalFolder, generalPanelQuery)},
		{name: privatePanelName, folder: privateFolder, resource: libraryPanelResource, body: panelDocument(privatePanelName, privateFolder, privatePanelQuery)},
		{name: generalDashName, folder: generalFolder, resource: "dashboards", body: panelDocument(generalDashName, generalFolder, generalDashQuery)},
		{name: privateDashName, folder: privateFolder, resource: "dashboards", body: panelDocument(privateDashName, privateFolder, privateDashQuery)},
	}
	return &panelBackend{panels: panels}
}

func panelDocument(name, folder, query string) []byte {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": libraryPanelGroup + "/" + libraryPanelVersion,
		"kind":       "LibraryPanel",
		"metadata": map[string]any{
			"name":      name,
			"namespace": authzNamespace,
			"annotations": map[string]any{
				utils.AnnoKeyFolder: folder,
			},
		},
		"spec": map[string]any{
			"targets": []any{map[string]any{"expr": query}},
		},
	}}
	raw, err := obj.MarshalJSON()
	if err != nil {
		panic(err)
	}
	return raw
}

type panelBackend struct {
	resource.UnimplementedStorageBackend
	panels []storedPanel
}

func (b *panelBackend) ReadResource(_ context.Context, req *resourcepb.ReadRequest) *resource.BackendReadResponse {
	for _, panel := range b.panels {
		if panel.resource == req.GetKey().GetResource() && panel.name == req.GetKey().GetName() {
			return &resource.BackendReadResponse{
				Key:             req.GetKey(),
				Folder:          panel.folder,
				ResourceVersion: 1,
				Value:           panel.body,
			}
		}
	}
	return &resource.BackendReadResponse{
		Key:   req.GetKey(),
		Error: &resourcepb.ErrorResult{Code: http.StatusNotFound, Message: "not found"},
	}
}

func (b *panelBackend) ListIterator(_ context.Context, req *resourcepb.ListRequest, cb func(resource.ListIterator) error) (int64, error) {
	var matched []storedPanel
	for _, panel := range b.panels {
		if panel.resource == req.GetOptions().GetKey().GetResource() {
			matched = append(matched, panel)
		}
	}
	if err := cb(&panelIterator{panels: matched, idx: -1}); err != nil {
		return 0, err
	}
	return 1, nil
}

func (b *panelBackend) WatchWriteEvents(ctx context.Context) (<-chan *resource.WrittenEvent, error) {
	ch := make(chan *resource.WrittenEvent)
	go func() {
		<-ctx.Done()
		close(ch)
	}()
	return ch, nil
}

type panelIterator struct {
	panels []storedPanel
	idx    int
}

func (it *panelIterator) Next() bool {
	it.idx++
	return it.idx < len(it.panels)
}
func (it *panelIterator) Error() error { return nil }
func (it *panelIterator) ContinueToken() string {
	if it.idx < 0 || it.idx >= len(it.panels) {
		return ""
	}
	return it.panels[it.idx].name
}
func (it *panelIterator) ResourceVersion() int64 { return int64(it.idx + 1) }
func (it *panelIterator) Namespace() string      { return authzNamespace }
func (it *panelIterator) Name() string           { return it.panels[it.idx].name }
func (it *panelIterator) Folder() string         { return it.panels[it.idx].folder }
func (it *panelIterator) Value() []byte          { return it.panels[it.idx].body }

type recordingWatch struct {
	ctx    context.Context
	cancel context.CancelFunc
	events []*resourcepb.WatchEvent
}

func (w *recordingWatch) Send(ev *resourcepb.WatchEvent) error {
	w.events = append(w.events, ev)
	if ev.GetType() == resourcepb.WatchEvent_BOOKMARK {
		w.cancel()
	}
	return nil
}
func (w *recordingWatch) Context() context.Context     { return w.ctx }
func (w *recordingWatch) SetHeader(metadata.MD) error  { return nil }
func (w *recordingWatch) SendHeader(metadata.MD) error { return nil }
func (w *recordingWatch) SetTrailer(metadata.MD)       {}
func (w *recordingWatch) SendMsg(any) error            { return nil }
func (w *recordingWatch) RecvMsg(any) error            { return nil }

type resourceREST struct {
	rest.StandardStorage
	server libraryPanelServer
}

func (s *resourceREST) Get(ctx context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	body, err := readStored(ctx, s.server, libraryPanelResource, name)
	if err != nil {
		return nil, err
	}
	return unstructuredFrom(body)
}

func (s *resourceREST) List(ctx context.Context, _ *internalversion.ListOptions) (runtime.Object, error) {
	items, err := listStored(ctx, s.server, libraryPanelResource)
	if err != nil {
		return nil, err
	}
	list := &unstructured.UnstructuredList{}
	for _, item := range items {
		obj, err := unstructuredFrom(item)
		if err != nil {
			return nil, err
		}
		list.Items = append(list.Items, *obj)
	}
	return list, nil
}

func (s *resourceREST) Watch(ctx context.Context, _ *internalversion.ListOptions) (watch.Interface, error) {
	body, err := watchStored(ctx, s.server, libraryPanelResource)
	if err != nil {
		return nil, err
	}
	ch := make(chan watch.Event, 8)
	for _, raw := range body {
		obj, err := unstructuredFrom(raw)
		if err != nil {
			close(ch)
			return nil, err
		}
		ch <- watch.Event{Type: watch.Added, Object: obj}
	}
	ch <- watch.Event{Type: watch.Bookmark, Object: &unstructured.Unstructured{}}
	close(ch)
	return watch.NewProxyWatcher(ch), nil
}

func readStored(ctx context.Context, srv libraryPanelServer, resourceName, name string) ([]byte, error) {
	rsp, err := srv.Read(ctx, &resourcepb.ReadRequest{Key: panelKey(resourceName, name)})
	if err != nil {
		return nil, err
	}
	if rsp.GetError() != nil && rsp.GetError().GetCode() != http.StatusOK {
		return nil, authorizerDenied()
	}
	return rsp.GetValue(), nil
}

func listStored(ctx context.Context, srv libraryPanelServer, resourceName string) ([][]byte, error) {
	rsp, err := srv.List(ctx, &resourcepb.ListRequest{
		Source:  resourcepb.ListRequest_STORE,
		Options: &resourcepb.ListOptions{Key: panelKey(resourceName, "")},
	})
	if err != nil {
		return nil, err
	}
	if rsp.GetError() != nil {
		return nil, authorizerDenied()
	}
	items := make([][]byte, 0, len(rsp.GetItems()))
	for _, item := range rsp.GetItems() {
		items = append(items, item.GetValue())
	}
	return items, nil
}

func watchStored(ctx context.Context, srv libraryPanelServer, resourceName string) ([][]byte, error) {
	watchCtx, cancel := context.WithCancel(ctx)
	stream := &recordingWatch{ctx: watchCtx, cancel: cancel}
	done := make(chan error, 1)
	go func() {
		done <- srv.Watch(&resourcepb.WatchRequest{
			Options:             &resourcepb.ListOptions{Key: panelKey(resourceName, "")},
			SendInitialEvents:   true,
			AllowWatchBookmarks: true,
		}, stream)
	}()
	select {
	case err := <-done:
		if err != nil {
			return nil, err
		}
	case <-time.After(5 * time.Second):
		cancel()
		return nil, errDenied{}
	}
	items := make([][]byte, 0, len(stream.events))
	for _, ev := range stream.events {
		if ev.GetResource() != nil && len(ev.GetResource().GetValue()) > 0 {
			items = append(items, ev.GetResource().GetValue())
		}
	}
	return items, nil
}

func unstructuredFrom(body []byte) (*unstructured.Unstructured, error) {
	obj := &unstructured.Unstructured{}
	if err := obj.UnmarshalJSON(body); err != nil {
		return nil, err
	}
	return obj, nil
}

func objectBytes(obj runtime.Object) string {
	if obj == nil {
		return ""
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return ""
	}
	return string(raw)
}

type routingPanelStore struct {
	grafanarest.Storage
	get func(context.Context, string) (runtime.Object, error)
}

func (s *routingPanelStore) Get(ctx context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	return s.get(ctx, name)
}

func newModeStorage(t *testing.T, gr schema.GroupResource, mode grafanarest.DualWriterMode, legacy, unified grafanarest.Storage) grafanarest.Storage {
	t.Helper()
	cfg := dualwrite.NewFakeConfig()
	cfg.UnifiedStorage = map[string]setting.UnifiedStorageConfig{
		gr.String(): {DualWriterMode: mode},
	}
	store, err := dualwrite.ProvideServiceForTests(cfg).NewStorage(gr, legacy, unified)
	require.NoError(t, err)
	return store
}

func readWatchBodies(t *testing.T, watcher watch.Interface) string {
	t.Helper()
	var body bytes.Buffer
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev, ok := <-watcher.ResultChan():
			if !ok {
				return body.String()
			}
			body.WriteString(objectBytes(ev.Object))
			if ev.Type == watch.Bookmark {
				return body.String()
			}
		case <-timer.C:
			return body.String()
		}
	}
}

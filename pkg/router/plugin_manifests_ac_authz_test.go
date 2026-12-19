package router

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	authnlib "github.com/grafana/authlib/authn"
	"github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"k8s.io/kube-openapi/pkg/spec3"

	"github.com/grafana/grafana-app-sdk/app"
	pluginv3 "github.com/grafana/grafana-app-sdk/plugin/genproto/grafana/plugin/v3"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/definition"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginaccesscontrol"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

const (
	tenantPluginID = "tenant-app"
	otherPluginID  = "other-app"
	tenantGroup    = "tenant.ext.grafana.app"
	otherGroup     = "other.ext.grafana.app"

	// Placeholders select a requester in this test. They are not credentials.
	grantTenantPlaceholder = "placeholder-grant-tenant-app"
	grantOtherPlaceholder  = "placeholder-grant-other-app"
)

// TestCloudPluginRoutesDenyCallersWithoutPluginAppAccess exercises the handler
// the cloud router installs after it polls plugins_url. A caller the token
// authenticator accepts must still be refused unless that caller holds
// plugins.app:access for the plugin the request actually reaches.
func TestCloudPluginRoutesDenyCallersWithoutPluginAppAccess(t *testing.T) {
	tenantRoutes := &recordingRouteServer{}
	otherRoutes := &recordingRouteServer{}
	tenantHost := servePluginBackend(t, tenantRoutes)
	otherHost := servePluginBackend(t, otherRoutes)

	storage := &recordingResourceClient{}
	manifests := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewEncoder(w).Encode(pluginDeployments(tenantHost, otherHost)))
	}))
	t.Cleanup(manifests.Close)

	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewEncoder(w).Encode(signingKeys(t)))
	}))
	t.Cleanup(keys.Close)

	cfg := setting.NewCfg()
	cfg.ExtJWTAuth.JWKSUrl = keys.URL
	cfg.ExtJWTAuth.Audiences = []string{testAudience}
	realAuth, err := authn.NewGrafanaTokenAuthenticator(cfg)
	require.NoError(t, err)
	authenticator := &selectiveTokenAuthenticator{
		real:          realAuth,
		grantedTenant: requesterWithPluginGrant(tenantPluginID),
		grantedOther:  requesterWithPluginGrant(otherPluginID),
	}

	target, err := newPluginManifestsTarget(manifests.URL, nil, manifests.Client(), PluginDependencies{Unified: storage}, authenticator)
	require.NoError(t, err)
	t.Cleanup(target.closeConnections)
	target.poll(t.Context(), make(chan struct{}, 1))
	require.Len(t, target.Backends(), 2)

	handlers := map[string]http.Handler{}
	for _, backend := range target.Backends() {
		handler, err := backend.Load(t.Context())
		require.NoError(t, err)
		t.Cleanup(handler.(*authenticatingWrapper).Handler.(interface{ Destroy() }).Destroy)
		id := pluginIDFromDeploymentKey(backend.Key())
		handlers[id] = handler
	}
	require.Contains(t, handlers, tenantPluginID)
	require.Contains(t, handlers, otherPluginID)

	userToken := signAccessToken(t, tokenClaims(types.TypeUser, "user:7", "user-7", []string{"dashboards:read"}))
	serviceAccountToken := signAccessToken(t, tokenClaims(types.TypeServiceAccount, "service-account:9", "sa-9", []string{"dashboards:read"}))
	accessPolicyToken := signAccessToken(t, authnlib.Claims[authnlib.AccessTokenClaims]{
		Claims: jwt.Claims{
			Subject:  "access-policy:policy-1",
			Audience: jwt.Audience{testAudience},
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Rest: authnlib.AccessTokenClaims{
			Namespace:   "default",
			Permissions: []string{"dashboards:read"},
		},
	})

	tenantReport := "/apis/" + tenantGroup + "/v1alpha1/report"
	tenantRecord := "/apis/" + tenantGroup + "/v1alpha1/records/example"
	tenantReload := "/apis/" + tenantGroup + "/v1alpha1/records/example/reload"
	tenantVault := "/apis/" + tenantGroup + "/v1alpha1/vaults/example"
	otherReport := "/apis/" + otherGroup + "/v1alpha1/report"
	otherRecord := "/apis/" + otherGroup + "/v1alpha1/records/example"

	do := func(handler http.Handler, token, path string) *httptest.ResponseRecorder {
		t.Helper()
		storage.snapshot()
		tenantRoutes.reset()
		otherRoutes.reset()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Access-Token", "Bearer "+token)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}

	assertRefused := func(t *testing.T, res *httptest.ResponseRecorder) {
		t.Helper()
		require.GreaterOrEqual(t, res.Code, 400, res.Body.String())
		require.NotContains(t, res.Body.String(), "route-reached")
		require.NotContains(t, res.Body.String(), "record-body")
		require.NotContains(t, res.Body.String(), "vault-body")
		require.Empty(t, tenantRoutes.calls(), "plugin route was invoked for a caller without this plugin's app access")
		require.Empty(t, otherRoutes.calls(), "plugin route was invoked for a caller without this plugin's app access")
		require.Empty(t, storage.readsSinceSnapshot(), "storage was read before the request was refused")
	}

	for _, tc := range []struct {
		name    string
		token   string
		handler http.Handler
		path    string
	}{
		{"user token custom route", userToken, handlers[tenantPluginID], tenantReport},
		{"user token cluster read", userToken, handlers[tenantPluginID], tenantRecord},
		{"user token kind route", userToken, handlers[tenantPluginID], tenantReload},
		{"service account token custom route", serviceAccountToken, handlers[tenantPluginID], tenantReport},
		{"service account token cluster read", serviceAccountToken, handlers[tenantPluginID], tenantRecord},
		{"access policy token custom route", accessPolicyToken, handlers[tenantPluginID], tenantReport},
		{"access policy token cluster read", accessPolicyToken, handlers[tenantPluginID], tenantVault},
		{"grant for another plugin does not open this route", grantOtherPlaceholder, handlers[tenantPluginID], tenantReport},
		{"grant for another plugin does not open this object", grantOtherPlaceholder, handlers[tenantPluginID], tenantRecord},
		{"grant for another plugin does not open this kind route", grantOtherPlaceholder, handlers[tenantPluginID], tenantReload},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertRefused(t, do(tc.handler, tc.token, tc.path))
		})
	}

	t.Run("grant for this plugin allows its route and not the other plugin", func(t *testing.T) {
		res := do(handlers[tenantPluginID], grantTenantPlaceholder, tenantReport)
		require.Less(t, res.Code, 300, res.Body.String())
		require.Contains(t, res.Body.String(), "tenant-route-reached")
		require.Equal(t, []recordedRoute{{group: tenantGroup, path: "report"}}, tenantRoutes.calls())
		require.Empty(t, otherRoutes.calls())
		require.Empty(t, storage.readsSinceSnapshot())

		res = do(handlers[tenantPluginID], grantTenantPlaceholder, tenantRecord)
		require.Less(t, res.Code, 300, res.Body.String())
		require.Contains(t, res.Body.String(), tenantGroup+"/records")
		require.Empty(t, tenantRoutes.calls())
		require.Empty(t, otherRoutes.calls())
		reads := storage.readsSinceSnapshot()
		require.NotEmpty(t, reads)
		for _, key := range reads {
			require.Equal(t, tenantGroup, key.group)
			require.Equal(t, "records", key.resource)
			require.Equal(t, "example", key.name)
		}

		res = do(handlers[otherPluginID], grantTenantPlaceholder, otherReport)
		assertRefused(t, res)
		res = do(handlers[otherPluginID], grantTenantPlaceholder, otherRecord)
		assertRefused(t, res)
	})
}

const testAudience = "grafana"

var (
	signingKeyOnce sync.Once
	signingKey     *ecdsa.PrivateKey
	signingKeyErr  error
)

func signingKeys(t *testing.T) jose.JSONWebKeySet {
	t.Helper()
	key := testSigningKey(t)
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       &key.PublicKey,
		KeyID:     "test-key",
		Algorithm: string(jose.ES256),
		Use:       "sig",
	}}}
}

func testSigningKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	signingKeyOnce.Do(func() {
		signingKey, signingKeyErr = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	})
	require.NoError(t, signingKeyErr)
	return signingKey
}

func signAccessToken(t *testing.T, claims authnlib.Claims[authnlib.AccessTokenClaims]) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: testSigningKey(t)},
		(&jose.SignerOptions{}).WithType(jose.ContentType(authnlib.TokenTypeAccess)).WithHeader("kid", "test-key"))
	require.NoError(t, err)
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return token
}

func tokenClaims(actor types.IdentityType, subject, identifier string, delegated []string) authnlib.Claims[authnlib.AccessTokenClaims] {
	return authnlib.Claims[authnlib.AccessTokenClaims]{
		Claims: jwt.Claims{
			Subject:  "access-policy:policy-1",
			Audience: jwt.Audience{testAudience},
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Rest: authnlib.AccessTokenClaims{
			Namespace:            "default",
			DelegatedPermissions: delegated,
			Actor: &authnlib.ActorClaims{
				Subject: subject,
				IDTokenClaims: authnlib.IDTokenClaims{
					Type:       actor,
					Identifier: identifier,
					Username:   identifier,
				},
			},
		},
	}
}

type selectiveTokenAuthenticator struct {
	real          authn.TokenAuthenticator
	grantedTenant identity.Requester
	grantedOther  identity.Requester
}

func (s *selectiveTokenAuthenticator) AuthenticateToken(ctx context.Context, token string) (identity.Requester, error) {
	switch strings.TrimPrefix(token, "Bearer ") {
	case grantTenantPlaceholder:
		return s.grantedTenant, nil
	case grantOtherPlaceholder:
		return s.grantedOther, nil
	default:
		return s.real.AuthenticateToken(ctx, token)
	}
}

func requesterWithPluginGrant(pluginID string) identity.Requester {
	scope := pluginaccesscontrol.ScopeProvider.GetResourceScope(pluginID)
	return &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    7,
		UserUID:   "user-7",
		OrgID:     1,
		Namespace: "default",
		Login:     "user-7",
		Name:      "user-7",
		Permissions: map[int64]map[string][]string{
			1: {pluginaccesscontrol.ActionAppAccess: {scope}},
		},
	}
}

func pluginDeployments(tenantHost, otherHost string) definition.PluginDeployments {
	return definition.PluginDeployments{
		Key: "test",
		Plugins: []definition.PluginDeployment{
			{Definition: pluginDefinition(tenantPluginID, tenantGroup), Host: tenantHost},
			{Definition: pluginDefinition(otherPluginID, otherGroup), Host: otherHost},
		},
	}
}

func pluginDefinition(id, group string) definition.PluginDefinition {
	operation := func(operationID string) *spec3.Operation {
		return &spec3.Operation{OperationProps: spec3.OperationProps{
			OperationId: operationID,
			Responses: &spec3.Responses{ResponsesProps: spec3.ResponsesProps{
				Default: &spec3.Response{ResponseProps: spec3.ResponseProps{Description: "OK"}},
			}},
		}}
	}
	return definition.PluginDefinition{
		JSONData: plugins.JSONData{ID: id, Type: plugins.TypeApp, Name: id},
		Manifest: &app.ManifestData{
			AppName:          id,
			Group:            group,
			PreferredVersion: "v1alpha1",
			Versions: []app.ManifestVersion{{
				Name:   "v1alpha1",
				Served: true,
				Routes: app.ManifestVersionRoutes{
					Cluster: map[string]spec3.PathProps{"/report": {Get: operation("report")}},
				},
				Kinds: []app.ManifestVersionKind{
					{
						Kind: "Record", Plural: "records", Scope: "Cluster", UserReadable: true,
						Routes: map[string]spec3.PathProps{"/reload": {Get: operation("reload")}},
					},
					{
						Kind: "Vault", Plural: "vaults", Scope: "Cluster",
					},
				},
			}},
		},
	}
}

func pluginIDFromDeploymentKey(key string) string {
	rest := strings.TrimPrefix(key, "managed:")
	id, _, _ := strings.Cut(rest, ":")
	return id
}

func servePluginBackend(t *testing.T, backend *recordingRouteServer) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	pluginv3.RegisterRouteServiceServer(server, backend)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

type recordedRoute struct {
	group string
	path  string
}

type recordingRouteServer struct {
	pluginv3.UnimplementedRouteServiceServer
	mu   sync.Mutex
	seen []recordedRoute
}

func (s *recordingRouteServer) CallRoute(req *pluginv3.CallRouteRequest, stream grpc.ServerStreamingServer[pluginv3.CallRouteResponse]) error {
	s.mu.Lock()
	group := req.GetGroup()
	path := req.GetPath()
	s.seen = append(s.seen, recordedRoute{group: group, path: path})
	s.mu.Unlock()
	body := "route-reached"
	if strings.Contains(group, "tenant") {
		body = "tenant-route-reached"
	}
	resp := &pluginv3.CallRouteResponse{}
	resp.SetCode(int32(http.StatusOK))
	resp.SetBody([]byte(body))
	return stream.Send(resp)
}

func (s *recordingRouteServer) calls() []recordedRoute {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedRoute, len(s.seen))
	copy(out, s.seen)
	return out
}

func (s *recordingRouteServer) reset() {
	s.mu.Lock()
	s.seen = nil
	s.mu.Unlock()
}

type recordedRead struct {
	group, resource, name string
}

type recordingResourceClient struct {
	resource.ResourceClient
	mu    sync.Mutex
	reads []recordedRead
	mark  int
}

func (c *recordingResourceClient) Read(_ context.Context, req *resourcepb.ReadRequest, _ ...grpc.CallOption) (*resourcepb.ReadResponse, error) {
	key := req.GetKey()
	copied := recordedRead{}
	if key != nil {
		copied = recordedRead{group: key.GetGroup(), resource: key.GetResource(), name: key.GetName()}
	}
	c.mu.Lock()
	c.reads = append(c.reads, copied)
	c.mu.Unlock()
	marker := copied.group + "/" + copied.resource
	if copied.resource == "vaults" {
		marker = "vault-body"
	}
	if copied.resource == "records" {
		marker = copied.group + "/records"
	}
	body, err := json.Marshal(map[string]any{
		"apiVersion": copied.group + "/v1alpha1",
		"kind":       "Record",
		"metadata":   map[string]any{"name": copied.name},
		"spec":       map[string]any{"marker": marker},
	})
	if err != nil {
		return nil, err
	}
	return &resourcepb.ReadResponse{ResourceVersion: 1, Value: body}, nil
}

func (c *recordingResourceClient) snapshot() {
	c.mu.Lock()
	c.mark = len(c.reads)
	c.mu.Unlock()
}

func (c *recordingResourceClient) readsSinceSnapshot() []recordedRead {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]recordedRead, len(c.reads)-c.mark)
	copy(out, c.reads[c.mark:])
	return out
}

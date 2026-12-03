package annotationsapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	annotationapp "github.com/grafana/grafana/pkg/registry/apps/annotation"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	migrationNamespace = "default"
	allowedDashboard   = "dash-allowed"
	secretDashboard    = "dash-secret"
	visibleText        = "visible-dashboard-note"
	secretText         = "secret-dashboard-note"
	orgText            = "org-annotation-note"
	visibleTag         = "visible-tag"
	secretTag          = "secret-tag"
	orgTag             = "org-tag"
	visibleLogin       = "visible-author"
	secretLogin        = "secret-author"
	orgLogin           = "org-author"
	allowedLegacyID    = int64(901)
	secretLegacyID     = int64(902)
	orgLegacyID        = int64(903)
)

// TestMigrationReadDoesNotReturnAnnotationsOutsideCallerScopes is the spec for the
// legacy annotation migration proxy. A caller who can read annotations on one
// dashboard must not receive annotation text, tags, or authors from other
// dashboards or from organization annotations.
//
// The cases below fail while the proxy forwards reads with the service
// credential and returns those rows after checking only that the caller has
// some annotations:read permission.
func TestMigrationReadDoesNotReturnAnnotationsOutsideCallerScopes(t *testing.T) {
	env := newMigrationAuthzEnv(t)
	allowedScope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(allowedDashboard)

	callers := []struct {
		name   string
		caller *user.SignedInUser
	}{
		{
			name: "user",
			caller: &user.SignedInUser{
				UserID: 42, UserUID: "user-uid", OrgID: 1,
				Permissions: map[int64]map[string][]string{
					1: {accesscontrol.ActionAnnotationsRead: {allowedScope}},
				},
			},
		},
		{
			name: "access policy",
			caller: &user.SignedInUser{
				OrgID: 1, FallbackType: types.TypeAccessPolicy,
				Permissions: map[int64]map[string][]string{
					1: {accesscontrol.ActionAnnotationsRead: {allowedScope}},
				},
			},
		},
		{
			name: "anonymous",
			caller: &user.SignedInUser{
				OrgID: 1, IsAnonymous: true,
				Permissions: map[int64]map[string][]string{
					1: {accesscontrol.ActionAnnotationsRead: {allowedScope}},
				},
			},
		},
	}

	for _, caller := range callers {
		t.Run(caller.name, func(t *testing.T) {
			requireRouteAllowsListButNotSecretDashboard(t, caller.caller)
			for _, phase := range []string{setting.AnnotationAPIMigrationPhaseProxyAll, setting.AnnotationAPIMigrationPhaseProxyWrites} {
				t.Run(phase, func(t *testing.T) {
					repo := env.repository(t, phase, env.serviceToken, "")
					ctx := identity.WithRequester(context.Background(), caller.caller)

					t.Run("list", func(t *testing.T) {
						items, err := repo.Find(ctx, &annotations.ItemQuery{
							OrgID: 1, Limit: 100, Type: "annotation", SignedInUser: caller.caller,
						})
						require.NoError(t, err)
						requireVisibleOnly(t, items)
					})

					t.Run("other dashboard", func(t *testing.T) {
						bySecretDashboard, err := repo.Find(ctx, &annotations.ItemQuery{
							OrgID: 1, Limit: 100, Type: "annotation", DashboardUID: secretDashboard, SignedInUser: caller.caller,
						})
						require.NoError(t, err)
						requireNoForeignAnnotation(t, bySecretDashboard)
					})

					t.Run("by legacy id", func(t *testing.T) {
						visibleByID, err := repo.Find(ctx, &annotations.ItemQuery{
							OrgID: 1, AnnotationID: allowedLegacyID, SignedInUser: caller.caller,
						})
						require.NoError(t, err)
						require.Len(t, visibleByID, 1)
						require.Equal(t, visibleText, visibleByID[0].Text)

						secretByID, err := repo.Find(ctx, &annotations.ItemQuery{
							OrgID: 1, AnnotationID: secretLegacyID, SignedInUser: caller.caller,
						})
						if err == nil {
							requireNoForeignAnnotation(t, secretByID)
						}
					})
				})
			}
		})
	}

	t.Run("token exchange without a caller subject still uses the service credential", func(t *testing.T) {
		caller := &user.SignedInUser{
			OrgID: 1, FallbackType: types.TypeAccessPolicy,
			Permissions: map[int64]map[string][]string{
				1: {accesscontrol.ActionAnnotationsRead: {allowedScope}},
			},
		}
		repo := env.repository(t, setting.AnnotationAPIMigrationPhaseProxyAll, "test-bootstrap-token", env.exchangeURL)
		ctx := identity.WithRequester(context.Background(), caller)
		items, err := repo.Find(ctx, &annotations.ItemQuery{
			OrgID: 1, Limit: 100, Type: "annotation", SignedInUser: caller,
		})
		require.NoError(t, err)
		requireVisibleOnly(t, items)
	})

	t.Run("on-behalf-of user is limited to the caller dashboard", func(t *testing.T) {
		caller := &user.SignedInUser{
			UserID: 42, UserUID: "user-uid", OrgID: 1,
			Permissions: map[int64]map[string][]string{
				1: {accesscontrol.ActionAnnotationsRead: {allowedScope}},
			},
		}
		repo := env.repository(t, setting.AnnotationAPIMigrationPhaseProxyAll, "test-bootstrap-token", env.exchangeURL)
		ctx := identity.WithRequester(context.Background(), caller)
		items, err := repo.Find(ctx, &annotations.ItemQuery{
			OrgID: 1, Limit: 100, Type: "annotation", SignedInUser: caller,
		})
		require.NoError(t, err)
		requireVisibleOnly(t, items)
	})
}

func requireRouteAllowsListButNotSecretDashboard(t *testing.T, caller *user.SignedInUser) {
	t.Helper()
	perms := caller.GetPermissions()
	require.True(t, accesscontrol.EvalPermission(accesscontrol.ActionAnnotationsRead).Evaluate(perms))
	require.True(t, accesscontrol.EvalPermission(
		accesscontrol.ActionAnnotationsRead,
		dashboards.ScopeDashboardsProvider.GetResourceScopeUID(allowedDashboard),
	).Evaluate(perms))
	require.False(t, accesscontrol.EvalPermission(
		accesscontrol.ActionAnnotationsRead,
		dashboards.ScopeDashboardsProvider.GetResourceScopeUID(secretDashboard),
	).Evaluate(perms))
	require.False(t, accesscontrol.EvalPermission(
		accesscontrol.ActionAnnotationsRead,
		accesscontrol.ScopeAnnotationsTypeOrganization,
	).Evaluate(perms))
}

func requireVisibleOnly(t *testing.T, items []*annotations.ItemDTO) {
	t.Helper()
	requireNoForeignAnnotation(t, items)
	var sawVisible bool
	for _, item := range items {
		if item.Text == visibleText {
			sawVisible = true
		}
	}
	require.True(t, sawVisible, "caller should still receive the annotation on the dashboard they can read, got %#v", items)
}

func requireNoForeignAnnotation(t *testing.T, items []*annotations.ItemDTO) {
	t.Helper()
	var leaked []string
	for _, item := range items {
		dashboardUID := ""
		if item.DashboardUID != nil {
			dashboardUID = *item.DashboardUID
		}
		blob := strings.Join([]string{dashboardUID, item.Text, item.Login, item.Email, item.UserUID, strings.Join(item.Tags, ",")}, " ")
		foreign := dashboardUID == secretDashboard
		for _, marker := range []string{secretText, secretTag, secretLogin, orgText, orgTag, orgLogin} {
			if strings.Contains(blob, marker) {
				foreign = true
			}
		}
		if foreign {
			leaked = append(leaked, blob)
		}
	}
	require.Empty(t, leaked, "annotations outside the caller's dashboard scope")
}

type migrationAuthzEnv struct {
	serviceToken string
	exchangeURL  string
	apiURL       string
	users        *usertest.FakeUserService
}

func newMigrationAuthzEnv(t *testing.T) *migrationAuthzEnv {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &key.PublicKey, KeyID: "test-key", Algorithm: string(jose.ES256), Use: "sig",
		}}}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	t.Cleanup(jwks.Close)

	authCfg := setting.NewCfg()
	authCfg.ExtJWTAuth.JWKSUrl = jwks.URL
	authCfg.ExtJWTAuth.Audiences = []string{"grafana"}
	authenticator, err := authn.NewGrafanaTokenAuthenticator(authCfg)
	require.NoError(t, err)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	grpcServer := grpc.NewServer()
	authzv1.RegisterAuthzServiceServer(grpcServer, &callerDashboardAuthz{})
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = lis.Close()
	})
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	accessClient := authzlib.NewClient(conn)

	store := annotationapp.NewMemoryStore()
	t.Cleanup(func() { _ = store.Close() })
	seedMigrationAnnotations(t, store)

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/namespaces/"+migrationNamespace+"/search") {
			http.NotFound(w, r)
			return
		}
		requester, err := authenticator.AuthenticateToken(r.Context(), r.Header.Get("X-Access-Token"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		ctx := identity.WithRequester(r.Context(), requester)
		items, err := store.List(ctx, migrationNamespace, annotationapp.ListOptions{
			DashboardUID: r.URL.Query().Get("dashboardUID"),
			LegacyID:     positiveQueryInt(r.URL.Query().Get("legacyID")),
			Deleted:      deletedFilter(r.URL.Query().Get("deleted")),
			Limit:        100,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Same per-annotation check as pkg/registry/apps/annotation/authz.go canAccessAnnotations
		// and the filtering in search_handler.go. Service credentials are decided by
		// authlib's access client from the token permissions; user checks continue to
		// the authz service, which here allows only dash-allowed.
		filtered, err := filterBySearchAuthz(ctx, accessClient, migrationNamespace, items.Items)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(&annotationV0.AnnotationList{
			Items: filtered, ListMeta: metav1.ListMeta{},
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	t.Cleanup(api.Close)

	serviceToken := signAccessToken(t, key, serviceClaims())
	// The annotation client sets Subject only for users and service accounts.
	// A response that includes that subject is an on-behalf-of token; a request
	// without Subject is the service credential. See TokenExchangeRequest in
	// grafana/authlib authn/token_exchange.go.
	onBehalfOfToken := signAccessToken(t, key, onBehalfOfClaims(&authnlib.TokenExchangeSubject{
		Sub: "user:42", Identifier: "user-uid", Type: string(types.TypeUser), Namespace: migrationNamespace,
	}))
	exchange := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req authnlib.TokenExchangeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		token := serviceToken
		if req.Subject != nil {
			if req.Subject.Sub != "user:42" || req.Subject.Type != string(types.TypeUser) {
				http.Error(w, "unexpected subject", http.StatusBadRequest)
				return
			}
			token = onBehalfOfToken
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"data":   map[string]string{"token": token},
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	t.Cleanup(exchange.Close)

	return &migrationAuthzEnv{
		serviceToken: serviceToken,
		exchangeURL:  exchange.URL,
		apiURL:       api.URL,
		users: &usertest.FakeUserService{ExpectedListUsersByIdOrUid: []*user.User{
			{ID: 1, UID: "visible-author", Login: visibleLogin, Email: "visible-author@example.com"},
			{ID: 2, UID: "secret-author", Login: secretLogin, Email: "secret-author@example.com"},
			{ID: 3, UID: "org-author", Login: orgLogin, Email: "org-author@example.com"},
		}},
	}
}

func (e *migrationAuthzEnv) repository(t *testing.T, phase, token, exchangeURL string) annotations.Repository {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.AnnotationAppPlatform.APIMigrationPhase = phase
	cfg.AnnotationAppPlatform.APIServerURL = e.apiURL
	section := cfg.Raw.Section("grpc_client_authentication")
	_, err := section.NewKey("token", token)
	require.NoError(t, err)
	_, err = section.NewKey("token_exchange_url", exchangeURL)
	require.NoError(t, err)

	exchanger, err := ProvideTokenExchanger(cfg)
	require.NoError(t, err)
	proxy, err := ProvideMigrationProxy(cfg, e.users, exchanger)
	require.NoError(t, err)
	return NewMigrationRepository(&fakeLegacy{}, proxy, cfg, e.users)
}

func seedMigrationAnnotations(t *testing.T, store annotationapp.Store) {
	t.Helper()
	ctx := context.Background()
	for _, anno := range []*annotationV0.Annotation{
		dashboardAnnotation("a-allowed", allowedDashboard, visibleText, visibleTag, "user:visible-author", allowedLegacyID),
		dashboardAnnotation("a-secret", secretDashboard, secretText, secretTag, "user:secret-author", secretLegacyID),
		orgAnnotation("a-org", orgText, orgTag, "user:org-author", orgLegacyID),
	} {
		_, err := store.Create(ctx, anno)
		require.NoError(t, err)
	}
}

func dashboardAnnotation(name, dashboardUID, text, tag, createdBy string, legacyID int64) *annotationV0.Annotation {
	anno := &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: migrationNamespace},
		Spec: annotationV0.AnnotationSpec{
			Text: text, Time: legacyID, Tags: []string{tag}, DashboardUID: &dashboardUID,
		},
	}
	anno.SetCreatedBy(createdBy)
	annotationapp.SetLegacyID(anno, legacyID)
	return anno
}

func orgAnnotation(name, text, tag, createdBy string, legacyID int64) *annotationV0.Annotation {
	anno := &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: migrationNamespace},
		Spec:       annotationV0.AnnotationSpec{Text: text, Time: legacyID, Tags: []string{tag}},
	}
	anno.SetCreatedBy(createdBy)
	annotationapp.SetLegacyID(anno, legacyID)
	return anno
}

func filterBySearchAuthz(ctx context.Context, accessClient types.AccessClient, namespace string, items []annotationV0.Annotation) ([]annotationV0.Annotation, error) {
	if len(items) == 0 {
		return nil, nil
	}
	authInfo, ok := types.AuthInfoFrom(ctx)
	if !ok {
		return nil, http.ErrNoCookie
	}
	checks := make([]types.BatchCheckItem, 0, len(items))
	for i, anno := range items {
		item := types.BatchCheckItem{CorrelationID: strconv.Itoa(i), Verb: utils.VerbList}
		if anno.Spec.DashboardUID == nil || *anno.Spec.DashboardUID == "" {
			item.Group = "annotation.grafana.app"
			item.Resource = "annotations"
			item.Name = "organization"
		} else {
			item.Group = "dashboard.grafana.app"
			item.Resource = "dashboards"
			item.Subresource = "annotations"
			item.Name = *anno.Spec.DashboardUID
			item.Folder = "folder-" + *anno.Spec.DashboardUID
		}
		checks = append(checks, item)
	}
	res, err := accessClient.BatchCheck(ctx, authInfo, types.BatchCheckRequest{Namespace: namespace, Checks: checks})
	if err != nil {
		return nil, err
	}
	filtered := make([]annotationV0.Annotation, 0, len(items))
	for i, anno := range items {
		if res.Results[strconv.Itoa(i)].Allowed {
			filtered = append(filtered, anno)
		}
	}
	return filtered, nil
}

// callerDashboardAuthz is the authz service the access client calls for user
// checks. A service credential never reaches it: authlib allows that credential
// from the token permissions alone. This user can read dash-allowed only.
type callerDashboardAuthz struct {
	authzv1.UnimplementedAuthzServiceServer
}

func (callerDashboardAuthz) BatchCheck(_ context.Context, req *authzv1.BatchCheckRequest) (*authzv1.BatchCheckResponse, error) {
	results := make(map[string]*authzv1.BatchCheckResult, len(req.GetChecks()))
	user := strings.HasPrefix(req.GetSubject(), string(types.TypeUser)+":")
	for _, check := range req.GetChecks() {
		results[check.GetCorrelationId()] = &authzv1.BatchCheckResult{
			Allowed: user && check.GetName() == allowedDashboard,
		}
	}
	return &authzv1.BatchCheckResponse{Results: results}, nil
}

func serviceClaims() authnlib.Claims[authnlib.AccessTokenClaims] {
	return authnlib.Claims[authnlib.AccessTokenClaims]{
		Claims: jwt.Claims{
			Subject:  "access-policy:annotation-migration",
			Audience: jwt.Audience{"grafana"},
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Rest: authnlib.AccessTokenClaims{
			Namespace:       migrationNamespace,
			Permissions:     serviceAnnotationPermissions(),
			ServiceIdentity: "annotation-proxy",
		},
	}
}

func onBehalfOfClaims(subject *authnlib.TokenExchangeSubject) authnlib.Claims[authnlib.AccessTokenClaims] {
	claims := serviceClaims()
	claims.Rest.DelegatedPermissions = serviceAnnotationPermissions()
	claims.Rest.Actor = &authnlib.ActorClaims{
		Subject: subject.Sub,
		IDTokenClaims: authnlib.IDTokenClaims{
			Type:       types.IdentityType(subject.Type),
			Identifier: subject.Identifier,
			Namespace:  subject.Namespace,
		},
	}
	return claims
}

func serviceAnnotationPermissions() []string {
	return []string{
		"dashboard.grafana.app/dashboards:get",
		"annotation.grafana.app/annotations:get",
	}
}

func signAccessToken(t *testing.T, key *ecdsa.PrivateKey, claims authnlib.Claims[authnlib.AccessTokenClaims]) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(authnlib.TokenTypeAccess)).WithHeader("kid", "test-key"),
	)
	require.NoError(t, err)
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return token
}

func positiveQueryInt(raw string) int64 {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id < 0 {
		return 0
	}
	return id
}

func deletedFilter(raw string) annotationapp.DeletedFilter {
	switch raw {
	case "include":
		return annotationapp.DeletedInclude
	case "only":
		return annotationapp.DeletedOnly
	default:
		return annotationapp.DeletedExclude
	}
}

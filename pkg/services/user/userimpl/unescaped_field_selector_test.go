package userimpl

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/open-feature/go-sdk/openfeature/memprovider"
	"github.com/stretchr/testify/require"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metainternalversionscheme "k8s.io/apimachinery/pkg/apis/meta/internalversion/scheme"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	k8srest "k8s.io/apiserver/pkg/registry/rest"
	clientrest "k8s.io/client-go/rest"

	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	iamuser "github.com/grafana/grafana/pkg/registry/apis/iam/user"
	"github.com/grafana/grafana/pkg/services/apiserver"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userk8s"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

// errLegacyUserService marks a lookup that fell back to the legacy user service.
var errLegacyUserService = errors.New("legacy user service")

// TestUnescapedFieldSelectorDoesNotBindAnotherUser exercises the Kubernetes user
// lookup used by external sign-in. A comma in the email or login must not select
// a different account, and sign-in sync must not adopt one.
func TestUnescapedFieldSelectorDoesNotBindAnotherUser(t *testing.T) {
	enableKubernetesUsersRedirect(t)

	env := newSelectorEnv(t)
	ctx := requestContext()

	t.Run("email that is only a comma is not another user", func(t *testing.T) {
		got, err := env.wrapper.GetByEmail(ctx, &user.GetUserByEmailQuery{Email: ","})
		requireExactUserOrAbsent(t, err, got, ",", "email")
	})

	t.Run("login that is only a comma is not another user", func(t *testing.T) {
		got, err := env.wrapper.GetByLogin(ctx, &user.GetUserByLoginQuery{LoginOrEmail: ","})
		requireExactUserOrAbsent(t, err, got, ",", "login")
	})

	t.Run("trailing comma does not match the email before the comma", func(t *testing.T) {
		got, err := env.wrapper.GetByEmail(ctx, &user.GetUserByEmailQuery{Email: "admin@localhost,"})
		requireExactUserOrAbsent(t, err, got, "admin@localhost,", "email")
	})

	t.Run("comma inside an email is not a prefix match", func(t *testing.T) {
		got, err := env.wrapper.GetByEmail(ctx, &user.GetUserByEmailQuery{Email: "admin@localhost,viewer@example.com"})
		requireExactUserOrAbsent(t, err, got, "admin@localhost,viewer@example.com", "email")
	})

	t.Run("login containing @ and a comma uses both selectors", func(t *testing.T) {
		got, err := env.wrapper.GetByLogin(ctx, &user.GetUserByLoginQuery{LoginOrEmail: "viewer@example.com,"})
		requireExactUserOrAbsent(t, err, got, "viewer@example.com,", "login")
	})

	t.Run("exact email still resolves that user", func(t *testing.T) {
		got, err := env.wrapper.GetByEmail(ctx, &user.GetUserByEmailQuery{Email: "viewer@example.com"})
		require.NoError(t, err)
		require.Equal(t, "viewer", got.Login)
		require.Equal(t, env.viewerID, got.ID)
	})

	t.Run("auth proxy username comma does not become the earliest user", func(t *testing.T) {
		env.cfg.AuthProxy.HeaderProperty = "username"
		proxy := clients.ProvideGrafana(env.cfg, env.wrapper, tracing.InitializeTracerForTest())
		identity, err := proxy.AuthenticateProxy(ctx, &authn.Request{}, ",", nil)
		require.NoError(t, err)
		requireUnbound(t, env, ctx, identity)
	})

	t.Run("auth proxy email comma does not become the earliest user", func(t *testing.T) {
		fresh := newSelectorEnv(t)
		fresh.cfg.AuthProxy.HeaderProperty = "email"
		proxy := clients.ProvideGrafana(fresh.cfg, fresh.wrapper, tracing.InitializeTracerForTest())
		identity, err := proxy.AuthenticateProxy(ctx, &authn.Request{}, ",", nil)
		require.NoError(t, err)
		requireUnbound(t, fresh, ctx, identity)
	})

	t.Run("external email comma does not become the earliest user", func(t *testing.T) {
		fresh := newSelectorEnv(t)
		email := ","
		loginName := "attacker"
		identity := &authn.Identity{
			AuthenticatedBy: login.LDAPAuthModule,
			AuthID:          "attacker",
			Login:           loginName,
			Email:           email,
			ClientParams: authn.ClientParams{
				SyncUser:    true,
				AllowSignUp: true,
				LookUpParams: login.UserLookupParams{
					Email: &email,
					Login: &loginName,
				},
			},
		}
		requireUnbound(t, fresh, ctx, identity)
	})
}

func requireExactUserOrAbsent(t *testing.T, err error, got *user.User, want, field string) {
	t.Helper()
	if errors.Is(err, errLegacyUserService) {
		t.Fatalf("lookup fell back to the legacy user service")
	}
	if err != nil {
		require.ErrorIs(t, err, user.ErrUserNotFound)
		return
	}
	require.NotNil(t, got)
	require.NotEqual(t, "admin", got.Login)
	require.NotEqual(t, "admin@localhost", got.Email)
	switch field {
	case "email":
		require.Equal(t, want, got.Email)
	case "login":
		require.Equal(t, want, got.Login)
	default:
		t.Fatalf("unknown field %s", field)
	}
}

func requireUnbound(t *testing.T, env *selectorEnv, ctx context.Context, external *authn.Identity) {
	t.Helper()
	err := env.userSync.SyncUserHook(ctx, external, &authn.Request{})
	if errors.Is(err, errLegacyUserService) {
		t.Fatalf("sign-in sync fell back to the legacy user service")
	}

	require.NotEqual(t, strconv.FormatInt(env.adminID, 10), external.ID)
	require.NotEqual(t, env.adminUID, external.UID)

	var stored user.User
	require.NoError(t, env.db.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		has, err := sess.Where("uid = ?", env.adminUID).Get(&stored)
		require.True(t, has)
		return err
	}))
	require.Equal(t, "admin", stored.Login)
	require.Equal(t, "admin@localhost", stored.Email)
	require.Equal(t, env.adminID, stored.ID)
}

func enableKubernetesUsersRedirect(t *testing.T) {
	t.Helper()
	require.NoError(t, openfeature.SetProviderAndWait(memprovider.NewInMemoryProvider(map[string]memprovider.InMemoryFlag{
		featuremgmt.FlagKubernetesUsersRedirect: setting.NewInMemoryFlag(featuremgmt.FlagKubernetesUsersRedirect, true),
	})))
	t.Cleanup(func() {
		_ = openfeature.SetProviderAndWait(openfeature.NoopProvider{})
	})
}

// requestContext matches a sign-in request: ReqContext is present, and no requester
// has been attached yet. User lookup then runs as the service identity.
func requestContext() context.Context {
	return context.WithValue(context.Background(), ctxkey.Key{}, &contextmodel.ReqContext{})
}

type selectorEnv struct {
	db       *sqlstore.SQLStore
	cfg      *setting.Cfg
	wrapper  *Service
	userSync *sync.UserSync
	adminID  int64
	adminUID string
	viewerID int64
}

func newSelectorEnv(t *testing.T) *selectorEnv {
	t.Helper()
	tracer := tracing.InitializeTracerForTest()
	cfg := setting.NewCfg()
	db := sqlstore.NewTestStore(t)
	adminID, viewerID := seedUsers(t, db)

	scheme := runtime.NewScheme()
	require.NoError(t, iamv0alpha1.AddToScheme(scheme))
	store := iamuser.NewLegacyStore(legacy.NewLegacySQLStores(legacysql.NewDatabaseProvider(db)), nil, tracer)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(db), cfg, quotatest.New(false, nil))
	require.NoError(t, err)
	searchClient := iamuser.NewUserLegacySearchClient(orgService, tracer, cfg)

	handler := &userAPIHandler{
		scheme:       scheme,
		store:        store,
		searchClient: searchClient,
	}
	k8sService := userk8s.NewUserK8sService(log.NewNopLogger(), cfg, &inProcessConfigProvider{handler: handler}, tracer)
	wrapper := &Service{
		legacyService: &usertest.FakeUserService{
			ExpectedError: errLegacyUserService,
		},
		k8sService:        k8sService,
		openFeatureClient: openfeature.NewDefaultClient(),
		logger:            log.New("user"),
		tracer:            tracer,
		cfg:               cfg,
	}
	userSync := sync.ProvideUserSync(
		wrapper,
		authinfoimpl.ProvideOSSUserProtectionService(),
		notFoundAuthInfo{},
		quotatest.New(false, nil),
		tracer,
		nil,
		cfg,
		nil,
	)

	return &selectorEnv{
		db:       db,
		cfg:      cfg,
		wrapper:  wrapper,
		userSync: userSync,
		adminID:  adminID,
		adminUID: "admin-uid",
		viewerID: viewerID,
	}
}

func seedUsers(t *testing.T, db *sqlstore.SQLStore) (adminID, viewerID int64) {
	t.Helper()
	now := time.Now().UTC()
	serviceAccount := user.User{
		UID:              "sa-uid",
		Version:          1,
		Login:            "sa",
		Email:            "sa@localhost",
		Name:             "Service account",
		OrgID:            1,
		IsServiceAccount: true,
		Created:          now,
		Updated:          now,
		LastSeenAt:       now,
	}
	admin := user.User{
		UID:        "admin-uid",
		Version:    1,
		Login:      "admin",
		Email:      "admin@localhost",
		Name:       "Admin",
		OrgID:      1,
		IsAdmin:    true,
		Created:    now,
		Updated:    now,
		LastSeenAt: now,
	}
	viewer := user.User{
		UID:        "viewer-uid",
		Version:    1,
		Login:      "viewer",
		Email:      "viewer@example.com",
		Name:       "Viewer",
		OrgID:      1,
		Created:    now,
		Updated:    now,
		LastSeenAt: now,
	}
	require.NoError(t, db.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		for _, u := range []*user.User{&serviceAccount, &admin, &viewer} {
			if _, err := sess.MustCols("is_service_account", "is_disabled", "is_admin", "is_provisioned", "email_verified", "last_seen_at").Insert(u); err != nil {
				return err
			}
			membership := org.OrgUser{
				OrgID:   1,
				UserID:  u.ID,
				Role:    org.RoleAdmin,
				Created: now,
				Updated: now,
			}
			if u.Login == "viewer" {
				membership.Role = org.RoleViewer
			}
			if _, err := sess.Insert(&membership); err != nil {
				return err
			}
		}
		return nil
	}))
	require.Less(t, serviceAccount.ID, admin.ID)
	require.Less(t, admin.ID, viewer.ID)
	return admin.ID, viewer.ID
}

// inProcessConfigProvider matches the direct rest config: the request context,
// including the service identity, is handed to the handler without a network hop.
type inProcessConfigProvider struct {
	handler http.Handler
}

func (p *inProcessConfigProvider) GetDirectRestConfig(_ *contextmodel.ReqContext) *clientrest.Config {
	return &clientrest.Config{
		Host: "http://127.0.0.1",
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			recorder := httptest.NewRecorder()
			p.handler.ServeHTTP(recorder, req)
			return recorder.Result(), nil
		}),
	}
}

func (p *inProcessConfigProvider) DirectlyServeHTTP(http.ResponseWriter, *http.Request) {}

func (p *inProcessConfigProvider) IsReady() bool { return true }

var _ apiserver.DirectRestConfigProvider = (*inProcessConfigProvider)(nil)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// userAPIHandler is the user list and update path the in-process apiserver runs:
// query decoding, field-selector conversion, legacy storage, and update admission.
type userAPIHandler struct {
	scheme       *runtime.Scheme
	store        *iamuser.LegacyStore
	searchClient *iamuser.UserLegacySearchClient
}

func (h *userAPIHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	namespace, name, ok := userPath(r.URL.Path)
	if !ok {
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
		return
	}
	ctx := k8srequest.WithNamespace(r.Context(), namespace)

	switch r.Method {
	case http.MethodGet:
		if name != "" {
			obj, err := h.store.Get(ctx, name, &metav1.GetOptions{})
			writeRuntimeObject(w, obj, err)
			return
		}
		opts, err := decodeListOptions(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if opts.FieldSelector != nil {
			gvk := iamv0alpha1.SchemeGroupVersion.WithKind("User")
			transformed, err := opts.FieldSelector.Transform(func(label, value string) (string, string, error) {
				return h.scheme.ConvertFieldLabel(gvk, label, value)
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			opts.FieldSelector = transformed
		}
		obj, err := h.store.List(ctx, opts)
		writeRuntimeObject(w, obj, err)
	case http.MethodPut:
		var updated iamv0alpha1.User
		if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		oldObj, err := h.store.Get(ctx, name, &metav1.GetOptions{})
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		oldUser, ok := oldObj.(*iamv0alpha1.User)
		if !ok {
			http.Error(w, "stored object is not a user", http.StatusInternalServerError)
			return
		}
		if err := iamuser.ValidateOnUpdate(ctx, h.searchClient, oldUser, &updated); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		obj, _, err := h.store.Update(ctx, name, putObject{obj: &updated}, nil, nil, false, &metav1.UpdateOptions{})
		writeRuntimeObject(w, obj, err)
	default:
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
	}
}

func decodeListOptions(r *http.Request) (*metainternalversion.ListOptions, error) {
	opts := &metainternalversion.ListOptions{}
	if err := metainternalversionscheme.ParameterCodec.DecodeParameters(r.URL.Query(), metav1.SchemeGroupVersion, opts); err != nil {
		return nil, err
	}
	return opts, nil
}

func userPath(path string) (namespace, name string, ok bool) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] == "namespaces" && i+2 < len(parts) && parts[i+2] == "users" {
			namespace = parts[i+1]
			if i+3 < len(parts) {
				name = parts[i+3]
			}
			return namespace, name, true
		}
	}
	return "", "", false
}

func writeRuntimeObject(w http.ResponseWriter, obj runtime.Object, err error) {
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(obj); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

type putObject struct {
	obj runtime.Object
}

func (p putObject) Preconditions() *metav1.Preconditions { return nil }

func (p putObject) UpdatedObject(context.Context, runtime.Object) (runtime.Object, error) {
	return p.obj, nil
}

var _ k8srest.UpdatedObjectInfo = putObject{}

type notFoundAuthInfo struct{}

func (notFoundAuthInfo) GetAuthInfo(context.Context, *login.GetAuthInfoQuery) (*login.UserAuth, error) {
	return nil, user.ErrUserNotFound
}

func (notFoundAuthInfo) GetUsersRecentlyUsedLabel(context.Context, login.GetUserLabelsQuery) (map[int64]string, error) {
	return nil, user.ErrUserNotFound
}

func (notFoundAuthInfo) GetUserAuthModuleLabels(context.Context, int64) ([]string, error) {
	return nil, nil
}

func (notFoundAuthInfo) SetAuthInfo(context.Context, *login.SetAuthInfoCommand) error {
	return nil
}

func (notFoundAuthInfo) UpdateAuthInfo(context.Context, *login.UpdateAuthInfoCommand) error {
	return nil
}

func (notFoundAuthInfo) DeleteUserAuthInfo(context.Context, int64) error {
	return nil
}

var _ login.AuthInfoService = notFoundAuthInfo{}

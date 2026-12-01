package cleanup

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/filters"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/client-go/dynamic"
	clientrest "k8s.io/client-go/rest"

	"github.com/grafana/authlib/types"
	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	snapshotstore "github.com/grafana/grafana/pkg/registry/apis/dashboard/snapshot"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/apiserver"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots/database"
	snapshotsvc "github.com/grafana/grafana/pkg/services/dashboardsnapshots/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	grafanauser "github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	// SnapshotLegacyStore.List forces this page size when the caller does not set one.
	snapshotListPageSize = 1000
	expiredSnapshotKey   = "expired-shared-snapshot"
	dashboardTitle       = "shared-snapshot-dashboard"
)

// TestUnsignedKubernetesGetOfExpiredSnapshot is the public read. The snapshot key is
// the resource name. An unsigned caller, after the apiserver proxy copies the org out
// of the namespace, is allowed to GET the snapshot and its dashboard subresource.
// Those reads must not return a snapshot whose expiry is already in the past.
func TestUnsignedKubernetesGetOfExpiredSnapshot(t *testing.T) {
	featuremgmt.WithEnabledFlags(t, featuremgmt.FlagSnapshotsKubernetesSnapshots)

	env := newSnapshotEnv(t)
	env.insertSnapshot(t, expiredSnapshotKey, -60)

	getPath := "/apis/" + dashv0.GROUP + "/" + dashv0.VERSION + "/namespaces/default/snapshots/" + expiredSnapshotKey
	dashPath := getPath + "/dashboard"
	caller := unsignedUserForAPIPath(getPath)
	ctx := identity.WithRequester(context.Background(), caller)

	getDecision, getReason := authorizeSnapshotPath(t, env.authz, ctx, http.MethodGet, getPath)
	dashDecision, dashReason := authorizeSnapshotPath(t, env.authz, ctx, http.MethodGet, dashPath)
	require.Equal(t, authorizer.DecisionAllow, getDecision, getReason)
	require.Equal(t, authorizer.DecisionAllow, dashDecision, dashReason)

	requireExpiredSnapshotUnreadable(t, env, expiredSnapshotKey)
}

// TestLegacyCleanupDeletesExpiredSnapshot is the control: with kubernetes snapshots
// disabled, the cleanup job deletes an already-expired row.
func TestLegacyCleanupDeletesExpiredSnapshot(t *testing.T) {
	featuremgmt.WithDisabledFlags(t, featuremgmt.FlagSnapshotsKubernetesSnapshots)

	env := newSnapshotEnv(t)
	env.insertSnapshot(t, expiredSnapshotKey, -60)

	env.cleanup.deleteExpiredSnapshots(context.Background())

	_, err := env.service.GetDashboardSnapshot(context.Background(), &dashboardsnapshots.GetDashboardSnapshotQuery{Key: expiredSnapshotKey})
	require.Error(t, err, "legacy cleanup must delete an expired snapshot")
}

// TestKubernetesCleanupDeletesSingleExpiredSnapshot runs the cleanup job with
// snapshots.kubernetesSnapshots enabled. The job must delete an expired snapshot
// even when it is the only row.
func TestKubernetesCleanupDeletesSingleExpiredSnapshot(t *testing.T) {
	featuremgmt.WithEnabledFlags(t, featuremgmt.FlagSnapshotsKubernetesSnapshots)

	env := newSnapshotEnv(t)
	env.insertSnapshot(t, expiredSnapshotKey, -60)
	env.useKubernetesCleanup()

	env.cleanup.deleteExpiredSnapshots(context.Background())
	t.Logf("list error: %v listed: %v", env.client.listErr, env.client.listedNames)

	requireExpiredSnapshotUnreadable(t, env, expiredSnapshotKey)
}

// TestKubernetesCleanupDeletesExpiredSnapshotPastFirstPage creates a full page of
// snapshots that do not expire, then one that does. Cleanup lists with an empty
// limit. The expired snapshot must not remain readable.
func TestKubernetesCleanupDeletesExpiredSnapshotPastFirstPage(t *testing.T) {
	featuremgmt.WithEnabledFlags(t, featuremgmt.FlagSnapshotsKubernetesSnapshots)

	env := newSnapshotEnv(t)
	for i := 0; i < snapshotListPageSize; i++ {
		env.insertSnapshot(t, fmt.Sprintf("keep-%04d", i), 0)
	}
	env.insertSnapshot(t, expiredSnapshotKey, -60)
	pageCtx, _ := identity.WithServiceIdentity(context.Background(), 1)
	pageCtx = k8srequest.WithNamespace(pageCtx, "default")
	page, err := env.legacy.List(pageCtx, &internalversion.ListOptions{})
	require.NoError(t, err)
	pageList := page.(*dashv0.SnapshotList)
	t.Logf("legacy list with an empty limit returned %d items, continue %q, expired included %v", len(pageList.Items), pageList.Continue, snapshotListContains(pageList, expiredSnapshotKey))

	env.useKubernetesCleanup()

	env.cleanup.deleteExpiredSnapshots(context.Background())
	t.Logf("list error: %v listed %d names, expired included: %v", env.client.listErr, len(env.client.listedNames), containsName(env.client.listedNames, expiredSnapshotKey))

	requireExpiredSnapshotUnreadable(t, env, expiredSnapshotKey)
}

type snapshotEnv struct {
	t       *testing.T
	cfg     *setting.Cfg
	sql     db.DB
	service dashboardsnapshots.Service
	legacy  *snapshotstore.SnapshotLegacyStore
	authz   authorizer.Authorizer
	cleanup *CleanUpService
	client  *loopbackSnapshots
}

func newSnapshotEnv(t *testing.T) *snapshotEnv {
	t.Helper()
	cfg := setting.NewCfg()
	sqlStore := db.NewTestStore(t)
	dashStore := database.ProvideStore(sqlStore, cfg)
	service := snapshotsvc.ProvideService(dashStore, fakes.NewFakeSecretsService(), nil)
	legacy := &snapshotstore.SnapshotLegacyStore{
		ResourceInfo: dashv0.SnapshotResourceInfo,
		Service:      service,
		Namespacer:   request.GetNamespaceMapper(cfg),
	}
	accessControl := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	authz := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	authz.Register(
		schema.GroupVersion{Group: dashv0.GROUP, Version: dashv0.VERSION},
		snapshotstore.NewSnapshotAuthorizer(accessControl),
	)
	return &snapshotEnv{
		t:       t,
		cfg:     cfg,
		sql:     sqlStore,
		service: service,
		legacy:  legacy,
		authz:   authz,
		cleanup: &CleanUpService{
			log:                      log.New("cleanup"),
			Cfg:                      cfg,
			dashboardSnapshotService: service,
		},
	}
}

func (e *snapshotEnv) insertSnapshot(t *testing.T, key string, expiresSeconds int64) {
	t.Helper()
	_, err := e.service.CreateDashboardSnapshot(context.Background(), &dashboardsnapshots.CreateDashboardSnapshotCommand{
		Key:       key,
		DeleteKey: "delete-" + key,
		OrgID:     1,
		UserID:    42,
		DashboardCreateCommand: dashv0.DashboardCreateCommand{
			Name: key,
			Dashboard: &common.Unstructured{Object: map[string]any{
				"title": dashboardTitle,
				"key":   key,
			}},
		},
	})
	require.NoError(t, err)
	if expiresSeconds < 0 {
		expiredAt := time.Now().Add(time.Second * time.Duration(expiresSeconds))
		err = e.sql.WithDbSession(context.Background(), func(sess *db.Session) error {
			_, err := sess.Exec("UPDATE dashboard_snapshot SET expires = ? WHERE key = ?", expiredAt, key)
			return err
		})
		require.NoError(t, err)
	}
}

func (e *snapshotEnv) useKubernetesCleanup() {
	e.client = &loopbackSnapshots{
		authz:   e.authz,
		storage: snapshotstore.NewStorageWrapper(e.legacy, dashv0.SnapshotSharingOptions{}),
	}
	e.cleanup.clientConfigProvider = apiserver.RestConfigProviderFunc(func(context.Context) (*clientrest.Config, error) {
		return &clientrest.Config{}, nil
	})
	e.cleanup.orgService = &orgtest.FakeOrgService{ExpectedOrgs: []*org.OrgDTO{{ID: 1, Name: "Main Org."}}}
	e.cleanup.dynamicClientFactory = func(*clientrest.Config) (dynamic.Interface, error) {
		return e.client, nil
	}
}

func requireExpiredSnapshotUnreadable(t *testing.T, env *snapshotEnv, key string) {
	t.Helper()
	ctx := k8srequest.WithNamespace(context.Background(), "default")
	obj, getErr := env.legacy.Get(ctx, key, &metav1.GetOptions{})

	dashStorage, err := snapshotstore.NewDashboardREST(env.legacy)
	require.NoError(t, err)
	captured := &capturedResponse{}
	handler, connectErr := dashStorage.(rest.Connecter).Connect(ctx, key, nil, captured)
	if connectErr == nil && handler != nil {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}
	dashboardHidden := connectErr != nil || captured.err != nil || captured.code >= 400
	require.Truef(t, getErr != nil && dashboardHidden,
		"expired snapshot stayed readable: getErr=%v dashboardHidden=%v dashboardStatus=%d dashboard=%#v snapshot=%#v",
		getErr, dashboardHidden, captured.code, captured.obj, obj)
}

type capturedResponse struct {
	code int
	obj  runtime.Object
	err  error
}

func (c *capturedResponse) Object(statusCode int, obj runtime.Object) {
	c.code = statusCode
	c.obj = obj
}

func (c *capturedResponse) Error(err error) {
	c.err = err
}

// unsignedUserForAPIPath applies the same namespace copy the /apis proxy does for a
// caller who is not signed in. See useNamespaceFromPath in pkg/services/apiserver/service.go.
func unsignedUserForAPIPath(path string) *grafanauser.SignedInUser {
	u := &grafanauser.SignedInUser{}
	if strings.HasPrefix(path, "/apis/") && len(path) > 6 {
		parts := strings.Split(path[6:], "/")
		if len(parts) >= 4 && parts[2] == "namespaces" {
			ns, err := types.ParseNamespace(parts[3])
			if err == nil {
				u.Namespace = ns.Value
				u.OrgID = ns.OrgID
			}
		}
	}
	return u
}

func authorizeSnapshotPath(t *testing.T, authz authorizer.Authorizer, ctx context.Context, method, path string) (authorizer.Decision, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	info, err := (&k8srequest.RequestInfoFactory{
		APIPrefixes:          sets.NewString("api", "apis"),
		GrouplessAPIPrefixes: sets.NewString("api"),
	}).NewRequestInfo(req)
	require.NoError(t, err)
	ctx = k8srequest.WithRequestInfo(ctx, info)
	if requester, err := identity.GetRequester(ctx); err == nil {
		if infoUser, ok := requester.(user.Info); ok {
			ctx = k8srequest.WithUser(ctx, infoUser)
		}
	}
	attrs, err := filters.GetAuthorizerAttributes(ctx)
	require.NoError(t, err)
	decision, reason, err := authz.Authorize(ctx, attrs)
	require.NoError(t, err)
	return decision, reason
}

func snapshotListContains(list *dashv0.SnapshotList, key string) bool {
	for i := range list.Items {
		if list.Items[i].Name == key {
			return true
		}
	}
	return false
}

func containsName(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

// loopbackSnapshots is the in-process apiserver the cleanup dynamic client calls.
// List and Delete authorize with the same chain the apiserver installs, then call
// the snapshot storage. An empty ListOptions stays at limit 0; the legacy store
// applies its own page size.
type loopbackSnapshots struct {
	dynamic.Interface
	authz       authorizer.Authorizer
	storage     rest.Storage
	listErr     error
	listedNames []string
}

func (c *loopbackSnapshots) Resource(schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &loopbackSnapshotResource{parent: c}
}

type loopbackSnapshotResource struct {
	dynamic.ResourceInterface
	parent    *loopbackSnapshots
	namespace string
}

func (r *loopbackSnapshotResource) Namespace(ns string) dynamic.ResourceInterface {
	copy := *r
	copy.namespace = ns
	return &copy
}

func (r *loopbackSnapshotResource) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	path := fmt.Sprintf("/apis/%s/%s/namespaces/%s/snapshots", dashv0.GROUP, dashv0.VERSION, r.namespace)
	if err := r.parent.authorize(ctx, http.MethodGet, path); err != nil {
		r.parent.listErr = err
		return nil, err
	}
	ctx = k8srequest.WithNamespace(ctx, r.namespace)
	obj, err := r.parent.storage.(rest.Lister).List(ctx, &internalversion.ListOptions{
		Limit:    opts.Limit,
		Continue: opts.Continue,
	})
	if err != nil {
		r.parent.listErr = err
		return nil, err
	}
	list, ok := obj.(*dashv0.SnapshotList)
	if !ok {
		return nil, fmt.Errorf("expected SnapshotList, got %T", obj)
	}
	out := &unstructured.UnstructuredList{}
	for i := range list.Items {
		r.parent.listedNames = append(r.parent.listedNames, list.Items[i].Name)
		item, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&list.Items[i])
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, unstructured.Unstructured{Object: item})
	}
	return out, nil
}

func (r *loopbackSnapshotResource) Delete(ctx context.Context, name string, _ metav1.DeleteOptions, _ ...string) error {
	path := fmt.Sprintf("/apis/%s/%s/namespaces/%s/snapshots/%s", dashv0.GROUP, dashv0.VERSION, r.namespace, name)
	if err := r.parent.authorize(ctx, http.MethodDelete, path); err != nil {
		return err
	}
	ctx = k8srequest.WithNamespace(ctx, r.namespace)
	_, _, err := r.parent.storage.(rest.GracefulDeleter).Delete(ctx, name, nil, &metav1.DeleteOptions{})
	return err
}

func (c *loopbackSnapshots) authorize(ctx context.Context, method, path string) error {
	req := httptest.NewRequest(method, path, nil)
	info, err := (&k8srequest.RequestInfoFactory{
		APIPrefixes:          sets.NewString("api", "apis"),
		GrouplessAPIPrefixes: sets.NewString("api"),
	}).NewRequestInfo(req)
	if err != nil {
		return err
	}
	ctx = k8srequest.WithRequestInfo(ctx, info)
	if requester, err := identity.GetRequester(ctx); err == nil {
		if infoUser, ok := requester.(user.Info); ok {
			ctx = k8srequest.WithUser(ctx, infoUser)
		}
	}
	attrs, err := filters.GetAuthorizerAttributes(ctx)
	if err != nil {
		return err
	}
	decision, reason, err := c.authz.Authorize(ctx, attrs)
	if err != nil {
		return err
	}
	if decision != authorizer.DecisionAllow {
		return apierrors.NewForbidden(schema.GroupResource{Group: dashv0.GROUP, Resource: dashv0.SNAPSHOT_RESOURCE}, "", fmt.Errorf("%s", reason))
	}
	return nil
}

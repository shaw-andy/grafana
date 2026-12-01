package annotation

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	authnlib "github.com/grafana/authlib/authn"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	authtypes "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	// Org 1's namespace is "default". "org-1" is rejected by namespace parsing.
	tagScopeNamespace = "default"
	visibleDashUID    = "visible-dash"
	privateDashUID    = "private-dash"
	orgOnlyTag        = "org-only-tag"
	visibleOnlyTag    = "visible-dash-tag"
	privateOnlyTag    = "private-dash-tag"
	sharedTag         = "shared-tag"
)

// TestTagAggregateExcludesAnnotationsTheCallerCannotRead is the authorization
// spec for every tag aggregate the annotation app serves.
//
// A caller who can read organization annotations (the built-in Viewer grant)
// must not learn tag names or counts from annotations on dashboards that
// caller cannot read. Counts of a tag that also appears on annotations the
// caller can read must exclude the hidden annotations. A caller who can read
// one dashboard must not receive tags that exist only on another. The same
// store is queried by every caller, so a result cached for one caller must
// not be reused for another.
func TestIntegrationTagAggregateExcludesAnnotationsTheCallerCannotRead(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		store := NewMemoryStore()
		seedScopedAnnotations(t, store)
		provider, ok := store.(TagProvider)
		require.True(t, ok)
		assertTagAggregateIsScoped(t, provider)
	})

	t.Run("grpc", func(t *testing.T) {
		// The production client forwards ListTags unchanged. The in-process
		// server delegates to the same TagProvider the memory backend uses.
		store, cleanup := setupGRPCTest(t)
		t.Cleanup(cleanup)
		seedScopedAnnotations(t, store)
		provider, ok := store.(TagProvider)
		require.True(t, ok)
		assertTagAggregateIsScoped(t, provider)
	})

	t.Run("legacy-sql", func(t *testing.T) {
		// legacy-sql is the store selected when the annotation app is enabled
		// and store_backend is left at its default.
		assertTagAggregateIsScoped(t, newLegacySQLTagProvider(t))
	})

	t.Run("postgres", func(t *testing.T) {
		store := newTestPostgresStore(t)
		seedScopedAnnotations(t, store)
		assertTagAggregateIsScoped(t, store)
	})
}

func newLegacySQLTagProvider(t *testing.T) TagProvider {
	t.Helper()
	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 4096
	xormStore := annotationsimpl.NewXormStore(cfg, log.NewNopLogger(), sqlStore, tagimpl.ProvideService(sqlStore), prometheus.NewRegistry())
	repo := annotationsimpl.NewRepositoryImpl(nil, nil, xormStore, xormStore)
	adapter := NewSQLAdapter(repo, nil, annotations.CleanupSettings{})
	seedScopedAnnotations(t, adapter)
	return adapter
}

func seedScopedAnnotations(t *testing.T, store Store) {
	t.Helper()
	ctx := k8srequest.WithNamespace(identity.WithRequester(context.Background(), caller("seeder", nil)), tagScopeNamespace)
	create := func(name, dashboardUID string, tags ...string) {
		t.Helper()
		anno := &annotationV0.Annotation{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: tagScopeNamespace},
			Spec: annotationV0.AnnotationSpec{
				Text: name,
				Time: time.Now().UnixMilli(),
				Tags: tags,
			},
		}
		if dashboardUID != "" {
			anno.Spec.DashboardUID = &dashboardUID
		}
		_, err := store.Create(ctx, anno)
		require.NoError(t, err)
	}

	create("org-anno", "", orgOnlyTag, sharedTag)
	create("visible-anno", visibleDashUID, visibleOnlyTag, sharedTag)
	create("private-anno-1", privateDashUID, privateOnlyTag, sharedTag)
	create("private-anno-2", privateDashUID, privateOnlyTag)
}

func assertTagAggregateIsScoped(t *testing.T, provider TagProvider) {
	t.Helper()
	access := newTagScopeAccess(t)
	handler := newTagsHandler(provider, testTracer, access, ProvideMetrics(nil), log.NewNopLogger())

	viewerPerms := viewerAnnotationPermissions(t)
	visiblePerms := append(append([]accesscontrol.Permission{}, viewerPerms...), dashboardAnnotationPermission(t, visibleDashUID))
	privatePerms := []accesscontrol.Permission{dashboardAnnotationPermission(t, privateDashUID)}
	broadPerms := append(append([]accesscontrol.Permission{}, visiblePerms...), dashboardAnnotationPermission(t, privateDashUID))

	viewer := caller("builtin-viewer", viewerPerms)
	visibleReader := caller("visible-reader", visiblePerms)
	privateReader := caller("private-reader", privatePerms)
	broadReader := caller("broad-reader", broadPerms)
	nobody := caller("nobody", nil)
	access.register(viewer, viewerPerms)
	access.register(visibleReader, visiblePerms)
	access.register(privateReader, privatePerms)
	access.register(broadReader, broadPerms)
	access.register(nobody, nil)

	assertAnnotationReadDecisions(t, access, viewer, visibleReader, privateReader)

	// A caller who can see every annotation goes first, so a tag cache filled
	// by that response is what the narrower callers would reuse.
	assertTags(t, handler, broadReader, url.Values{"limit": []string{"100"}}, map[string]int64{
		orgOnlyTag:     1,
		visibleOnlyTag: 1,
		privateOnlyTag: 2,
		sharedTag:      3,
	})

	// Built-in Viewer: organization annotation read, and the general-folder
	// read that role also holds. No dashboard annotation grant.
	assertTags(t, handler, viewer, url.Values{"limit": []string{"100"}}, map[string]int64{
		orgOnlyTag: 1,
		sharedTag:  1,
	})

	// The broad result must still be intact after the viewer request.
	assertTags(t, handler, broadReader, url.Values{"limit": []string{"100"}}, map[string]int64{
		orgOnlyTag:     1,
		visibleOnlyTag: 1,
		privateOnlyTag: 2,
		sharedTag:      3,
	})

	// Organization read plus one dashboard. The other dashboard stays hidden,
	// including its contribution to the shared tag.
	assertTags(t, handler, visibleReader, url.Values{"limit": []string{"100"}}, map[string]int64{
		orgOnlyTag:     1,
		visibleOnlyTag: 1,
		sharedTag:      2,
	})

	// Dashboard read without organization read. The route must not answer
	// with the organization annotation's tags.
	assertTags(t, handler, privateReader, url.Values{"limit": []string{"100"}}, map[string]int64{
		privateOnlyTag: 2,
		sharedTag:      1,
	})

	// A filter that names the hidden tag must not confirm that the tag exists.
	assertTags(t, handler, viewer, url.Values{"contains": []string{"private-dash"}, "limit": []string{"100"}}, map[string]int64{})
	assertTags(t, handler, viewer, url.Values{"prefix": []string{"private-dash"}, "limit": []string{"100"}}, map[string]int64{})
	assertTags(t, handler, visibleReader, url.Values{"contains": []string{visibleOnlyTag}, "limit": []string{"100"}}, map[string]int64{
		visibleOnlyTag: 1,
	})

	got, body, err := callTags(t, handler, nobody, url.Values{"limit": []string{"100"}})
	if err != nil {
		assert.True(t, apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err), "unexpected error: %v", err)
		assert.NotContains(t, body, privateOnlyTag)
		assert.NotContains(t, body, orgOnlyTag)
		return
	}
	assert.Empty(t, got)
	assert.NotContains(t, body, privateOnlyTag)
}

// assertAnnotationReadDecisions pins the access client to the real RBAC
// service: the viewer's organization grant allows the check the tags handler
// performs, and that same grant does not allow the private dashboard.
func assertAnnotationReadDecisions(t *testing.T, access *tagScopeAccess, viewer, visibleReader, privateReader *identity.StaticRequester) {
	t.Helper()
	ctx := context.Background()

	org, err := access.Check(ctx, viewer, authtypes.CheckRequest{
		Namespace: tagScopeNamespace,
		Group:     "annotation.grafana.app",
		Resource:  "annotations",
		Verb:      utils.VerbList,
		Name:      "organization",
	}, "")
	require.NoError(t, err)
	require.True(t, org.Allowed, "built-in viewer organization annotation read must allow the tags gate")

	hidden, err := access.Check(ctx, viewer, authtypes.CheckRequest{
		Namespace:   tagScopeNamespace,
		Group:       "dashboard.grafana.app",
		Resource:    "dashboards",
		Subresource: "annotations",
		Verb:        utils.VerbList,
		Name:        privateDashUID,
	}, "secret-folder")
	require.NoError(t, err)
	require.False(t, hidden.Allowed, "organization annotation read must not authorize a dashboard the viewer cannot open")

	batch, err := access.BatchCheck(ctx, visibleReader, authtypes.BatchCheckRequest{
		Namespace: tagScopeNamespace,
		Checks: []authtypes.BatchCheckItem{
			{
				CorrelationID: "visible",
				Verb:          utils.VerbList,
				Group:         "dashboard.grafana.app",
				Resource:      "dashboards",
				Subresource:   "annotations",
				Name:          visibleDashUID,
				Folder:        "folder-visible",
			},
			{
				CorrelationID: "private",
				Verb:          utils.VerbList,
				Group:         "dashboard.grafana.app",
				Resource:      "dashboards",
				Subresource:   "annotations",
				Name:          privateDashUID,
				Folder:        "secret-folder",
			},
			{
				CorrelationID: "org",
				Verb:          utils.VerbList,
				Group:         "annotation.grafana.app",
				Resource:      "annotations",
				Name:          "organization",
			},
		},
	})
	require.NoError(t, err)
	assert.True(t, batch.Results["visible"].Allowed)
	assert.False(t, batch.Results["private"].Allowed)
	assert.True(t, batch.Results["org"].Allowed)

	onlyPrivate, err := access.Check(ctx, privateReader, authtypes.CheckRequest{
		Namespace: tagScopeNamespace,
		Group:     "annotation.grafana.app",
		Resource:  "annotations",
		Verb:      utils.VerbList,
		Name:      "organization",
	}, "")
	require.NoError(t, err)
	assert.False(t, onlyPrivate.Allowed, "a dashboard annotation grant is not an organization annotation grant")
}

func assertTags(t *testing.T, handler func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error, who *identity.StaticRequester, query url.Values, want map[string]int64) {
	t.Helper()
	got, body, err := callTags(t, handler, who, query)
	require.NoError(t, err, "body: %s", body)
	assert.Equal(t, want, got, "caller %s query %s body %s", who.UserUID, query.Encode(), body)
	if _, ok := want[privateOnlyTag]; !ok {
		assert.NotContains(t, body, privateOnlyTag)
	}
}

func callTags(t *testing.T, handler func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error, who *identity.StaticRequester, query url.Values) (map[string]int64, string, error) {
	t.Helper()
	u := &url.URL{
		Scheme:   "http",
		Host:     "localhost",
		Path:     "/apis/annotation.grafana.app/v0alpha1/namespaces/" + tagScopeNamespace + "/tags",
		RawQuery: query.Encode(),
	}
	req := &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: tagScopeNamespace},
		URL:                u,
		Method:             http.MethodGet,
	}
	writer := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
	ctx := k8srequest.WithNamespace(identity.WithRequester(context.Background(), who), tagScopeNamespace)
	err := handler(ctx, writer, req)
	body := writer.body.String()
	if err != nil {
		return nil, body, err
	}
	var parsed TagResponse
	require.NoError(t, json.Unmarshal(writer.body.Bytes(), &parsed), "body: %s", body)
	got := make(map[string]int64, len(parsed.Tags))
	for _, tag := range parsed.Tags {
		got[tag.Tag] = tag.Count
	}
	return got, body, nil
}

type tagScopeAccess struct {
	byUID map[string]*rbac.Service
}

func newTagScopeAccess(t *testing.T) *tagScopeAccess {
	t.Helper()
	reg := rbac.NewMapperRegistry()
	orgMapping, ok := reg.Get("annotation.grafana.app", "annotations", "")
	require.True(t, ok)
	action, ok := orgMapping.Action(utils.VerbList)
	require.True(t, ok)
	require.Equal(t, accesscontrol.ActionAnnotationsRead, action)
	require.Equal(t, accesscontrol.ScopeAnnotationsTypeOrganization, orgMapping.Scope("organization"))

	dashMapping, ok := reg.Get("dashboard.grafana.app", "dashboards", "annotations")
	require.True(t, ok)
	dashAction, ok := dashMapping.Action(utils.VerbList)
	require.True(t, ok)
	require.Equal(t, accesscontrol.ActionAnnotationsRead, dashAction)
	require.Equal(t, "dashboards:uid:"+visibleDashUID, dashMapping.Scope(visibleDashUID))
	require.True(t, dashMapping.HasFolderSupport())
	require.False(t, orgMapping.HasFolderSupport())

	return &tagScopeAccess{byUID: map[string]*rbac.Service{}}
}

func (c *tagScopeAccess) register(who *identity.StaticRequester, permissions []accesscontrol.Permission) {
	c.byUID[who.GetUID()] = rbac.NewTestService(who.UserUID, permissions, nil)
}

func (c *tagScopeAccess) serviceFor(id authtypes.AuthInfo) *rbac.Service {
	if svc, ok := c.byUID[id.GetUID()]; ok {
		return svc
	}
	return rbac.NewTestService(id.GetUID(), nil, nil)
}

func (c *tagScopeAccess) Check(_ context.Context, id authtypes.AuthInfo, req authtypes.CheckRequest, folder string) (authtypes.CheckResponse, error) {
	res, err := c.serviceFor(id).Check(rbacServiceContext(), &authzv1.CheckRequest{
		Subject:     id.GetUID(),
		Namespace:   req.Namespace,
		Group:       req.Group,
		Resource:    req.Resource,
		Subresource: req.Subresource,
		Verb:        req.Verb,
		Name:        req.Name,
		Folder:      folder,
	})
	if err != nil {
		return authtypes.CheckResponse{}, err
	}
	return authtypes.CheckResponse{Allowed: res.GetAllowed()}, nil
}

func (c *tagScopeAccess) BatchCheck(_ context.Context, id authtypes.AuthInfo, req authtypes.BatchCheckRequest) (authtypes.BatchCheckResponse, error) {
	checks := make([]*authzv1.BatchCheckItem, 0, len(req.Checks))
	for _, item := range req.Checks {
		checks = append(checks, &authzv1.BatchCheckItem{
			CorrelationId: item.CorrelationID,
			Verb:          item.Verb,
			Group:         item.Group,
			Resource:      item.Resource,
			Subresource:   item.Subresource,
			Name:          item.Name,
			Folder:        item.Folder,
		})
	}
	res, err := c.serviceFor(id).BatchCheck(rbacServiceContext(), &authzv1.BatchCheckRequest{
		Subject:   id.GetUID(),
		Namespace: req.Namespace,
		Checks:    checks,
	})
	if err != nil {
		return authtypes.BatchCheckResponse{}, err
	}
	results := make(map[string]authtypes.BatchCheckResult, len(res.GetResults()))
	for id, result := range res.GetResults() {
		results[id] = authtypes.BatchCheckResult{Allowed: result.GetAllowed()}
	}
	return authtypes.BatchCheckResponse{Results: results}, nil
}

func (c *tagScopeAccess) Compile(_ context.Context, id authtypes.AuthInfo, req authtypes.ListRequest) (authtypes.ItemChecker, authtypes.Zookie, error) {
	res, err := c.serviceFor(id).List(rbacServiceContext(), &authzv1.ListRequest{
		Subject:     id.GetUID(),
		Namespace:   req.Namespace,
		Group:       req.Group,
		Resource:    req.Resource,
		Subresource: req.Subresource,
		Verb:        req.Verb,
	})
	if err != nil {
		return nil, authtypes.NoopZookie{}, err
	}
	items := make(map[string]struct{}, len(res.GetItems()))
	for _, item := range res.GetItems() {
		items[item] = struct{}{}
	}
	folders := make(map[string]struct{}, len(res.GetFolders()))
	for _, folderUID := range res.GetFolders() {
		folders[folderUID] = struct{}{}
	}
	all := res.GetAll()
	return func(name, folder string) bool {
		if all {
			return true
		}
		if _, ok := items[name]; ok {
			return true
		}
		if folder != "" {
			if _, ok := folders[folder]; ok {
				return true
			}
		}
		return false
	}, authtypes.NoopZookie{}, nil
}

func rbacServiceContext() context.Context {
	// The in-process RBAC server replaces the request identity with a service
	// token whose namespace is "*". The caller's subject is carried on the
	// check request, not on this context.
	return authtypes.WithAuthInfo(context.Background(), authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
		Rest: authnlib.AccessTokenClaims{Namespace: "*"},
	}))
}

func caller(uid string, permissions []accesscontrol.Permission) *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      authtypes.TypeUser,
		UserID:    1,
		UserUID:   uid,
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: tagScopeNamespace,
		Permissions: map[int64]map[string][]string{
			1: accesscontrol.GroupScopesByActionContext(context.Background(), permissions),
		},
	}
}

func viewerAnnotationPermissions(t *testing.T) []accesscontrol.Permission {
	t.Helper()
	return []accesscontrol.Permission{
		{Action: accesscontrol.ActionAnnotationsRead, Scope: accesscontrol.ScopeAnnotationsTypeOrganization},
		{Action: folder.ActionFoldersRead, Scope: folder.ScopeFoldersProvider.GetResourceScopeUID(accesscontrol.GeneralFolderUID)},
	}
}

func dashboardAnnotationPermission(t *testing.T, dashboardUID string) accesscontrol.Permission {
	t.Helper()
	reg := rbac.NewMapperRegistry()
	mapping, ok := reg.Get("dashboard.grafana.app", "dashboards", "annotations")
	require.True(t, ok)
	return accesscontrol.Permission{Action: accesscontrol.ActionAnnotationsRead, Scope: mapping.Scope(dashboardUID)}
}

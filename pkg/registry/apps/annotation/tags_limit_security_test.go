package annotation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	authtypes "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	storev1 "github.com/grafana/grafana/pkg/registry/apps/annotation/storepb/v1"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations"
	annotationac "github.com/grafana/grafana/pkg/services/annotations/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/xorm/core"
)

// maxAnnotationTagPage is the most tag rows one request may ask a store to
// return or leave cached. The tags route already defaults to 100; a larger
// caller-supplied limit is what makes the database return, and Grafana retain,
// every matching tag.
const maxAnnotationTagPage = 100

// otherOrgTag is present only in a second organization. A capped query for the
// caller's organization must not return it.
const otherOrgTag = "zzz-other-org"

func TestTagsRouteLimitIsCappedForOrganizationReader(t *testing.T) {
	sqlStore := db.NewTestStore(t)
	capture := &sqlCapture{}
	sqlStore.GetEngine().SetLogger(capture)

	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 500
	xormStore := annotationsimpl.NewXormStore(cfg, log.NewNopLogger(), sqlStore, tagimpl.ProvideService(sqlStore), nil)
	repo := &recordingRepository{
		inner: annotationsimpl.NewRepositoryImpl(noopAnnotationAuthz{}, featuremgmt.WithFeatures(), xormStore, xormStore),
	}
	sqlTags := &recordingTagProvider{inner: NewSQLAdapter(repo, nil, annotations.CleanupSettings{})}

	const orgID int64 = 1
	seedSQLTags(t, xormStore, orgID, maxAnnotationTagPage+1)
	require.NoError(t, xormStore.Add(context.Background(), &annotations.Item{
		OrgID:  2,
		UserID: 1,
		Text:   "other org",
		Epoch:  1_000,
		Tags:   []string{otherOrgTag},
	}))

	ns := "default"
	parsedOrg, err := namespaceToOrgID(context.Background(), ns)
	require.NoError(t, err)
	require.Equal(t, orgID, parsedOrg, "the default namespace is the organization whose tags the route reads")

	viewer := viewerOrgAnnotationReader()
	handler := newTagsHandler(sqlTags, testTracer, viewer, ProvideMetrics(nil), log.NewNopLogger())

	t.Run("limit at or below the maximum is honored", func(t *testing.T) {
		capture.reset()
		sqlTags.limits = nil
		repo.limits = nil
		body := mustReadTags(t, handler, ns, url.Values{"limit": {"2"}})
		require.Len(t, body.Tags, 2)
		requireRecordedAtMost(t, sqlTags.limits, repo.limits)
		requireTagSQLCapped(t, capture.snapshot(), orgID)
		requireNoTag(t, body, otherOrgTag)
	})

	t.Run("omitted limit stays on the default page", func(t *testing.T) {
		capture.reset()
		sqlTags.limits = nil
		repo.limits = nil
		body := mustReadTags(t, handler, ns, url.Values{})
		require.LessOrEqual(t, len(body.Tags), maxAnnotationTagPage)
		require.NotEmpty(t, body.Tags)
		requireRecordedAtMost(t, sqlTags.limits, repo.limits)
		requireTagSQLCapped(t, capture.snapshot(), orgID)
	})

	for _, limit := range []string{"101", "5000", "10000000000"} {
		t.Run("limit "+limit+" is capped before the legacy store", func(t *testing.T) {
			capture.reset()
			sqlTags.limits = nil
			repo.limits = nil

			body, err := readTags(handler, ns, url.Values{"limit": {limit}})
			if err != nil {
				require.Truef(t, apierrors.IsBadRequest(err), "oversized limit must be rejected or clamped, got %v", err)
				require.Empty(t, sqlTags.limits, "the store ran before the oversized limit was rejected")
				require.Empty(t, repo.limits, "the legacy repository ran before the oversized limit was rejected")
				requireNoTagSQL(t, capture.snapshot())
				return
			}

			require.NotEmpty(t, sqlTags.limits, "the handler returned tags without asking the store")
			requireTagSQLCapped(t, capture.snapshot(), orgID)
			requireRecordedAtMost(t, sqlTags.limits, repo.limits)
			require.LessOrEqual(t, len(body.Tags), maxAnnotationTagPage)
			requireNoTag(t, body, otherOrgTag)
		})
	}

	t.Run("dashboard annotation read cannot list organization tags", func(t *testing.T) {
		capture.reset()
		sqlTags.limits = nil
		dashboardOnly := &mappedAccessClient{scopes: []string{accesscontrol.ScopeAnnotationsTypeDashboard}}
		denied := newTagsHandler(sqlTags, testTracer, dashboardOnly, ProvideMetrics(nil), log.NewNopLogger())

		_, err := readTags(denied, ns, url.Values{"limit": {"5000"}})
		require.Error(t, err)
		require.Truef(t, apierrors.IsForbidden(err), "got %v", err)
		require.Empty(t, sqlTags.limits, "tags were read before the organization read check denied the caller")
		requireNoTagSQL(t, capture.snapshot())
	})
}

func TestTagsRouteLimitIsCappedForMemoryAndGRPCStores(t *testing.T) {
	ns := "default"
	mem := NewMemoryStore()
	memTags, ok := mem.(TagProvider)
	require.True(t, ok)
	seedAppTags(t, mem, ns, maxAnnotationTagPage+1)
	_, err := mem.Create(context.Background(), &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: "other-org", Namespace: "org-2"},
		Spec:       annotationV0.AnnotationSpec{Text: "other", Time: 1_000, Tags: []string{otherOrgTag}},
	})
	require.NoError(t, err)

	viewer := viewerOrgAnnotationReader()

	t.Run("memory store", func(t *testing.T) {
		recorded := &recordingTagProvider{inner: memTags}
		handler := newTagsHandler(recorded, testTracer, viewer, ProvideMetrics(nil), log.NewNopLogger())
		assertTagLimitCapped(t, handler, recorded, ns)
	})

	t.Run("grpc store", func(t *testing.T) {
		recorded := &recordingTagProvider{inner: memTags}
		grpcStore := startRecordingGRPCStore(t, recorded)
		handler := newTagsHandler(grpcStore, testTracer, viewer, ProvideMetrics(nil), log.NewNopLogger())
		assertTagLimitCapped(t, handler, recorded, ns)
	})
}

func TestIntegrationPostgresTagsLimitIsCappedAndNotCached(t *testing.T) {
	store := newTestPostgresStore(t)
	ns := metav1.NamespaceDefault
	seedAppTags(t, store, ns, maxAnnotationTagPage+1)
	_, err := store.Create(context.Background(), &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: "other-ns", Namespace: "org-2"},
		Spec:       annotationV0.AnnotationSpec{Text: "other", Time: 1_000, Tags: []string{otherOrgTag}},
	})
	require.NoError(t, err)

	recorded := &recordingTagProvider{inner: store}
	handler := newTagsHandler(recorded, testTracer, viewerOrgAnnotationReader(), ProvideMetrics(nil), log.NewNopLogger())

	t.Run("small limit is honored and the cached page stays small", func(t *testing.T) {
		recorded.limits = nil
		body := mustReadTags(t, handler, ns, url.Values{"limit": {"2"}})
		require.Len(t, body.Tags, 2)
		requireRecordedAtMost(t, recorded.limits, nil)
		requireCachedPagesAtMost(t, store, maxAnnotationTagPage)
	})

	for _, limit := range []string{"101", "5000", "10000000000"} {
		t.Run("limit "+limit+" is not cached in full", func(t *testing.T) {
			recorded.limits = nil
			body, err := readTags(handler, ns, url.Values{"limit": {limit}})
			if err != nil {
				require.Truef(t, apierrors.IsBadRequest(err), "oversized limit must be rejected or clamped, got %v", err)
				require.Empty(t, recorded.limits, "postgres ran before the oversized limit was rejected")
				requireCachedPagesAtMost(t, store, maxAnnotationTagPage)
				return
			}
			require.NotEmpty(t, recorded.limits, "the handler returned tags without asking postgres")
			requireCachedPagesAtMost(t, store, maxAnnotationTagPage)
			requireRecordedAtMost(t, recorded.limits, nil)
			require.LessOrEqual(t, len(body.Tags), maxAnnotationTagPage)
			requireNoTag(t, body, otherOrgTag)
		})
	}
}

func assertTagLimitCapped(t *testing.T, handler func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error, recorded *recordingTagProvider, namespace string) {
	t.Helper()

	t.Run("limit within the maximum is honored", func(t *testing.T) {
		recorded.limits = nil
		body := mustReadTags(t, handler, namespace, url.Values{"limit": {"2"}})
		require.Len(t, body.Tags, 2)
		require.Equal(t, []int{2}, recorded.limits)
		requireNoTag(t, body, otherOrgTag)
	})

	for _, limit := range []string{"101", "5000", "10000000000"} {
		t.Run("limit "+limit, func(t *testing.T) {
			recorded.limits = nil
			body, err := readTags(handler, namespace, url.Values{"limit": {limit}})
			if err != nil {
				require.Truef(t, apierrors.IsBadRequest(err), "oversized limit must be rejected or clamped, got %v", err)
				require.Empty(t, recorded.limits, "the store ran before the oversized limit was rejected")
				return
			}
			require.NotEmpty(t, recorded.limits, "the handler returned tags without asking the store")
			requireRecordedAtMost(t, recorded.limits, nil)
			require.LessOrEqual(t, len(body.Tags), maxAnnotationTagPage)
			requireNoTag(t, body, otherOrgTag)
		})
	}
}

func seedLegacyTagsOnStore(t *testing.T, store interface {
	Add(context.Context, *annotations.Item) error
}, orgID int64, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		require.NoError(t, store.Add(context.Background(), &annotations.Item{
			OrgID:  orgID,
			UserID: 1,
			Text:   "tag row",
			Epoch:  1_000,
			Tags:   []string{fmt.Sprintf("tag-%03d", i)},
		}))
	}
}

func seedAppTags(t *testing.T, store interface {
	Create(context.Context, *annotationV0.Annotation) (*annotationV0.Annotation, error)
}, namespace string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		_, err := store.Create(context.Background(), &annotationV0.Annotation{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("a-%03d", i), Namespace: namespace},
			Spec:       annotationV0.AnnotationSpec{Text: "tag row", Time: 1_000, Tags: []string{fmt.Sprintf("tag-%03d", i)}},
		})
		require.NoError(t, err)
	}
}

type tagWriter interface {
	Add(context.Context, *annotations.Item) error
}

func seedSQLTags(t *testing.T, store tagWriter, orgID int64, n int) {
	t.Helper()
	seedLegacyTagsOnStore(t, store, orgID, n)
}

func mustReadTags(t *testing.T, handler func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error, namespace string, query url.Values) TagResponse {
	t.Helper()
	body, err := readTags(handler, namespace, query)
	require.NoError(t, err)
	return body
}

func readTags(handler func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error, namespace string, query url.Values) (TagResponse, error) {
	u := &url.URL{
		Scheme:   "http",
		Host:     "localhost",
		Path:     "/apis/annotation.grafana.app/v0alpha1/namespaces/" + namespace + "/tags",
		RawQuery: query.Encode(),
	}
	writer := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
	viewer := &identity.StaticRequester{
		Type:      authtypes.TypeUser,
		UserID:    7,
		UserUID:   "viewer",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: namespace,
	}
	ctx := k8srequest.WithNamespace(identity.WithRequester(context.Background(), viewer), namespace)
	err := handler(ctx, writer, &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: namespace},
		URL:                u,
		Method:             http.MethodGet,
	})
	if err != nil {
		return TagResponse{}, err
	}
	var body TagResponse
	if decodeErr := json.Unmarshal(writer.body.Bytes(), &body); decodeErr != nil {
		return TagResponse{}, decodeErr
	}
	return body, nil
}

func requireNoTag(t *testing.T, body TagResponse, name string) {
	t.Helper()
	for _, tag := range body.Tags {
		require.NotEqual(t, name, tag.Tag)
	}
}

func requireRecordedAtMost(t *testing.T, handlerLimits []int, repoLimits []int64) {
	t.Helper()
	for _, limit := range handlerLimits {
		require.LessOrEqualf(t, limit, maxAnnotationTagPage, "handler passed limit %d to the store", limit)
		require.Positive(t, limit)
	}
	for _, limit := range repoLimits {
		require.LessOrEqualf(t, limit, int64(maxAnnotationTagPage), "legacy repository received limit %d", limit)
		require.Positive(t, limit)
	}
}

func requireCachedPagesAtMost(t *testing.T, store *PostgreSQLStore, max int) {
	t.Helper()
	store.tagCache.mu.RLock()
	defer store.tagCache.mu.RUnlock()
	for _, key := range store.tagCache.cache.Keys() {
		item, ok := store.tagCache.cache.Peek(key)
		require.True(t, ok)
		require.NotNil(t, item)
		require.LessOrEqualf(t, len(item.tags), max, "cached tag page %q has %d rows", key, len(item.tags))
	}
}

func viewerOrgAnnotationReader() *mappedAccessClient {
	return &mappedAccessClient{scopes: []string{accesscontrol.ScopeAnnotationsTypeOrganization}}
}

// mappedAccessClient applies the production annotation RBAC translation to the
// scopes a caller actually holds. Viewer is granted annotations:read on
// annotations:type:organization and nothing else.
type mappedAccessClient struct {
	scopes    []string
	namespace string
}

func (c *mappedAccessClient) Check(_ context.Context, _ authtypes.AuthInfo, req authtypes.CheckRequest, _ string) (authtypes.CheckResponse, error) {
	c.namespace = req.Namespace
	return authtypes.CheckResponse{Allowed: c.allows(req.Group, req.Resource, req.Subresource, req.Verb, req.Name)}, nil
}

func (c *mappedAccessClient) Compile(_ context.Context, _ authtypes.AuthInfo, _ authtypes.ListRequest) (authtypes.ItemChecker, authtypes.Zookie, error) {
	return nil, nil, nil
}

func (c *mappedAccessClient) BatchCheck(_ context.Context, _ authtypes.AuthInfo, req authtypes.BatchCheckRequest) (authtypes.BatchCheckResponse, error) {
	c.namespace = req.Namespace
	results := make(map[string]authtypes.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		results[item.CorrelationID] = authtypes.BatchCheckResult{
			Allowed: c.allows(item.Group, item.Resource, item.Subresource, item.Verb, item.Name),
		}
	}
	return authtypes.BatchCheckResponse{Results: results}, nil
}

func (c *mappedAccessClient) allows(group, resource, subresource, verb, name string) bool {
	mapping, ok := rbac.NewMapperRegistry().Get(group, resource, subresource)
	if !ok {
		return false
	}
	action, ok := mapping.Action(verb)
	if !ok || action != accesscontrol.ActionAnnotationsRead {
		return false
	}
	if mapping.SkipScope(verb) {
		return false
	}
	want := mapping.Scope(name)
	for _, scope := range c.scopes {
		if scope == want {
			return true
		}
	}
	return false
}

type recordingTagProvider struct {
	inner  TagProvider
	limits []int
}

func (r *recordingTagProvider) ListTags(ctx context.Context, namespace string, opts TagListOptions) ([]Tag, error) {
	r.limits = append(r.limits, opts.Limit)
	return r.inner.ListTags(ctx, namespace, opts)
}

type recordingRepository struct {
	inner  annotations.Repository
	limits []int64
}

func (r *recordingRepository) Save(ctx context.Context, item *annotations.Item) error {
	return r.inner.Save(ctx, item)
}

func (r *recordingRepository) SaveMany(ctx context.Context, items []annotations.Item) error {
	return r.inner.SaveMany(ctx, items)
}

func (r *recordingRepository) Update(ctx context.Context, item *annotations.Item) error {
	return r.inner.Update(ctx, item)
}

func (r *recordingRepository) Find(ctx context.Context, query *annotations.ItemQuery) ([]*annotations.ItemDTO, error) {
	return r.inner.Find(ctx, query)
}

func (r *recordingRepository) Delete(ctx context.Context, params *annotations.DeleteParams) error {
	return r.inner.Delete(ctx, params)
}

func (r *recordingRepository) FindTags(ctx context.Context, query *annotations.TagsQuery) (annotations.FindTagsResult, error) {
	if query != nil {
		r.limits = append(r.limits, query.Limit)
	}
	return r.inner.FindTags(ctx, query)
}

type noopAnnotationAuthz struct{}

func (noopAnnotationAuthz) Authorize(context.Context, annotations.ItemQuery) (*annotationac.AccessResources, error) {
	return nil, fmt.Errorf("tag listing must not authorize individual annotations")
}

type sqlCapture struct {
	mu    sync.Mutex
	lines []string
}

func (c *sqlCapture) Debug(...any)           {}
func (c *sqlCapture) Debugf(string, ...any)  {}
func (c *sqlCapture) Error(...any)           {}
func (c *sqlCapture) Errorf(string, ...any)  {}
func (c *sqlCapture) Info(...any)            {}
func (c *sqlCapture) Warn(...any)            {}
func (c *sqlCapture) Warnf(string, ...any)   {}
func (c *sqlCapture) Level() core.LogLevel   { return core.LOG_INFO }
func (c *sqlCapture) SetLevel(core.LogLevel) {}
func (c *sqlCapture) ShowSQL(...bool)        {}
func (c *sqlCapture) IsShowSQL() bool        { return true }

func (c *sqlCapture) Infof(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
}

func (c *sqlCapture) reset() {
	c.mu.Lock()
	c.lines = nil
	c.mu.Unlock()
}

func (c *sqlCapture) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.lines))
	copy(out, c.lines)
	return out
}

var (
	tagLimitPattern = regexp.MustCompile(`(?i)\bLIMIT\s+(\d+)`)
	tagOrgPattern   = regexp.MustCompile(`interface \{\}{(-?\d+),`)
)

func tagQueryLines(lines []string) []string {
	var matched []string
	for _, line := range lines {
		if strings.Contains(line, "annotation_tag") && strings.Contains(strings.ToUpper(line), "GROUP BY") {
			matched = append(matched, line)
		}
	}
	return matched
}

func requireNoTagSQL(t *testing.T, lines []string) {
	t.Helper()
	require.Emptyf(t, tagQueryLines(lines), "tag query ran before the request was refused: %v", lines)
}

func requireTagSQLCapped(t *testing.T, lines []string, orgID int64) {
	t.Helper()
	queries := tagQueryLines(lines)
	require.NotEmptyf(t, queries, "expected the legacy tag query, logs: %v", lines)
	for _, query := range queries {
		match := tagLimitPattern.FindStringSubmatch(query)
		require.NotEmptyf(t, match, "tag query has no SQL limit: %s", query)
		limit, err := strconv.ParseInt(match[1], 10, 64)
		require.NoError(t, err)
		require.LessOrEqualf(t, limit, int64(maxAnnotationTagPage), "SQL limit %d in %s", limit, query)

		orgMatch := tagOrgPattern.FindStringSubmatch(query)
		require.NotEmptyf(t, orgMatch, "tag query did not record the organization argument: %s", query)
		gotOrg, err := strconv.ParseInt(orgMatch[1], 10, 64)
		require.NoError(t, err)
		require.Equalf(t, orgID, gotOrg, "tag query organization does not match the authorized namespace: %s", query)
	}
}

func startRecordingGRPCStore(t *testing.T, tags TagProvider) TagProvider {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	mock := newMockGRPCServer(NewMemoryStore())
	mock.tagProvider = tags
	storev1.RegisterAnnotationStoreServer(server, mock)
	go func() {
		_ = server.Serve(lis)
	}()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return lis.Dial()
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return NewStoreGRPC(conn)
}

package annotation

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	authtypes "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/xorm/core"
)

// TestSearchHandlerBoundsTagAndScopeFilters is the security property for annotation
// search: tag and scope filters copied from the query string must not grow the work
// the store does. Two oversized requests of different sizes must be refused, or must
// reach the store and the legacy SQL builder as the same bounded filter set.
//
// The default store (legacy SQL, via sqlAdapter and annotations.Repository.Find) is
// what runs here. Memory, postgres, and gRPC stores take the same ListOptions from
// this handler, so a bound at that boundary covers them. The tags custom route and
// the graphite create route do not accept a repeated tag or scope filter list.
// GET /api/annotations copies the same uncapped tag list into the legacy store and
// is covered by TestGetAnnotationsBoundsTagFilters.
func TestSearchHandlerBoundsTagAndScopeFilters(t *testing.T) {
	sqlStore := db.NewTestStore(t)
	capture := &sqlCapture{}
	sqlStore.GetEngine().SetLogger(capture)

	xormStore := annotationsimpl.NewXormStore(setting.NewCfg(), log.NewNopLogger(), sqlStore, tagimpl.ProvideService(sqlStore), nil)
	repo := annotationsimpl.NewRepositoryImpl(nil, featuremgmt.WithFeatures(), xormStore, xormStore)
	adapter := NewSQLAdapter(repo, nil, annotations.CleanupSettings{})
	recorder := &recordingStore{next: adapter, capture: capture}

	ctx := identity.WithServiceIdentityContext(t.Context(), 1)
	accessClient := &fakeAccessClient{fn: func(_ authtypes.BatchCheckItem) bool { return true }}
	handler := newSearchHandler(recorder, testTracer, accessClient, newFakeFolderResolver(nil), ProvideMetrics(nil), log.NewNopLogger())

	const smaller = 1024
	const larger = 2048
	first := runSearch(t, handler, recorder, ctx, smaller)
	second := runSearch(t, handler, recorder, ctx, larger)

	require.Equal(t, first.tags, second.tags, "tag filters reaching the store scaled with the request (%d vs %d)", first.tags, second.tags)
	require.Equal(t, first.scopes, second.scopes, "scope filters reaching the store scaled with the request (%d vs %d)", first.scopes, second.scopes)
	require.Less(t, first.tags, smaller, "every attacker-supplied tag was forwarded to the store")
	require.Less(t, first.scopes, smaller, "every attacker-supplied scope was forwarded to the store")
	require.Equal(t, first.orClauses, second.orClauses, "SQL tag disjunctions scaled with the request (%d vs %d)", first.orClauses, second.orClauses)
	require.Less(t, first.orClauses, smaller, "the legacy SQL store built one OR clause per supplied tag")

	for _, outcome := range []searchOutcome{first, second} {
		refused := outcome.err != nil || outcome.status >= 400
		if !refused {
			require.True(t, outcome.sawQuery, "a search that was not refused must reach the annotation database")
		}
	}
}

type searchOutcome struct {
	err       error
	status    int
	tags      int
	scopes    int
	orClauses int
	sawQuery  bool
}

func runSearch(t *testing.T, handler func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error, recorder *recordingStore, ctx context.Context, n int) searchOutcome {
	t.Helper()
	recorder.last = nil
	recorder.capture.reset()

	params := url.Values{
		"tag":   distinctValues("t", n),
		"scope": distinctValues("s", n),
	}
	u := &url.URL{
		Scheme:   "http",
		Host:     "localhost",
		Path:     "/apis/annotation.grafana.app/v0alpha1/namespaces/default/search",
		RawQuery: params.Encode(),
	}
	writer := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
	err := handler(ctx, writer, &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: metav1.NamespaceDefault},
		URL:                u,
		Method:             http.MethodGet,
	})

	queries := recorder.capture.snapshot()
	tags, scopes := 0, 0
	if recorder.last != nil {
		tags = len(recorder.last.Tags)
		scopes = len(recorder.last.Scopes)
	}
	return searchOutcome{
		err:       err,
		status:    writer.code,
		tags:      tags,
		scopes:    scopes,
		orClauses: tagDisjunctions(queries),
		sawQuery:  sawAnnotationQuery(queries),
	}
}

func distinctValues(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return out
}

// recordingStore records the filters the search handler hands to Store.List,
// then runs the real legacy SQL adapter.
type recordingStore struct {
	next    Store
	capture *sqlCapture
	last    *ListOptions
}

func (s *recordingStore) List(ctx context.Context, namespace string, opts ListOptions) (*AnnotationList, error) {
	copied := opts
	copied.Tags = append([]string(nil), opts.Tags...)
	copied.Scopes = append([]string(nil), opts.Scopes...)
	s.last = &copied
	return s.next.List(ctx, namespace, opts)
}

func (s *recordingStore) Get(ctx context.Context, namespace, name string) (*annotationV0.Annotation, error) {
	return s.next.Get(ctx, namespace, name)
}

func (s *recordingStore) Create(ctx context.Context, anno *annotationV0.Annotation) (*annotationV0.Annotation, error) {
	return s.next.Create(ctx, anno)
}

func (s *recordingStore) Update(ctx context.Context, anno *annotationV0.Annotation) (*annotationV0.Annotation, error) {
	return s.next.Update(ctx, anno)
}

func (s *recordingStore) Delete(ctx context.Context, namespace, name string) error {
	return s.next.Delete(ctx, namespace, name)
}

func (s *recordingStore) Close() error {
	return s.next.Close()
}

func tagDisjunctions(queries []string) int {
	maxOrs := 0
	for _, query := range queries {
		if !strings.Contains(query, "annotation_tag") {
			continue
		}
		if n := strings.Count(query, " OR "); n > maxOrs {
			maxOrs = n
		}
	}
	return maxOrs
}

func sawAnnotationQuery(queries []string) bool {
	for _, query := range queries {
		if strings.Contains(strings.ToLower(query), "from annotation") {
			return true
		}
	}
	return false
}

// sqlCapture records statements the xorm engine logs. ShowSQL is on so the
// legacy annotation query is visible to the test.
type sqlCapture struct {
	mu      sync.Mutex
	queries []string
}

func (l *sqlCapture) reset() {
	l.mu.Lock()
	l.queries = nil
	l.mu.Unlock()
}

func (l *sqlCapture) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.queries))
	copy(out, l.queries)
	return out
}

func (l *sqlCapture) Infof(format string, args ...any) {
	if !strings.Contains(format, "[SQL]") {
		return
	}
	l.mu.Lock()
	l.queries = append(l.queries, fmt.Sprintf(format, args...))
	l.mu.Unlock()
}

func (l *sqlCapture) Debug(v ...any)                 {}
func (l *sqlCapture) Debugf(format string, v ...any) {}
func (l *sqlCapture) Error(v ...any)                 {}
func (l *sqlCapture) Errorf(format string, v ...any) {}
func (l *sqlCapture) Info(v ...any)                  {}
func (l *sqlCapture) Warn(v ...any)                  {}
func (l *sqlCapture) Warnf(format string, v ...any)  {}
func (l *sqlCapture) Level() core.LogLevel           { return core.LOG_INFO }
func (l *sqlCapture) SetLevel(core.LogLevel)         {}
func (l *sqlCapture) ShowSQL(...bool)                {}
func (l *sqlCapture) IsShowSQL() bool                { return true }

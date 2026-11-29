package annotation

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations"
	annotationauthz "github.com/grafana/grafana/pkg/services/annotations/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	grafanaauthz "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/xorm/core"
)

// maxContinueOffset is the largest SQL skip a continue token may request.
// The token is only base64 of "offset/limit", so a caller can otherwise choose
// any positive int64 and the legacy SQL store appends it as OFFSET.
const maxContinueOffset int64 = 10_000

// maxSearchLimit is the largest page size the search and list handlers may
// copy into the annotation query.
const maxSearchLimit int64 = 10_000

// attackerContinueToken is the value a caller can build with no server secret:
// base64("<offset>/<limit>").
func attackerContinueToken(offset, limit int64) string {
	return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%d/%d", offset, limit)))
}

// sqlCapture records statements the xorm engine logs as it executes them.
type sqlCapture struct {
	mu    sync.Mutex
	lines []string
}

func (c *sqlCapture) reset() {
	c.mu.Lock()
	c.lines = nil
	c.mu.Unlock()
}

func (c *sqlCapture) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.lines, "\n")
}

func (c *sqlCapture) record(format string, args ...any) {
	c.mu.Lock()
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
	c.mu.Unlock()
}

func (c *sqlCapture) Debug(...any)                  {}
func (c *sqlCapture) Debugf(string, ...any)         {}
func (c *sqlCapture) Error(...any)                  {}
func (c *sqlCapture) Errorf(string, ...any)         {}
func (c *sqlCapture) Info(v ...any)                 { c.record("%s", fmt.Sprint(v...)) }
func (c *sqlCapture) Infof(format string, v ...any) { c.record(format, v...) }
func (c *sqlCapture) Warn(...any)                   {}
func (c *sqlCapture) Warnf(string, ...any)          {}
func (c *sqlCapture) Level() core.LogLevel          { return core.LOG_INFO }
func (c *sqlCapture) SetLevel(core.LogLevel)        {}
func (c *sqlCapture) ShowSQL(...bool)               {}
func (c *sqlCapture) IsShowSQL() bool               { return true }

var _ core.ILogger = (*sqlCapture)(nil)

type legacySQLStack struct {
	adapter *sqlAdapter
	store   Store
	queries *sqlCapture
	user    *identity.StaticRequester
}

func newLegacySQLStack(t *testing.T, user *identity.StaticRequester) *legacySQLStack {
	t.Helper()

	db := sqlstore.NewTestStore(t)
	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 500

	queries := &sqlCapture{}
	db.GetEngine().SetLogger(queries)
	db.GetEngine().ShowSQL(true)

	features := featuremgmt.WithFeatures()
	xormStore := annotationsimpl.NewXormStore(cfg, log.New("annotation.test"), db, tagimpl.ProvideService(db), prometheus.NewRegistry())
	dash := dashboards.NewFakeDashboardService(t)
	dash.On("SearchDashboards", mock.Anything, mock.Anything).Return(model.HitList{{UID: "dash", ID: 7}}, nil).Maybe()
	repo := annotationsimpl.NewRepositoryImpl(
		annotationauthz.NewAuthService(db, features, dash, cfg),
		features,
		xormStore,
		xormStore,
	)
	adapter := NewSQLAdapter(repo, nil, annotations.CleanupSettings{})
	return &legacySQLStack{
		adapter: adapter,
		store:   newInstrumentedStore(adapter, testTracer, ProvideMetrics(nil), log.NewNopLogger()),
		queries: queries,
		user:    user,
	}
}

func (s *legacySQLStack) ctx(t *testing.T) context.Context {
	t.Helper()
	ctx := identity.WithRequester(t.Context(), s.user)
	return k8srequest.WithNamespace(ctx, "default")
}

func viewerUser() *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      claims.TypeUser,
		UserID:    2,
		OrgID:     1,
		Namespace: "default",
		Login:     "viewer",
		Permissions: map[int64]map[string][]string{
			1: {accesscontrol.ActionAnnotationsRead: {accesscontrol.ScopeAnnotationsAll}},
		},
	}
}

func signedInUserWithoutAnnotationRead() *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      claims.TypeUser,
		UserID:    3,
		OrgID:     1,
		Namespace: "default",
		Login:     "nobody",
	}
}

func (s *legacySQLStack) seed(t *testing.T, dashboardUID string, epochs ...int64) {
	t.Helper()
	ctx := s.ctx(t)
	for i, epoch := range epochs {
		item := &annotations.Item{
			OrgID:        1,
			Text:         fmt.Sprintf("note-%d", i),
			Epoch:        epoch,
			EpochEnd:     epoch,
			DashboardUID: dashboardUID,
		}
		if dashboardUID != "" {
			item.DashboardID = 7
		}
		require.NoError(t, s.adapter.repo.Save(ctx, item))
	}
	s.queries.reset()
}

func (s *legacySQLStack) search(t *testing.T, values url.Values) (*annotationV0.AnnotationList, error) {
	t.Helper()
	handler := newSearchHandler(
		s.store,
		testTracer,
		&fakeAccessClient{fn: func(claims.BatchCheckItem) bool { return true }},
		newFakeFolderResolver(nil),
		ProvideMetrics(nil),
		log.NewNopLogger(),
	)
	u := &url.URL{Path: "/apis/annotation.grafana.app/v0alpha1/namespaces/default/search", RawQuery: values.Encode()}
	writer := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
	err := handler(s.ctx(t), writer, &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: "default"},
		URL:                u,
		Method:             http.MethodGet,
	})
	if err != nil {
		return nil, err
	}
	var list annotationV0.AnnotationList
	require.NoError(t, json.Unmarshal(writer.body.Bytes(), &list))
	return &list, nil
}

func assertHugeOffsetRefused(t *testing.T, queries *sqlCapture, err error, offset int64) {
	t.Helper()
	executed := queries.text()
	needle := fmt.Sprintf("OFFSET %d", offset)
	if strings.Contains(executed, needle) {
		t.Fatalf("annotation query ran with caller-chosen offset %d before the request was refused\nSQL:\n%s\nerr: %v", offset, executed, err)
	}
	if err == nil {
		t.Fatalf("unsigned continue offset %d was accepted; executed SQL:\n%s", offset, executed)
	}
}

func TestSignedInUserCanReachAnnotationSearch(t *testing.T) {
	chain := grafanaauthz.NewGrafanaBuiltInSTAuthorizer()
	chain.Register(schema.GroupVersion{Group: "annotation.grafana.app", Version: "v0alpha1"}, (&AppInstaller{}).GetAuthorizer())

	user := viewerUser()
	ctx := identity.WithRequester(t.Context(), user)
	decision, reason, err := chain.Authorize(ctx, authorizer.AttributesRecord{
		User:            user,
		Verb:            "get",
		Namespace:       "default",
		APIGroup:        "annotation.grafana.app",
		APIVersion:      "v0alpha1",
		Resource:        "search",
		ResourceRequest: true,
		Path:            "/apis/annotation.grafana.app/v0alpha1/namespaces/default/search",
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision, "reason: %s", reason)
}

func TestServerIssuedContinueTokenStillPaginates(t *testing.T) {
	stack := newLegacySQLStack(t, viewerUser())
	stack.seed(t, "", 1000, 2000, 3000)

	first, err := stack.search(t, url.Values{"limit": []string{"1"}})
	require.NoError(t, err)
	require.Len(t, first.Items, 1)
	require.NotEmpty(t, first.Continue)

	second, err := stack.search(t, url.Values{
		"limit":    []string{"1"},
		"continue": []string{first.Continue},
	})
	require.NoError(t, err)
	require.Len(t, second.Items, 1)
	require.NotEqual(t, first.Items[0].Name, second.Items[0].Name)
}

func TestUnsignedContinueOffsetReachesAnnotationSQL(t *testing.T) {
	offsets := []int64{maxContinueOffset + 1, 10_000_000, int64(1) << 32, math.MaxInt64}

	t.Run("search", func(t *testing.T) {
		for _, offset := range offsets {
			t.Run(fmt.Sprintf("offset_%d", offset), func(t *testing.T) {
				stack := newLegacySQLStack(t, viewerUser())
				stack.seed(t, "", 1000, 2000, 3000)
				stack.queries.reset()
				_, err := stack.search(t, url.Values{
					"limit":    []string{"1"},
					"continue": []string{attackerContinueToken(offset, 1)},
				})
				assertHugeOffsetRefused(t, stack.queries, err, offset)
			})
		}
	})

	t.Run("search without annotations read", func(t *testing.T) {
		stack := newLegacySQLStack(t, signedInUserWithoutAnnotationRead())
		stack.seed(t, "", 1000, 2000, 3000)
		_, err := stack.search(t, url.Values{
			"limit":    []string{"1"},
			"continue": []string{attackerContinueToken(math.MaxInt64, 1)},
		})
		assertHugeOffsetRefused(t, stack.queries, err, math.MaxInt64)
	})

	t.Run("search scoped to a dashboard", func(t *testing.T) {
		stack := newLegacySQLStack(t, viewerUser())
		stack.seed(t, "dash", 1000, 2000, 3000)
		_, err := stack.search(t, url.Values{
			"limit":        []string{"1"},
			"dashboardUID": []string{"dash"},
			"continue":     []string{attackerContinueToken(math.MaxInt64, 1)},
		})
		assertHugeOffsetRefused(t, stack.queries, err, math.MaxInt64)
	})

	t.Run("sql adapter", func(t *testing.T) {
		stack := newLegacySQLStack(t, viewerUser())
		stack.seed(t, "", 1000, 2000, 3000)
		_, err := stack.adapter.List(stack.ctx(t), "default", ListOptions{
			Limit:    1,
			Continue: attackerContinueToken(math.MaxInt64, 1),
		})
		assertHugeOffsetRefused(t, stack.queries, err, math.MaxInt64)
	})

	t.Run("kubernetes list", func(t *testing.T) {
		stack := newLegacySQLStack(t, viewerUser())
		stack.seed(t, "", 1000, 2000, 3000)
		lister := newTestAdapter(stack.store, &fakeAccessClient{fn: func(claims.BatchCheckItem) bool { return true }})
		_, err := lister.List(stack.ctx(t), &internalversion.ListOptions{
			Limit:    1,
			Continue: attackerContinueToken(math.MaxInt64, 1),
		})
		assertHugeOffsetRefused(t, stack.queries, err, math.MaxInt64)
	})
}

func TestSearchLimitIsCappedBeforeSQL(t *testing.T) {
	stack := newLegacySQLStack(t, viewerUser())
	stack.seed(t, "", 1000, 2000, 3000)

	huge := int64(1_000_000_000)
	_, err := stack.search(t, url.Values{"limit": []string{fmt.Sprintf("%d", huge)}})
	executed := stack.queries.text()
	if strings.Contains(executed, fmt.Sprintf("LIMIT %d", huge)) || strings.Contains(executed, fmt.Sprintf("LIMIT %d", huge+1)) {
		t.Fatalf("annotation query ran with caller-chosen limit %d\nSQL:\n%s\nerr: %v", huge, executed, err)
	}
	if err == nil && strings.Contains(executed, "FROM annotation") && !strings.Contains(executed, "LIMIT ") {
		t.Fatalf("annotation query ran without a limit\nSQL:\n%s", executed)
	}
	if err == nil {
		for _, line := range strings.Split(executed, "\n") {
			if !strings.Contains(line, "LIMIT ") {
				continue
			}
			limit := limitFromSQL(t, line)
			require.LessOrEqual(t, limit, maxSearchLimit+1, "SQL limit exceeds the search cap: %s", line)
		}
	}
}

func limitFromSQL(t *testing.T, line string) int64 {
	t.Helper()
	idx := strings.Index(line, "LIMIT ")
	require.GreaterOrEqual(t, idx, 0)
	rest := strings.TrimSpace(line[idx+len("LIMIT "):])
	field := rest
	if sp := strings.IndexAny(rest, " \n"); sp >= 0 {
		field = rest[:sp]
	}
	var n int64
	_, err := fmt.Sscan(field, &n)
	require.NoError(t, err, "parse limit from %q", line)
	return n
}

func TestPostgresListRejectsUnsignedHugeOffset(t *testing.T) {
	var store *PostgreSQLStore
	defer func() {
		if rec := recover(); rec != nil {
			t.Fatalf("postgres annotation list reached the query with an unsigned huge offset: %v", rec)
		}
	}()

	_, err := store.List(t.Context(), "default", ListOptions{
		Limit:    1,
		Continue: attackerContinueToken(math.MaxInt64, 1),
	})
	require.Error(t, err)

	_, err = store.List(t.Context(), "default", ListOptions{
		Limit:    1,
		Continue: attackerContinueToken(10_000_000, 1),
	})
	require.Error(t, err)
}

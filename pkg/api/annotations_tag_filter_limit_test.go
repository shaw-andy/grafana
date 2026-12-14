package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/xorm/core"
	"github.com/grafana/grafana/pkg/web"
)

// TestGetAnnotationsBoundsTagFilters covers the legacy annotation search, which
// copies every tags query parameter into the same SQL store as the app-platform
// search route. Two oversized requests must be refused, or must produce the same
// bounded tag disjunction in the annotation query.
func TestGetAnnotationsBoundsTagFilters(t *testing.T) {
	sqlStore := db.NewTestStore(t)
	capture := &annotationSQLCapture{}
	sqlStore.GetEngine().SetLogger(capture)

	xormStore := annotationsimpl.NewXormStore(setting.NewCfg(), log.NewNopLogger(), sqlStore, tagimpl.ProvideService(sqlStore), nil)
	repo := annotationsimpl.NewRepositoryImpl(nil, featuremgmt.WithFeatures(), xormStore, xormStore)
	hs := &HTTPServer{annotationsRepo: repo}

	const smaller = 1024
	const larger = 2048
	first := getAnnotationsWithTags(t, hs, capture, smaller)
	second := getAnnotationsWithTags(t, hs, capture, larger)

	require.Equal(t, first.orClauses, second.orClauses, "SQL tag disjunctions scaled with the request (%d vs %d)", first.orClauses, second.orClauses)
	require.Less(t, first.orClauses, smaller, "the legacy SQL store built one OR clause per supplied tag")
	for _, outcome := range []annotationSearchOutcome{first, second} {
		if outcome.status < 400 {
			require.True(t, outcome.sawQuery, "a search that was not refused must reach the annotation database")
		}
	}
}

type annotationSearchOutcome struct {
	status    int
	orClauses int
	sawQuery  bool
}

func getAnnotationsWithTags(t *testing.T, hs *HTTPServer, capture *annotationSQLCapture, n int) annotationSearchOutcome {
	t.Helper()
	capture.reset()

	params := url.Values{"tags": distinctAnnotationTags(n)}
	req := httptest.NewRequest(http.MethodGet, "/api/annotations?"+params.Encode(), nil)
	resp := hs.GetAnnotations(&contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: &user.SignedInUser{OrgID: 1, UserID: 1},
		Logger:       log.NewNopLogger(),
		IsSignedIn:   true,
	})

	queries := capture.snapshot()
	return annotationSearchOutcome{
		status:    resp.Status(),
		orClauses: annotationTagDisjunctions(queries),
		sawQuery:  annotationQueryRan(queries),
	}
}

func distinctAnnotationTags(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("t%d", i)
	}
	return out
}

func annotationTagDisjunctions(queries []string) int {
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

func annotationQueryRan(queries []string) bool {
	for _, query := range queries {
		if strings.Contains(strings.ToLower(query), "from annotation") {
			return true
		}
	}
	return false
}

type annotationSQLCapture struct {
	mu      sync.Mutex
	queries []string
}

func (l *annotationSQLCapture) reset() {
	l.mu.Lock()
	l.queries = nil
	l.mu.Unlock()
}

func (l *annotationSQLCapture) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.queries))
	copy(out, l.queries)
	return out
}

func (l *annotationSQLCapture) Infof(format string, args ...any) {
	if !strings.Contains(format, "[SQL]") {
		return
	}
	l.mu.Lock()
	l.queries = append(l.queries, fmt.Sprintf(format, args...))
	l.mu.Unlock()
}

func (l *annotationSQLCapture) Debug(v ...any)                 {}
func (l *annotationSQLCapture) Debugf(format string, v ...any) {}
func (l *annotationSQLCapture) Error(v ...any)                 {}
func (l *annotationSQLCapture) Errorf(format string, v ...any) {}
func (l *annotationSQLCapture) Info(v ...any)                  {}
func (l *annotationSQLCapture) Warn(v ...any)                  {}
func (l *annotationSQLCapture) Warnf(format string, v ...any)  {}
func (l *annotationSQLCapture) Level() core.LogLevel           { return core.LOG_INFO }
func (l *annotationSQLCapture) SetLevel(core.LogLevel)         {}
func (l *annotationSQLCapture) ShowSQL(...bool)                {}
func (l *annotationSQLCapture) IsShowSQL() bool                { return true }

package libraryelements

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util/xorm"
	"github.com/grafana/grafana/pkg/util/xorm/core"
	"github.com/grafana/grafana/pkg/web"
)

// maxBoundedLibraryElementPage is the largest page this service already uses for
// its own callers. A list request must not ask the database for more full panel
// models than that, no matter what perPage the caller sends.
const maxBoundedLibraryElementPage = 1000

func TestViewerLibraryElementListDoesNotApplyUnboundedPageSize(t *testing.T) {
	const attackerPerPage = 1000000000

	testScenario(t, "a viewer cannot make the library element list load an unbounded page of panel models", func(t *testing.T, sc scenarioContext) {
		for i, name := range []string{"Panel A", "Panel B"} {
			// nolint:staticcheck
			command := getCreateCommandWithModel(sc.folder.ID, sc.folder.UID, name, model.PanelElement, []byte(fmt.Sprintf(`{
				"type": "text",
				"title": %q,
				"description": "page-size-marker-%d",
				"options": {"content": "library panel model body"}
			}`, name, i)))
			sc.reqContext.Req.Body = mockRequestBody(command)
			resp := sc.service.createHandler(sc.reqContext)
			require.Equal(t, http.StatusOK, resp.Status())
		}

		viewer := viewerWithLibraryPanelRead()
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/library-elements?perPage=%d&page=1", attackerPerPage), nil)
		req = req.WithContext(identity.WithRequester(req.Context(), &viewer))
		sc.reqContext.Context = &web.Context{Req: req}
		sc.reqContext.SignedInUser = &viewer
		sc.reqContext.IsSignedIn = true

		// The list route authorizes library.panels:read with no resource scope.
		// The built-in Viewer grant is that action on the general folder, which satisfies it.
		allowed, err := sc.service.AccessControl.Evaluate(req.Context(), &viewer, accesscontrol.EvalPermission(ActionLibraryPanelsRead))
		require.NoError(t, err)
		require.True(t, allowed)

		capture := &sqlCapture{}
		engine := sc.sqlStore.GetEngine()
		engine.SetLogger(capture)
		engine.ShowSQL(true)
		t.Cleanup(func() {
			engine.ShowSQL(false)
			engine.SetLogger(xorm.DiscardLogger{})
		})

		resp := sc.service.getAllHandler(sc.reqContext)
		limits := limitsOnModelSelects(capture.statements())

		if resp.Status() != http.StatusOK {
			require.GreaterOrEqual(t, resp.Status(), http.StatusBadRequest)
			require.Less(t, resp.Status(), http.StatusInternalServerError)
			for _, limit := range limits {
				require.LessOrEqual(t, limit, maxBoundedLibraryElementPage)
				require.Less(t, limit, attackerPerPage)
			}
			for _, statement := range capture.statements() {
				require.NotContains(t, statement, strconv.Itoa(attackerPerPage))
			}
			return
		}

		require.NotEmpty(t, limits, "a successful list must bound the query that reads library panel models")
		for _, limit := range limits {
			require.LessOrEqual(t, limit, maxBoundedLibraryElementPage)
			require.Less(t, limit, attackerPerPage)
		}
		for _, statement := range capture.statements() {
			if strings.Contains(statement, "le.model") {
				require.NotContains(t, statement, strconv.Itoa(attackerPerPage))
			}
		}
	})
}

func viewerWithLibraryPanelRead() user.SignedInUser {
	return user.SignedInUser{
		UserID:  2,
		OrgID:   1,
		OrgRole: org.RoleViewer,
		Login:   "viewer",
		Name:    "Viewer",
		Permissions: map[int64]map[string][]string{
			1: {
				ActionLibraryPanelsRead: {
					folder.ScopeFoldersProvider.GetResourceScopeUID(accesscontrol.GeneralFolderUID),
				},
			},
		},
	}
}

var limitClause = regexp.MustCompile(`(?i)\bLIMIT\s+(\d+)`)

func limitsOnModelSelects(statements []string) []int {
	var limits []int
	for _, statement := range statements {
		if !strings.Contains(statement, "le.model") {
			continue
		}
		for _, match := range limitClause.FindAllStringSubmatch(statement, -1) {
			limit, err := strconv.Atoi(match[1])
			if err != nil {
				continue
			}
			limits = append(limits, limit)
		}
	}
	return limits
}

type sqlCapture struct {
	mu    sync.Mutex
	sqls  []string
	show  bool
	level core.LogLevel
}

func (s *sqlCapture) statements() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.sqls))
	copy(out, s.sqls)
	return out
}

func (s *sqlCapture) record(format string, args ...any) {
	s.mu.Lock()
	s.sqls = append(s.sqls, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *sqlCapture) Debug(v ...any)                 {}
func (s *sqlCapture) Debugf(format string, v ...any) {}
func (s *sqlCapture) Error(v ...any)                 {}
func (s *sqlCapture) Errorf(format string, v ...any) {}
func (s *sqlCapture) Info(v ...any)                  {}
func (s *sqlCapture) Infof(format string, v ...any)  { s.record(format, v...) }
func (s *sqlCapture) Warn(v ...any)                  {}
func (s *sqlCapture) Warnf(format string, v ...any)  {}

func (s *sqlCapture) Level() core.LogLevel     { return s.level }
func (s *sqlCapture) SetLevel(l core.LogLevel) { s.level = l }
func (s *sqlCapture) ShowSQL(show ...bool) {
	if len(show) == 0 {
		s.show = true
		return
	}
	s.show = show[0]
}
func (s *sqlCapture) IsShowSQL() bool { return true }

package frontend

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/api"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	bootSessionCookieName  = "grafana_session"
	bootSessionPlaceholder = "placeholder-session"
	bootSessionUserID      = int64(42)
	bootSessionHomeOrgID   = int64(1)
	bootSessionOtherOrgID  = int64(7)
)

// backendPathPattern is the path filter the frontend-service dev proxy uses to
// send a request to the API process. Other paths, including the public
// dashboard page, are served by the frontend service.
var backendPathPattern = regexp.MustCompile(`^/(api|apis|avatar|bootdata|render|logout|public/plugins|public/openapi3|public/api-merged|goto|swagger|openapi/v3)`)

func TestPublicDashboardPageDoesNotControlTheSession(t *testing.T) {
	bootSource := filepath.Join(repoRoot(t), "public", "boot", "index.ts")
	harness := filepath.Join(repoRoot(t), "pkg", "services", "frontend", "testdata", "boot_session_harness.mjs")

	testCases := []struct {
		name    string
		segment string
	}{
		{
			name:    "percent-encoded parent directories that decode to logout",
			segment: "%2e%2e%2f%2e%2e%2flogout",
		},
		{
			name:    "percent-encoded parent directories that decode to an organization switch",
			segment: "%2e%2e%2f%2e%2e%2fprofile%2fswitch-org%2f7",
		},
		{
			name:    "access token shaped like a uuid",
			segment: "11111111-1111-1111-1111-111111111111",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			state := &bootSessionState{activeOrgID: bootSessionHomeOrgID}
			server := newBootSessionServer(t, state)
			t.Cleanup(server.Close)

			result := runBootHarness(t, harness, bootSource, server.URL+"/public-dashboards/"+testCase.segment)
			t.Logf("page status %d, boot requests %#v", result.Status, result.Fetches)

			require.False(t, state.sessionRevoked, "opening the public dashboard page revoked the signed-in session")
			require.False(t, state.sessionCookieCleared, "opening the public dashboard page cleared the session cookie")
			require.Equal(t, bootSessionHomeOrgID, state.activeOrgID, "opening the public dashboard page changed the active organization")
		})
	}
}

type bootFetch struct {
	Pathname    string `json:"pathname"`
	Credentials string `json:"credentials"`
	Cookie      bool   `json:"cookie"`
}

type bootHarnessResult struct {
	Status  int         `json:"status"`
	Fetches []bootFetch `json:"fetches"`
}

type bootSessionState struct {
	activeOrgID          int64
	sessionRevoked       bool
	sessionCookieCleared bool
}

type nopUsageStats struct{}

func (nopUsageStats) GetUsageReport(context.Context) (usagestats.Report, error) {
	return usagestats.Report{}, nil
}
func (nopUsageStats) RegisterMetricsFunc(usagestats.MetricsFunc)                   {}
func (nopUsageStats) RegisterSendReportCallback(usagestats.SendReportCallbackFunc) {}
func (nopUsageStats) SetReadyToReport(context.Context)                             {}

func newBootSessionServer(t *testing.T, state *bootSessionState) *httptest.Server {
	t.Helper()

	publicDir := setupTestWebAssets(t)
	cfg := &setting.Cfg{
		Raw:                          ini.Empty(),
		HTTPPort:                     "3000",
		StaticRootPath:               publicDir,
		Env:                          setting.Dev,
		LoginCookieName:              bootSessionCookieName,
		TokenRotationIntervalMinutes: 10,
	}
	frontendService := createTestService(t, cfg)
	frontendMux := web.New()
	frontendService.addMiddlewares(frontendMux)
	frontendService.registerRoutes(frontendMux)

	apiMux := newAPISessionMux(t, cfg, state)

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if backendPathPattern.MatchString(r.URL.EscapedPath()) {
			apiMux.ServeHTTP(w, r)
		} else {
			frontendMux.ServeHTTP(w, r)
		}
		if sessionCookieCleared(w.Header(), bootSessionCookieName) {
			state.sessionCookieCleared = true
		}
	}))
}

func newAPISessionMux(t *testing.T, cfg *setting.Cfg, state *bootSessionState) *web.Mux {
	t.Helper()

	token := &auth.UserToken{
		Id:            1,
		UserId:        bootSessionUserID,
		AuthTokenSeen: true,
		RotatedAt:     time.Now().Unix(),
	}
	tokenService := &authtest.MockUserAuthTokenService{}
	tokenService.On("LookupToken", mock.Anything, bootSessionPlaceholder).Return(token, nil)
	tokenService.On("RevokeToken", mock.Anything, mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		state.sessionRevoked = true
	}).Return(nil)

	authInfo := &authinfotest.FakeService{ExpectedError: user.ErrUserNotFound}
	tracer := tracing.InitializeTracerForTest()
	authnService := authnimpl.ProvideService(cfg, tracer, tokenService, nopUsageStats{}, prometheus.NewRegistry(), authInfo)
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	authnService.RegisterClient(clients.ProvideSession(cfgProvider, tokenService, authInfo, otel.Tracer("boot-session-test")))

	userService := &usertest.MockService{}
	userService.On("Update", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		command := args.Get(1).(*user.UpdateUserCommand)
		if command.OrgID != nil {
			state.activeOrgID = *command.OrgID
		}
	}).Return(nil)

	orgService := &orgtest.MockService{}
	orgService.On("GetUserOrgList", mock.Anything, mock.Anything).Return([]*org.UserOrgDTO{
		{OrgID: bootSessionHomeOrgID},
		{OrgID: bootSessionOtherOrgID},
	}, nil)

	// Logout and ChangeActiveOrgAndRedirectToHome are exported, but the services
	// they call are unexported fields. Set those fields so the handlers that
	// pkg/api registers are the ones this request reaches.
	hs := &api.HTTPServer{Cfg: cfg}
	setUnexported(hs, "log", log.New("boot-session-test"))
	setUnexported(hs, "authnService", authnService)
	setUnexported(hs, "userService", userService)
	setUnexported(hs, "orgService", orgService)

	mux := web.New()
	mux.UseMiddleware(contexthandler.ProvideService(cfg, authnService, featuremgmt.WithFeatures()).Middleware)
	// Same routes as pkg/api/api.go: the signed-in user can log out, and can
	// move into an organization they already belong to.
	mux.Get("/logout", hs.Logout)
	mux.Get("/profile/switch-org/:id", middleware.ReqSignedInNoAnonymous, hs.ChangeActiveOrgAndRedirectToHome)
	return mux
}

func setUnexported(target any, name string, value any) {
	field := reflect.ValueOf(target).Elem().FieldByName(name)
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
}

func runBootHarness(t *testing.T, harness string, bootSource string, pageURL string) bootHarnessResult {
	t.Helper()

	resultFile := filepath.Join(t.TempDir(), "boot-result.json")
	node, err := exec.LookPath("node")
	require.NoError(t, err)

	cmd := exec.Command(node, "--experimental-strip-types", harness, pageURL, bootSource, resultFile)
	cmd.Env = append(os.Environ(), "SESSION_COOKIE="+bootSessionCookieName+"="+bootSessionPlaceholder)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "boot harness failed:\n%s", output)

	raw, err := os.ReadFile(resultFile)
	require.NoError(t, err)
	var result bootHarnessResult
	require.NoError(t, json.Unmarshal(raw, &result))
	return result
}

func sessionCookieCleared(header http.Header, name string) bool {
	for _, line := range header.Values("Set-Cookie") {
		if strings.HasPrefix(line, name+"=") && strings.Contains(line, "Max-Age=0") {
			return true
		}
	}
	return false
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

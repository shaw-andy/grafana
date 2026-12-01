package sync

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/ssosettings/strategies"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// externalSignupEnv is the product path for an external login: real quota, org,
// and user services, then the same post-auth hooks the auth service runs.
type externalSignupEnv struct {
	cfg         *setting.Cfg
	users       user.Service
	orgs        org.Service
	quotas      quota.Service
	userSync    *UserSync
	orgSync     *OrgSync
	allowSignUp bool
	mainOrgID   int64
	autoRole    org.RoleType
}

func TestIntegrationExternalSignUpBypassesOrgUserQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newExternalSignupEnv(t, nil)
	fillOrgToUserLimit(t, env, env.mainOrgID)

	before, limit := orgUserUsage(t, env.quotas, env.mainOrgID)
	require.Equal(t, limit, before)
	require.Greater(t, limit, int64(0))

	loginName := "external-over-cap"
	err := env.login(t, env.githubIdentity(t, loginName, loginName+"@example.com", "github-over-cap", true))
	require.Error(t, err)
	require.ErrorIs(t, env.lookup(t, loginName), user.ErrUserNotFound)

	after, _ := orgUserUsage(t, env.quotas, env.mainOrgID)
	require.Equal(t, before, after, "rejected sign-up must not add an organization member")
}

func TestIntegrationExternalSignUpUnderOrgQuotaAssignsAutoRole(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newExternalSignupEnv(t, nil)
	used, limit := orgUserUsage(t, env.quotas, env.mainOrgID)
	require.Less(t, used, limit)

	loginName := "external-under-cap"
	id := env.githubIdentity(t, loginName, loginName+"@example.com", "github-under-cap", true)
	require.NoError(t, env.login(t, id))

	created := env.mustUser(t, loginName)
	memberships := env.memberships(t, created.ID)
	require.Len(t, memberships, 1)
	require.Equal(t, env.mainOrgID, memberships[0].OrgID)
	require.Equal(t, env.autoRole, memberships[0].Role)
}

func TestIntegrationExternalSignUpWithoutMappedRolesBypassesOrgUserQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newExternalSignupEnv(t, nil)
	fillOrgToUserLimit(t, env, env.mainOrgID)
	before, _ := orgUserUsage(t, env.quotas, env.mainOrgID)

	// skip_org_role_sync leaves OrgRoles empty. The OAuth client then leaves
	// SyncOrgRoles unset, and user creation inserts the organization membership
	// itself instead of the later org-role hook.
	loginName := "external-no-roles"
	id := env.githubIdentity(t, loginName, loginName+"@example.com", "github-no-roles", false)
	err := env.userSync.SyncUserHook(context.Background(), id, nil)
	require.Error(t, err)
	require.ErrorIs(t, env.lookup(t, loginName), user.ErrUserNotFound)

	after, _ := orgUserUsage(t, env.quotas, env.mainOrgID)
	require.Equal(t, before, after)
}

func TestIntegrationExternalSignUpChecksTheOrganizationItJoins(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newExternalSignupEnv(t, nil)
	fullOrg := env.orgAtUserLimit(t, "Full Org")
	openOrg := env.mainOrgID
	openBefore, openLimit := orgUserUsage(t, env.quotas, openOrg)
	require.Less(t, openBefore, openLimit)
	fullBefore, fullLimit := orgUserUsage(t, env.quotas, fullOrg)
	require.Equal(t, fullLimit, fullBefore)

	// A quota check that resolves the auto-assigned organization, then lets user
	// creation resolve it again, joins the organization selected the second time.
	// The second resolution is moved onto an organization that is already full.
	env.userSync.quotaService = &retargetAfterOrgQuotaCheck{
		Service:   env.quotas,
		cfg:       env.cfg,
		nextOrgID: int(fullOrg),
	}

	loginName := "external-retarget"
	id := env.githubIdentity(t, loginName, loginName+"@example.com", "github-retarget", false)
	require.NoError(t, env.userSync.SyncUserHook(context.Background(), id, nil))

	// The organization that was under the cap at the start is the one a single
	// resolution assigns. Joining the full organization, or refusing because a
	// second resolution saw it, means the check and the insert did not use the
	// same organization.
	created := env.mustUser(t, loginName)
	memberships := env.memberships(t, created.ID)
	require.Len(t, memberships, 1)
	require.Equal(t, openOrg, memberships[0].OrgID)
	require.Equal(t, env.autoRole, memberships[0].Role)

	fullAfter, _ := orgUserUsage(t, env.quotas, fullOrg)
	require.Equal(t, fullBefore, fullAfter)
}

func TestIntegrationExternalSignUpEnforcesGlobalUserQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	globalLimit := int64(1)
	env := newExternalSignupEnv(t, &globalLimit)
	used, limit := globalUserUsage(t, env.quotas)
	require.Equal(t, globalLimit, limit)
	require.GreaterOrEqual(t, used, limit)

	loginName := "external-global-cap"
	err := env.login(t, env.githubIdentity(t, loginName, loginName+"@example.com", "github-global-cap", true))
	require.Error(t, err)
	require.ErrorIs(t, env.lookup(t, loginName), user.ErrUserNotFound)
}

// retargetAfterOrgQuotaCheck moves auto-assignment after an organization-scoped
// quota check returns. A sign-up that looks the target organization up once for
// the check and again for the insert then joins the organization that is full.
type retargetAfterOrgQuotaCheck struct {
	quota.Service
	cfg       *setting.Cfg
	nextOrgID int
	armed     bool
}

func (s *retargetAfterOrgQuotaCheck) CheckQuotaReached(ctx context.Context, target quota.TargetSrv, params *quota.ScopeParameters) (bool, error) {
	reached, err := s.Service.CheckQuotaReached(ctx, target, params)
	if !s.armed && params != nil && params.OrgID != 0 {
		s.cfg.AutoAssignOrgId = s.nextOrgID
		s.armed = true
	}
	return reached, err
}

func newExternalSignupEnv(t *testing.T, globalUserLimit *int64) *externalSignupEnv {
	t.Helper()
	provider.UsingFlags(t, defaultFeatureFlags)

	cfg := loadSignupConfig(t)
	if globalUserLimit != nil {
		cfg.Quota.Global.User = *globalUserLimit
	}
	require.True(t, cfg.Quota.Enabled)
	require.Equal(t, int64(10), cfg.Quota.Org.User)
	require.True(t, cfg.AutoAssignOrg)
	require.Equal(t, string(org.RoleViewer), cfg.AutoAssignOrgRole)

	// NewTestStore creates the database section itself.
	cfg.Raw.DeleteSection("database")
	store := db.NewTestStore(t, sqlstore.WithCfg(cfg))
	sqlstore.SeedDefaultOrgAndUser(t, store)

	ctx := context.Background()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(ctx, legacysql.NewDatabaseProvider(store), cfgProvider)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(store), cfg, quotaService)
	require.NoError(t, err)
	userService, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(store), orgService, cfg, nil, nil,
		tracing.InitializeTracerForTest(), quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	secretsSvc := fakes.NewFakeSecretsService()
	authStore, err := authinfoimpl.ProvideStore(ctx, legacysql.NewDatabaseProvider(store), secretsSvc)
	require.NoError(t, err)
	authInfo := authinfoimpl.ProvideService(authStore, remotecache.NewFakeCacheStorage(), secretsSvc)
	userSync := ProvideUserSync(
		userService, &authinfoimpl.OSSUserProtectionImpl{}, authInfo, quotaService,
		tracing.InitializeTracerForTest(), featuremgmt.WithFeatures(), cfg, nil,
	)
	orgSync := ProvideOrgSync(userService, orgService, nil, cfg, tracing.InitializeTracerForTest())

	allowSignUp := githubSignupAllowed(t, cfgProvider)
	require.True(t, allowSignUp, "shipped GitHub auth.allow_sign_up stays on when the provider is enabled")

	admin, err := userService.GetByLogin(ctx, &user.GetUserByLoginQuery{LoginOrEmail: cfg.AdminUser})
	require.NoError(t, err)

	return &externalSignupEnv{
		cfg:         cfg,
		users:       userService,
		orgs:        orgService,
		quotas:      quotaService,
		userSync:    userSync,
		orgSync:     orgSync,
		allowSignUp: allowSignUp,
		mainOrgID:   admin.OrgID,
		autoRole:    org.RoleType(cfg.AutoAssignOrgRole),
	}
}

func loadSignupConfig(t *testing.T) *setting.Cfg {
	t.Helper()

	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", ".."))

	overlay := filepath.Join(t.TempDir(), "custom.ini")
	// Enable quotas and GitHub without replacing the shipped limit or sign-up flag.
	body := "[quota]\nenabled = true\n\n[auth.github]\nenabled = true\n"
	require.NoError(t, os.WriteFile(overlay, []byte(body), 0o600))

	cfg := setting.NewCfg()
	require.NoError(t, cfg.Load(setting.CommandLineArgs{
		HomePath: root,
		Config:   overlay,
	}))
	if cfg.Quota.Global.User >= 0 {
		t.Fatalf("shipped global user quota is unlimited, got %d", cfg.Quota.Global.User)
	}
	return cfg
}

func githubSignupAllowed(t *testing.T, cfgProvider configprovider.ConfigProvider) bool {
	t.Helper()

	settings, err := strategies.NewOAuthStrategy(cfgProvider).GetProviderConfig(context.Background(), social.GitHubProviderName)
	require.NoError(t, err)
	require.Equal(t, true, settings["enabled"])
	require.Equal(t, true, settings["allow_sign_up"])

	info, err := connectors.CreateOAuthInfoFromKeyValues(settings)
	require.NoError(t, err)
	provider, err := connectors.NewGitHubProvider(
		context.Background(), info, cfgProvider, nil, nil, featuremgmt.WithFeatures(),
	)
	require.NoError(t, err)
	return provider.IsSignupAllowed()
}

func (e *externalSignupEnv) githubIdentity(t *testing.T, loginName, email, authID string, mappedRoles bool) *authn.Identity {
	t.Helper()

	var roles map[int64]org.RoleType
	if mappedRoles {
		mapper := connectors.ProvideOrgRoleMapper(mustConfig(t, e.cfg), e.orgs)
		mapped, err := mapper.MapOrgRolesContext(
			context.Background(),
			connectors.NewMappingConfiguration(nil, false),
			nil,
			"",
		)
		require.NoError(t, err)
		require.Equal(t, map[int64]org.RoleType{e.mainOrgID: e.autoRole}, mapped)
		roles = mapped
	}

	return &authn.Identity{
		Login:           loginName,
		Email:           email,
		Name:            loginName,
		AuthenticatedBy: login.GithubAuthModule,
		AuthID:          authID,
		OrgRoles:        roles,
		ClientParams: authn.ClientParams{
			SyncUser:        true,
			SyncTeams:       true,
			FetchSyncedUser: true,
			SyncPermissions: true,
			AllowSignUp:     e.allowSignUp,
			SyncOrgRoles:    len(roles) > 0,
		},
	}
}

func (e *externalSignupEnv) login(t *testing.T, id *authn.Identity) error {
	t.Helper()

	ctx := context.Background()
	if err := e.userSync.SyncUserHook(ctx, id, nil); err != nil {
		return err
	}
	return e.orgSync.SyncOrgRolesHook(ctx, id, nil)
}

func (e *externalSignupEnv) lookup(t *testing.T, loginName string) error {
	t.Helper()
	_, err := e.users.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: loginName})
	return err
}

func (e *externalSignupEnv) mustUser(t *testing.T, loginName string) *user.User {
	t.Helper()
	usr, err := e.users.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: loginName})
	require.NoError(t, err)
	return usr
}

func (e *externalSignupEnv) memberships(t *testing.T, userID int64) []*org.UserOrgDTO {
	t.Helper()
	rows, err := e.orgs.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: userID})
	require.NoError(t, err)
	return rows
}

func (e *externalSignupEnv) orgAtUserLimit(t *testing.T, name string) int64 {
	t.Helper()

	founder, err := e.users.Create(context.Background(), &user.CreateUserCommand{
		Login:        name + "-founder",
		Email:        name + "-founder@example.com",
		SkipOrgSetup: true,
	})
	require.NoError(t, err)
	created, err := e.orgs.CreateWithMember(context.Background(), &org.CreateOrgCommand{
		Name:   name,
		UserID: founder.ID,
	})
	require.NoError(t, err)
	fillOrgToUserLimit(t, e, created.ID)
	return created.ID
}

func fillOrgToUserLimit(t *testing.T, env *externalSignupEnv, orgID int64) {
	t.Helper()

	used, limit := orgUserUsage(t, env.quotas, orgID)
	for i := 0; used < limit; i++ {
		require.Less(t, i, int(limit)+1)
		_, err := env.users.Create(context.Background(), &user.CreateUserCommand{
			Login: fmt.Sprintf("fill-%d-%d", orgID, i),
			Email: fmt.Sprintf("fill-%d-%d@example.com", orgID, i),
			OrgID: orgID,
		})
		require.NoError(t, err)
		used, limit = orgUserUsage(t, env.quotas, orgID)
	}
	require.Equal(t, limit, used)
}

func orgUserUsage(t *testing.T, quotas quota.Service, orgID int64) (int64, int64) {
	t.Helper()

	rows, err := quotas.GetQuotasByScope(context.Background(), quota.OrgScope, orgID)
	require.NoError(t, err)
	for _, row := range rows {
		if row.Target == org.OrgUserQuotaTarget {
			return row.Used, row.Limit
		}
	}
	t.Fatal("organization user quota is not registered")
	return 0, 0
}

func globalUserUsage(t *testing.T, quotas quota.Service) (int64, int64) {
	t.Helper()

	rows, err := quotas.GetQuotasByScope(context.Background(), quota.GlobalScope, 0)
	require.NoError(t, err)
	for _, row := range rows {
		if row.Target == user.QuotaTarget {
			return row.Used, row.Limit
		}
	}
	t.Fatal("global user quota is not registered")
	return 0, 0
}

func mustConfig(t *testing.T, cfg *setting.Cfg) configprovider.ConfigProvider {
	t.Helper()
	provider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	return provider
}

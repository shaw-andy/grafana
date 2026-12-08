package serviceregistration

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/auth"
	plugincfg "github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	acdb "github.com/grafana/grafana/pkg/services/accesscontrol/database"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/apikey/apikeyimpl"
	extsvcauthregistry "github.com/grafana/grafana/pkg/services/extsvcauth/registry"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pipeline"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	pluginsettingssvc "github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings/service"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsso"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretsmanager "github.com/grafana/grafana/pkg/services/secrets/manager"
	sa "github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/services/serviceaccounts/extsvcaccounts"
	"github.com/grafana/grafana/pkg/services/serviceaccounts/manager"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

// pluginPermission is the permission an app plugin declares for its managed
// service account. It is a main-organization data permission.
const (
	pluginPermissionAction = "folders:read"
	pluginPermissionScope  = "folders:uid:main-org"
)

// TestIntegrationAppPluginRegistration_OtherOrgDoesNotEnableMainOrgServiceAccount
// follows plugin startup registration after an administrator of a non-main
// organization enables an app. The managed service account is created in the
// main organization and must stay disabled unless that organization enabled the app.
func TestIntegrationAppPluginRegistration_OtherOrgDoesNotEnableMainOrgServiceAccount(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := setupRegistrationEnv(t)
	tracer := tracing.InitializeTracerForTest()
	initPlugin := pipeline.ExternalServiceRegistrationStep(&plugincfg.PluginManagementCfg{}, env.registration, tracer)
	envVars := pluginconfig.NewEnvVarsProvider(&pluginconfig.PluginInstanceCfg{GrafanaAppURL: "http://localhost:3000"}, nil, emptySSOSettings{}, nil)

	t.Run("only another organization has the app enabled", func(t *testing.T) {
		const pluginID = "apponlyotherorg"
		require.NoError(t, env.settings.UpdatePluginSetting(ctx, &pluginsettings.UpdateArgs{
			OrgID:    env.otherOrgID,
			PluginID: pluginID,
			Enabled:  true,
		}))

		account := registerAndLoadMainOrgAccount(t, ctx, env, initPlugin, envVars, pluginID)
		require.Equal(t, env.mainOrgID, account.orgID)
		require.ErrorIs(t, account.missingInOtherOrg, sa.ErrServiceAccountNotFound)
		require.True(t, account.hasPluginPermission)
		require.Equal(t, env.mainOrgID, account.permissionOrgID)
		require.True(t, account.secretIssued)
		require.True(t, account.secretPassedToPluginProcess)
		// The main organization never enabled the app, so its service account must not be able to authenticate.
		require.True(t, account.isDisabled)
	})

	t.Run("startup registration after another organization enables an already created account", func(t *testing.T) {
		const pluginID = "appotherthenrestart"
		first := registerAndLoadMainOrgAccount(t, ctx, env, initPlugin, envVars, pluginID)
		require.True(t, first.isDisabled, "an app with no saved setting is disabled in the main organization")

		require.NoError(t, env.settings.UpdatePluginSetting(ctx, &pluginsettings.UpdateArgs{
			OrgID:    env.otherOrgID,
			PluginID: pluginID,
			Enabled:  true,
		}))

		afterEnable := loadMainOrgAccount(t, ctx, env, pluginID)
		require.True(t, afterEnable.isDisabled, "enabling the app in another organization must not enable the main organization account")

		second := registerAndLoadMainOrgAccount(t, ctx, env, initPlugin, envVars, pluginID)
		require.Equal(t, first.id, second.id)
		require.Equal(t, env.mainOrgID, second.orgID)
		require.ErrorIs(t, second.missingInOtherOrg, sa.ErrServiceAccountNotFound)
		require.True(t, second.hasPluginPermission)
		require.Equal(t, env.mainOrgID, second.permissionOrgID)
		require.True(t, second.secretIssued)
		require.True(t, second.secretPassedToPluginProcess)
		require.True(t, second.isDisabled)
	})

	t.Run("main organization disabled and another organization enabled", func(t *testing.T) {
		const pluginID = "appmaindisabled"
		require.NoError(t, env.settings.UpdatePluginSetting(ctx, &pluginsettings.UpdateArgs{
			OrgID:    env.mainOrgID,
			PluginID: pluginID,
			Enabled:  false,
		}))
		require.NoError(t, env.settings.UpdatePluginSetting(ctx, &pluginsettings.UpdateArgs{
			OrgID:    env.otherOrgID,
			PluginID: pluginID,
			Enabled:  true,
		}))

		account := registerAndLoadMainOrgAccount(t, ctx, env, initPlugin, envVars, pluginID)
		require.Equal(t, env.mainOrgID, account.orgID)
		require.True(t, account.hasPluginPermission)
		require.True(t, account.isDisabled)
	})

	t.Run("another organization enabled before the main organization is disabled", func(t *testing.T) {
		const pluginID = "appotherfirst"
		require.NoError(t, env.settings.UpdatePluginSetting(ctx, &pluginsettings.UpdateArgs{
			OrgID:    env.otherOrgID,
			PluginID: pluginID,
			Enabled:  true,
		}))
		require.NoError(t, env.settings.UpdatePluginSetting(ctx, &pluginsettings.UpdateArgs{
			OrgID:    env.mainOrgID,
			PluginID: pluginID,
			Enabled:  false,
		}))

		account := registerAndLoadMainOrgAccount(t, ctx, env, initPlugin, envVars, pluginID)
		require.Equal(t, env.mainOrgID, account.orgID)
		require.True(t, account.hasPluginPermission)
		require.True(t, account.isDisabled)
	})

	t.Run("main organization enabled", func(t *testing.T) {
		const pluginID = "appmainenabled"
		require.NoError(t, env.settings.UpdatePluginSetting(ctx, &pluginsettings.UpdateArgs{
			OrgID:    env.mainOrgID,
			PluginID: pluginID,
			Enabled:  true,
		}))

		account := registerAndLoadMainOrgAccount(t, ctx, env, initPlugin, envVars, pluginID)
		require.Equal(t, env.mainOrgID, account.orgID)
		require.ErrorIs(t, account.missingInOtherOrg, sa.ErrServiceAccountNotFound)
		require.True(t, account.hasPluginPermission)
		require.Equal(t, env.mainOrgID, account.permissionOrgID)
		require.True(t, account.secretIssued)
		require.True(t, account.secretPassedToPluginProcess)
		require.False(t, account.isDisabled)
	})
}

type registrationEnv struct {
	store        *sqlstore.SQLStore
	settings     *pluginsettingssvc.Service
	registration *Service
	saSvc        sa.Service
	mainOrgID    int64
	otherOrgID   int64
}

type mainOrgAccount struct {
	id                          int64
	orgID                       int64
	isDisabled                  bool
	missingInOtherOrg           error
	hasPluginPermission         bool
	permissionOrgID             int64
	secretIssued                bool
	secretPassedToPluginProcess bool
}

func setupRegistrationEnv(t *testing.T) *registrationEnv {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.ManagedServiceAccountsEnabled = true
	cfg.AutoAssignOrg = true
	store := db.NewTestStore(t, db.WithCfg(cfg))
	ctx := context.Background()

	quotaSvc := quotatest.New(false, nil)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(store), cfg, quotaSvc)
	require.NoError(t, err)
	mainOrg, err := orgService.CreateWithMember(ctx, &org.CreateOrgCommand{Name: "Main Org"})
	require.NoError(t, err)
	otherOrg, err := orgService.CreateWithMember(ctx, &org.CreateOrgCommand{Name: "Other Org"})
	require.NoError(t, err)

	cfg.AutoAssignOrgId = int(mainOrg.ID)
	require.Equal(t, mainOrg.ID, cfg.DefaultOrgID())

	features := featuremgmt.WithFeatures(featuremgmt.FlagExternalServiceAccounts)
	tracer := tracing.InitializeTracerForTest()
	secretsSvc := secretsmanager.SetupTestService(t, fakes.NewFakeSecretsStore())
	settings := pluginsettingssvc.ProvideService(store, secretsSvc)

	apiKeyService, err := apikeyimpl.ProvideService(legacysql.NewDatabaseProvider(store), cfg, quotaSvc)
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(store), orgService, cfg, nil, nil, tracer,
		quotaSvc, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	acSvc := acimpl.ProvideOSSService(
		cfg, acdb.ProvideService(store), &resourcepermissions.FakeActionSetSvc{},
		localcache.New(0, 0), features, tracer, store, permreg.ProvidePermissionRegistry(), nil,
	)
	saSvc, err := manager.ProvideServiceAccountsService(
		cfg, &usagestats.NoopUsageStats{}, store, apiKeyService, kvstore.ProvideService(store),
		userSvc, orgService, acSvc, &actest.FakePermissionsService{},
		serverlock.ProvideService(legacysql.NewDatabaseProvider(store), tracer),
	)
	require.NoError(t, err)

	extSvc := extsvcaccounts.ProvideExtSvcAccountsService(
		acSvc, cfg, store.Bus(), store, features, nil, saSvc, secretsSvc, tracer,
	)
	registry := extsvcauthregistry.ProvideExtSvcRegistry(
		cfg, extSvc, serverlock.ProvideService(legacysql.NewDatabaseProvider(store), tracer), features,
	)
	registration := ProvideService(cfg, features, registry, settings)

	return &registrationEnv{
		store:        store,
		settings:     settings,
		registration: registration,
		saSvc:        saSvc,
		mainOrgID:    mainOrg.ID,
		otherOrgID:   otherOrg.ID,
	}
}

func registerAndLoadMainOrgAccount(t *testing.T, ctx context.Context, env *registrationEnv, initPlugin func(context.Context, *plugins.Plugin) (*plugins.Plugin, error), envVars *pluginconfig.EnvVarsProvider, pluginID string) mainOrgAccount {
	t.Helper()

	registered, err := initPlugin(ctx, &plugins.Plugin{
		JSONData: plugins.JSONData{
			ID:   pluginID,
			Type: plugins.TypeApp,
			IAM: &auth.IAM{Permissions: []auth.Permission{{
				Action: pluginPermissionAction,
				Scope:  pluginPermissionScope,
			}}},
		},
	})
	require.NoError(t, err)
	require.NotNil(t, registered)
	require.NotNil(t, registered.ExternalService)

	account := loadMainOrgAccount(t, ctx, env, pluginID)
	account.secretIssued = registered.ExternalService.ClientSecret != ""
	account.secretPassedToPluginProcess = envContainsName(envVars.PluginEnvVars(ctx, registered), "GF_PLUGIN_APP_CLIENT_SECRET")
	return account
}

func loadMainOrgAccount(t *testing.T, ctx context.Context, env *registrationEnv, pluginID string) mainOrgAccount {
	t.Helper()

	name := sa.ExtSvcPrefix + pluginID
	id, err := env.saSvc.RetrieveServiceAccountIdByName(ctx, env.mainOrgID, name)
	require.NoError(t, err)
	profile, err := env.saSvc.RetrieveServiceAccount(ctx, &sa.GetServiceAccountQuery{OrgID: env.mainOrgID, ID: id})
	require.NoError(t, err)
	require.Equal(t, env.mainOrgID, profile.OrgId)

	_, missingInOtherOrg := env.saSvc.RetrieveServiceAccountIdByName(ctx, env.otherOrgID, name)
	hasPermission, permissionOrgID := pluginPermissionAssignment(t, ctx, env.store, id)

	return mainOrgAccount{
		id:                  id,
		orgID:               profile.OrgId,
		isDisabled:          profile.IsDisabled,
		missingInOtherOrg:   missingInOtherOrg,
		hasPluginPermission: hasPermission,
		permissionOrgID:     permissionOrgID,
	}
}

func pluginPermissionAssignment(t *testing.T, ctx context.Context, store *sqlstore.SQLStore, serviceAccountID int64) (bool, int64) {
	t.Helper()

	type row struct {
		Action string `xorm:"action"`
		Scope  string `xorm:"scope"`
		OrgID  int64  `xorm:"org_id"`
	}
	var rows []row
	err := store.WithDbSession(ctx, func(sess *db.Session) error {
		return sess.SQL(`
			SELECT permission.action AS action, permission.scope AS scope, user_role.org_id AS org_id
			FROM permission
			INNER JOIN user_role ON user_role.role_id = permission.role_id
			WHERE user_role.user_id = ?`, serviceAccountID).Find(&rows)
	})
	require.NoError(t, err)

	for _, granted := range rows {
		if granted.Action == pluginPermissionAction && granted.Scope == pluginPermissionScope {
			return true, granted.OrgID
		}
	}
	return false, 0
}

type emptySSOSettings struct{}

func (emptySSOSettings) GetForProvider(context.Context, string) (*pluginsso.Settings, error) {
	return &pluginsso.Settings{Values: map[string]any{}}, nil
}

func envContainsName(vars []string, name string) bool {
	prefix := name + "="
	for _, envVar := range vars {
		if strings.HasPrefix(envVar, prefix) && len(envVar) > len(prefix) {
			return true
		}
	}
	return false
}

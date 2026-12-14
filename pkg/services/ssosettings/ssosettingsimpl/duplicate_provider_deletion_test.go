package ssosettingsimpl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/socialimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	secretsFakes "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/supportbundles/bundleregistry"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	overlappingClientIDA = "client-id-a"
	overlappingClientIDB = "client-id-b"
	// Obvious placeholders. These are not real credentials.
	overlappingSecretA = "client-secret-placeholder-a"
	overlappingSecretB = "client-secret-placeholder-b"
	overlappingRoleA   = "role-mapping-a"
	overlappingRoleB   = "role-mapping-b"
)

// TestIntegrationOverlappingSSOSavesDoNotSurviveOneDelete forces two authorized
// first-time saves of the same provider to both pass the "no live row" check
// before either insert, then issues the single delete an administrator uses to
// turn that provider off. Login must not keep using either save.
func TestIntegrationOverlappingSSOSavesDoNotSurviveOneDelete(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// PUT and PATCH are the two write APIs. Both end in the same store upsert.
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		t.Run(method, func(t *testing.T) {
			ctx := context.Background()
			env := setupOverlappingSSOEnv(t)
			writer := signedInSettingsWriter()

			release := holdConflictingWriter(t, ctx, env.sqlStore)
			defer release()

			var wg sync.WaitGroup
			saveErrs := make([]error, 2)
			wg.Add(2)
			for i, settings := range []map[string]any{firstSaveSettings(), secondSaveSettings()} {
				go func() {
					defer wg.Done()
					saveErrs[i] = saveProvider(ctx, env.service, method, social.GitHubProviderName, settings, writer)
				}()
			}

			// Both saves must still be inside the store while inserts are blocked.
			// A fix that looks up the live row again and then inserts still overlaps here.
			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()
			select {
			case <-done:
				release()
				t.Fatal("saves finished while inserts were blocked, so the existence check and the insert were not overlapped")
			case <-time.After(500 * time.Millisecond):
			}
			release()

			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("timed out waiting for overlapping saves to finish")
			}

			for _, err := range saveErrs {
				// A duplicate-key error from one of the two saves is a successful fix.
				// Any other error means the save never reached the store.
				if err != nil {
					t.Logf("overlapping save returned: %v", err)
				}
			}

			deleteStatus := deleteSSOSettings(t, env.server, social.GitHubProviderName, writer)
			require.Contains(t, []int{http.StatusNoContent, http.StatusNotFound}, deleteStatus)

			assertProviderCannotSignIn(t, ctx, env, social.GitHubProviderName)
		})
	}
}

func assertProviderCannotSignIn(t *testing.T, ctx context.Context, env overlappingSSOEnv, provider string) {
	t.Helper()

	require.False(t, env.oauth.IsEnabled(ctx), "oauth client still accepts sign-in after one delete")

	raw := env.oauth.GetConfig(ctx)
	require.NotNil(t, raw, "oauth client did not return the settings login would use")
	info, ok := raw.(*social.OAuthInfo)
	require.True(t, ok)

	require.False(t, info.Enabled)
	require.False(t, info.AllowSignup)
	require.False(t, info.AllowAssignGrafanaAdmin)
	require.NotEqual(t, overlappingRoleA, info.RoleAttributePath)
	require.NotEqual(t, overlappingRoleB, info.RoleAttributePath)
	require.NotEqual(t, overlappingClientIDA, info.ClientId)
	require.NotEqual(t, overlappingClientIDB, info.ClientId)
	require.NotEqual(t, overlappingSecretA, info.ClientSecret)
	require.NotEqual(t, overlappingSecretB, info.ClientSecret)

	providers, err := env.social.GetOAuthProviders(ctx)
	require.NoError(t, err)
	require.False(t, providers[provider])

	// The login read and the background reload both take the first live row.
	// None of the overlapped saves may still be that row.
	stored, err := env.service.store.List(ctx)
	require.NoError(t, err)
	for _, row := range stored {
		if row.Provider != provider || row.IsDeleted {
			continue
		}
		require.NotEqual(t, true, row.Settings["enabled"])
		require.NotEqual(t, overlappingClientIDA, row.Settings["client_id"])
		require.NotEqual(t, overlappingClientIDB, row.Settings["client_id"])
		require.NotEqual(t, overlappingRoleA, row.Settings["role_attribute_path"])
		require.NotEqual(t, overlappingRoleB, row.Settings["role_attribute_path"])
	}
}

type overlappingSSOEnv struct {
	sqlStore *sqlstore.SQLStore
	service  *Service
	server   *webtest.Server
	social   *socialimpl.SocialService
	oauth    *clients.OAuth
}

func setupOverlappingSSOEnv(t *testing.T) overlappingSSOEnv {
	t.Helper()

	cfg, err := setting.NewCfgFromBytes([]byte(`
app_mode = development

[sso_settings]
configurable_providers = github gitlab google generic_oauth azuread okta

[auth.github]
enabled = false
allow_sign_up = false
allow_assign_grafana_admin = false
client_id =
client_secret =
role_attribute_path =
`))
	require.NoError(t, err)

	sqlStore := db.NewTestStore(t, sqlstore.WithCfg(cfg))
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)

	licensing := licensingtest.NewFakeLicensing()
	licensing.On("FeatureEnabled", mock.Anything).Return(false)

	features := featuremgmt.WithFeatures()
	routeRegister := routing.NewRouteRegister()
	svc := ProvideService(
		cfg,
		cfgProvider,
		legacysql.NewDatabaseProvider(sqlStore),
		acimpl.ProvideAccessControl(features),
		routeRegister,
		features,
		secretsFakes.NewFakeSecretsService(),
		&usagestats.UsageStatsMock{T: t},
		prometheus.NewRegistry(),
		&setting.OSSImpl{Cfg: cfg},
		licensing,
	)

	socialSvc := socialimpl.ProvideService(
		context.Background(),
		cfgProvider,
		features,
		&usagestats.UsageStatsMock{T: t},
		bundleregistry.ProvideService(),
		remotecache.NewFakeCacheStorage(),
		nil,
		svc,
	)

	oauth := clients.ProvideOAuth(
		"auth.client."+social.GitHubProviderName,
		cfgProvider,
		nil,
		socialSvc,
		&setting.OSSImpl{Cfg: cfg},
		features,
		tracing.InitializeTracerForTest(),
	)

	return overlappingSSOEnv{
		sqlStore: sqlStore,
		service:  svc,
		server:   webtest.NewServer(t, routeRegister),
		social:   socialSvc,
		oauth:    oauth,
	}
}

func signedInSettingsWriter() *user.SignedInUser {
	scope := accesscontrol.ScopeSettingsOAuth(social.GitHubProviderName)
	return &user.SignedInUser{
		UserID:         1,
		OrgID:          1,
		IsGrafanaAdmin: true,
		Permissions: map[int64]map[string][]string{
			1: accesscontrol.GroupScopesByActionContext(context.Background(), []accesscontrol.Permission{{
				Action: accesscontrol.ActionSettingsWrite,
				Scope:  scope,
			}}),
		},
	}
}

func firstSaveSettings() map[string]any {
	return map[string]any{
		"enabled":             true,
		"client_id":           overlappingClientIDA,
		"client_secret":       overlappingSecretA,
		"allow_sign_up":       true,
		"role_attribute_path": overlappingRoleA,
	}
}

func secondSaveSettings() map[string]any {
	return map[string]any{
		"enabled":             true,
		"client_id":           overlappingClientIDB,
		"client_secret":       overlappingSecretB,
		"allow_sign_up":       true,
		"role_attribute_path": overlappingRoleB,
	}
}

func saveProvider(ctx context.Context, svc *Service, method, provider string, settings map[string]any, writer *user.SignedInUser) error {
	switch method {
	case http.MethodPut:
		// Same JSON binding as PUT /api/v1/sso-settings/{key}, which then calls Service.Upsert.
		raw, err := json.Marshal(models.SSOSettings{Provider: provider, Settings: settings})
		if err != nil {
			return err
		}
		var bound models.SSOSettings
		if err := json.Unmarshal(raw, &bound); err != nil {
			return err
		}
		bound.Provider = provider
		return svc.Upsert(ctx, &bound, writer)
	case http.MethodPatch:
		// Same JSON binding as PATCH /api/v1/sso-settings/{key}, which then calls Service.Patch.
		raw, err := json.Marshal(map[string]any{"settings": settings})
		if err != nil {
			return err
		}
		var body struct {
			Settings map[string]any `json:"settings"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return err
		}
		return svc.Patch(ctx, provider, body.Settings, writer)
	default:
		return fmt.Errorf("unsupported method %s", method)
	}
}

func deleteSSOSettings(t *testing.T, server *webtest.Server, provider string, writer *user.SignedInUser) int {
	t.Helper()

	req := server.NewRequest(http.MethodDelete, "/api/v1/sso-settings/"+provider, nil)
	webtest.RequestWithSignedInUser(req, writer)
	res, err := server.Send(req)
	require.NoError(t, err)
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()
	return res.StatusCode
}

// holdConflictingWriter blocks other connections from inserting while still
// allowing the existence check to read. Release is idempotent.
func holdConflictingWriter(t *testing.T, ctx context.Context, store *sqlstore.SQLStore) func() {
	t.Helper()

	conn, err := store.GetEngine().DB().Conn(ctx)
	require.NoError(t, err)

	table := store.Quote("sso_setting")
	driver := store.GetDialect().DriverName()
	switch driver {
	case migrator.SQLite:
		_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
	case migrator.Postgres:
		_, err = conn.ExecContext(ctx, "BEGIN")
		if err == nil {
			_, err = conn.ExecContext(ctx, fmt.Sprintf("LOCK TABLE %s IN EXCLUSIVE MODE", table))
		}
	case migrator.MySQL:
		_, err = conn.ExecContext(ctx, fmt.Sprintf("LOCK TABLES %s READ", table))
	default:
		_ = conn.Close()
		t.Fatalf("unsupported test database %s", driver)
	}
	require.NoError(t, err)

	var once sync.Once
	return func() {
		once.Do(func() {
			switch driver {
			case migrator.SQLite, migrator.Postgres:
				_, _ = conn.ExecContext(ctx, "COMMIT")
			case migrator.MySQL:
				_, _ = conn.ExecContext(ctx, "UNLOCK TABLES")
			}
			_ = conn.Close()
		})
	}
}

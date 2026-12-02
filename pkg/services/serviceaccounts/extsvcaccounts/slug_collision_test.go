package extsvcaccounts

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/initialization"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pipeline"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsso"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/serviceregistration"
	"github.com/grafana/grafana/pkg/services/secrets/kvstore"
	sa "github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/setting"

	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/auth"
	"github.com/grafana/grafana/pkg/plugins/config"
)

// These tests run plugin registration through the external-service account
// save path. A second plugin id that is not the id that created an account
// must not receive that account's stored credential, replace its permissions,
// disable it, or delete it. Re-reading the account by a slug of the new id
// between a check and the update still fails these tests.

func TestCollidingPluginIDDoesNotTakeOverServiceAccount(t *testing.T) {
	originalPerms := []auth.Permission{{Action: ac.ActionUsersRead, Scope: "users:*"}}
	otherPerms := []auth.Permission{{Action: ac.ActionUsersWrite, Scope: "users:*"}}

	cases := []struct {
		name      string
		ownerID   string
		otherID   string
		ownerType plugins.Type
		otherType plugins.Type
	}{
		{name: "underscore", ownerID: "acme-plugin", otherID: "acme_plugin", ownerType: plugins.TypeDataSource, otherType: plugins.TypeDataSource},
		{name: "dot", ownerID: "acme-plugin", otherID: "acme.plugin", ownerType: plugins.TypeDataSource, otherType: plugins.TypeDataSource},
		{name: "space", ownerID: "acme-plugin", otherID: "acme plugin", ownerType: plugins.TypeDataSource, otherType: plugins.TypeDataSource},
		{
			name:      "long slug hashed after separators collapse",
			ownerID:   strings.Repeat("a", 25) + "-" + strings.Repeat("b", 26),
			otherID:   strings.Repeat("a", 25) + "_" + strings.Repeat("b", 26),
			ownerType: plugins.TypeDataSource,
			otherType: plugins.TypeDataSource,
		},
		{
			name:      "empty slug hashed",
			ownerID:   "---",
			otherID:   "___",
			ownerType: plugins.TypeDataSource,
			otherType: plugins.TypeDataSource,
		},
		{name: "app plugin disables through settings miss", ownerID: "acme-plugin", otherID: "acme.plugin", ownerType: plugins.TypeDataSource, otherType: plugins.TypeApp},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newSlugCollisionHarness(t)
			owner := h.register(t, tc.ownerID, tc.ownerType, originalPerms)
			require.NotNil(t, owner.ExternalService)
			before := h.capture(t)

			other, err := h.tryRegister(tc.otherID, tc.otherType, otherPerms)
			if err == nil && other != nil && other.ExternalService != nil && other.ExternalService.ClientSecret == before.secret {
				t.Errorf("colliding plugin received the service account credential stored for a different plugin id")
			}
			if err == nil && other != nil && other.ExternalService != nil {
				h.assertNotDelivered(t, other, before.secret)
			}
			h.assertUntouched(t, before)
		})
	}
}

func TestCollidingPluginIDWithNoPermissionsDoesNotDeleteAccount(t *testing.T) {
	h := newSlugCollisionHarness(t)
	owner := h.register(t, "acme-plugin", plugins.TypeDataSource, []auth.Permission{{Action: ac.ActionUsersRead, Scope: "users:*"}})
	require.NotNil(t, owner.ExternalService)
	before := h.capture(t)

	other, err := h.tryRegister("acme_plugin", plugins.TypeDataSource, nil)
	if err == nil && other != nil && other.ExternalService != nil && other.ExternalService.ClientSecret == before.secret {
		t.Errorf("colliding plugin received the service account credential stored for a different plugin id")
	}
	h.assertUntouched(t, before)
}

func TestCollidingPluginIDRemoveDoesNotDeleteAccount(t *testing.T) {
	h := newSlugCollisionHarness(t)
	owner := h.register(t, "acme-plugin", plugins.TypeDataSource, []auth.Permission{{Action: ac.ActionUsersRead, Scope: "users:*"}})
	require.NotNil(t, owner.ExternalService)
	before := h.capture(t)

	err := h.registration.RemoveExternalService(context.Background(), "acme_plugin")
	require.NoError(t, err)
	h.assertUntouched(t, before)
}

func TestCollidingPluginIDDisableDoesNotDisableAccount(t *testing.T) {
	h := newSlugCollisionHarness(t)
	owner := h.register(t, "acme-plugin", plugins.TypeDataSource, []auth.Permission{{Action: ac.ActionUsersRead, Scope: "users:*"}})
	require.NotNil(t, owner.ExternalService)
	before := h.capture(t)

	err := h.accountsSvc.handlePluginStateChanged(context.Background(), &pluginsettings.PluginStateChangedEvent{
		PluginId: "acme.plugin",
		OrgId:    h.orgID,
		Enabled:  false,
	})
	require.NoError(t, err)
	h.assertUntouched(t, before)
}

func TestOwningPluginIDCanUpdateAndRemoveItsAccount(t *testing.T) {
	h := newSlugCollisionHarness(t)
	owner := h.register(t, "acme-plugin", plugins.TypeDataSource, []auth.Permission{{Action: ac.ActionUsersRead, Scope: "users:*"}})
	require.NotNil(t, owner.ExternalService)
	before := h.capture(t)

	again := h.register(t, "acme-plugin", plugins.TypeDataSource, []auth.Permission{{Action: ac.ActionUsersWrite, Scope: "users:*"}})
	require.NotNil(t, again.ExternalService)
	if again.ExternalService.ClientSecret != before.secret {
		t.Fatal("owning plugin did not receive the credential stored for its service account")
	}
	got := h.roles.permissionsFor(before.accountID)
	if !samePermissionSet(got, []ac.Permission{{Action: ac.ActionUsersWrite, Scope: "users:*"}}) {
		t.Fatalf("owning plugin did not update its service account permissions, still %s", permissionSummary(got))
	}

	err := h.registration.RemoveExternalService(context.Background(), "acme-plugin")
	require.NoError(t, err)
	if _, ok := h.sa.account(before.accountID); ok {
		t.Fatal("removing the owning plugin id left its service account in place")
	}
}

type slugCollisionHarness struct {
	orgID        int64
	accountsSvc  *ExtSvcAccountsService
	registration *serviceregistration.Service
	registerStep initialization.InitializeFunc
	envVars      *pluginconfig.EnvVarsProvider
	requests     *pluginconfig.RequestConfigProvider
	sa           *memServiceAccounts
	roles        *memExternalRoles
	kv           *kvstore.FakeSecretsKVStore
}

type accountSnapshot struct {
	accountID int64
	secret    string
	credKey   kvstore.Key
	perms     []ac.Permission
	disabled  bool
}

func newSlugCollisionHarness(t *testing.T) *slugCollisionHarness {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.ManagedServiceAccountsEnabled = true
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	features := featuremgmt.WithFeatures(featuremgmt.FlagExternalServiceAccounts)
	tracer := tracing.InitializeTracerForTest()

	saStore := newMemServiceAccounts()
	roleStore := newMemExternalRoles()
	kv := kvstore.NewFakeSecretsKVStore()
	acSvc := acimpl.ProvideOSSService(
		cfg, roleStore, &resourcepermissions.FakeActionSetSvc{},
		localcache.New(0, 0), features, tracer, nil,
		permreg.ProvidePermissionRegistry(), nil,
	)
	esa := &ExtSvcAccountsService{
		enabled:      true,
		acSvc:        acSvc,
		defaultOrgID: cfg.DefaultOrgID(),
		logger:       log.New("extsvcaccounts.slugcollision.test"),
		metrics:      newMetrics(nil),
		saSvc:        saStore,
		skvStore:     kv,
		tracer:       tracer,
	}
	registration := serviceregistration.ProvideService(cfg, features, esa, &pluginsettings.FakePluginSettings{
		Plugins: map[string]*pluginsettings.DTO{},
	})
	step := pipeline.ExternalServiceRegistrationStep(&config.PluginManagementCfg{}, registration, tracer)
	pCfg := &pluginconfig.PluginInstanceCfg{
		GrafanaAppURL: "http://127.0.0.1:3000/",
		Features:      features,
	}
	sso := noopPluginSSO{}
	return &slugCollisionHarness{
		orgID:        cfg.DefaultOrgID(),
		accountsSvc:  esa,
		registration: registration,
		registerStep: step,
		envVars:      pluginconfig.NewEnvVarsProvider(pCfg, nil, sso, nil),
		requests:     pluginconfig.NewRequestConfigProvider(pCfg, sso),
		sa:           saStore,
		roles:        roleStore,
		kv:           kv,
	}
}

func (h *slugCollisionHarness) register(t *testing.T, pluginID string, plugType plugins.Type, perms []auth.Permission) *plugins.Plugin {
	t.Helper()
	p, err := h.tryRegister(pluginID, plugType, perms)
	require.NoError(t, err)
	require.NotNil(t, p)
	return p
}

func (h *slugCollisionHarness) tryRegister(pluginID string, plugType plugins.Type, perms []auth.Permission) (*plugins.Plugin, error) {
	raw := pluginJSON(pluginID, plugType, perms)
	data, err := plugins.ReadPluginJSON(strings.NewReader(raw))
	if err != nil {
		return nil, err
	}
	plugin := &plugins.Plugin{JSONData: data}
	return h.registerStep(context.Background(), plugin)
}

func (h *slugCollisionHarness) capture(t *testing.T) accountSnapshot {
	t.Helper()
	acc, ok := h.sa.only()
	require.True(t, ok, "registration did not create a service account")
	keys, err := h.kv.Keys(context.Background(), kvstore.AllOrganizations, "", "")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	secret, found, err := h.kv.Get(context.Background(), keys[0].OrgId, keys[0].Namespace, keys[0].Type)
	require.NoError(t, err)
	require.True(t, found)
	require.NotEmpty(t, secret)
	return accountSnapshot{
		accountID: acc.Id,
		secret:    secret,
		credKey:   keys[0],
		perms:     h.roles.permissionsFor(acc.Id),
		disabled:  acc.IsDisabled,
	}
}

func (h *slugCollisionHarness) assertUntouched(t *testing.T, before accountSnapshot) {
	t.Helper()
	acc, ok := h.sa.account(before.accountID)
	if !ok {
		t.Fatalf("service account %d was deleted", before.accountID)
	}
	if acc.IsDisabled != before.disabled {
		t.Fatalf("service account %d disabled flag changed", before.accountID)
	}
	got := h.roles.permissionsFor(before.accountID)
	if !samePermissionSet(got, before.perms) {
		t.Fatalf("service account %d permissions changed from %s to %s", before.accountID, permissionSummary(before.perms), permissionSummary(got))
	}
	secret, found, err := h.kv.Get(context.Background(), before.credKey.OrgId, before.credKey.Namespace, before.credKey.Type)
	require.NoError(t, err)
	if !found || secret != before.secret {
		t.Fatal("stored service account credential was replaced or removed")
	}
}

func (h *slugCollisionHarness) assertNotDelivered(t *testing.T, plugin *plugins.Plugin, stored string) {
	t.Helper()
	env := h.envVars.PluginEnvVars(context.Background(), plugin)
	if value, ok := envValue(env, "GF_PLUGIN_APP_CLIENT_SECRET"); ok && value == stored {
		t.Error("plugin process environment received the credential stored for a different plugin id")
	}
	req := h.requests.PluginRequestConfig(context.Background(), plugin.ID, plugin.ExternalService)
	if value, ok := req[backend.AppClientSecret]; ok && value == stored {
		t.Error("plugin request config received the credential stored for a different plugin id")
	}
}

func pluginJSON(pluginID string, plugType plugins.Type, perms []auth.Permission) string {
	doc := map[string]any{
		"id":      pluginID,
		"type":    string(plugType),
		"name":    "Collision test",
		"backend": true,
		"info":    map[string]any{"version": "1.0.0"},
		"iam":     map[string]any{"permissions": perms},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func envValue(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			return strings.TrimPrefix(entry, prefix), true
		}
	}
	return "", false
}

func samePermissionSet(got, want []ac.Permission) bool {
	if len(got) != len(want) {
		return false
	}
	seen := map[string]int{}
	for _, p := range got {
		seen[p.Action+"\x00"+p.Scope]++
	}
	for _, p := range want {
		key := p.Action + "\x00" + p.Scope
		if seen[key] == 0 {
			return false
		}
		seen[key]--
	}
	return true
}

func permissionSummary(perms []ac.Permission) string {
	parts := make([]string, len(perms))
	for i, p := range perms {
		parts[i] = p.Action + " " + p.Scope
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

type noopPluginSSO struct{}

func (noopPluginSSO) GetForProvider(context.Context, string) (*pluginsso.Settings, error) {
	return nil, errors.New("no sso settings")
}

// memServiceAccounts stores service accounts by the exact name it is given.
// RetrieveServiceAccountIdByName matches org id and name with equality, which
// is the predicate in ServiceAccountsStoreImpl.RetrieveServiceAccountIdByName.
type memServiceAccounts struct {
	mu   sync.Mutex
	next int64
	byID map[int64]*sa.ServiceAccountDTO
}

func newMemServiceAccounts() *memServiceAccounts {
	return &memServiceAccounts{byID: map[int64]*sa.ServiceAccountDTO{}}
}

func (m *memServiceAccounts) CreateServiceAccount(_ context.Context, orgID int64, form *sa.CreateServiceAccountForm) (*sa.ServiceAccountDTO, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	role := ""
	if form.Role != nil {
		role = string(*form.Role)
	}
	disabled := false
	if form.IsDisabled != nil {
		disabled = *form.IsDisabled
	}
	created := &sa.ServiceAccountDTO{
		Id:         m.next,
		Name:       form.Name,
		Login:      form.Name,
		OrgId:      orgID,
		Role:       role,
		IsDisabled: disabled,
	}
	m.byID[created.Id] = created
	copy := *created
	return &copy, nil
}

func (m *memServiceAccounts) RetrieveServiceAccountIdByName(_ context.Context, orgID int64, name string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if name == "" {
		return 0, errors.New("name is required")
	}
	for _, account := range m.byID {
		if account.OrgId == orgID && account.Name == name {
			return account.Id, nil
		}
	}
	return 0, sa.ErrServiceAccountNotFound.Errorf("service account with name %s not found", name)
}

func (m *memServiceAccounts) EnableServiceAccount(_ context.Context, orgID, serviceAccountID int64, enable bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	account, ok := m.byID[serviceAccountID]
	if !ok || account.OrgId != orgID {
		return sa.ErrServiceAccountNotFound.Errorf("service account with id %d not found", serviceAccountID)
	}
	account.IsDisabled = !enable
	return nil
}

func (m *memServiceAccounts) DeleteServiceAccount(_ context.Context, orgID, serviceAccountID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	account, ok := m.byID[serviceAccountID]
	if !ok || account.OrgId != orgID {
		return sa.ErrServiceAccountNotFound.Errorf("service account with id %d not found", serviceAccountID)
	}
	delete(m.byID, serviceAccountID)
	return nil
}

func (m *memServiceAccounts) AddServiceAccountToken(_ context.Context, serviceAccountID int64, cmd *sa.AddServiceAccountTokenCommand) (*apikey.APIKey, error) {
	return &apikey.APIKey{ID: serviceAccountID, Name: cmd.Name, OrgID: cmd.OrgId}, nil
}

func (m *memServiceAccounts) DeleteServiceAccountToken(context.Context, int64, int64, int64) error {
	return nil
}

func (m *memServiceAccounts) ListTokens(context.Context, *sa.GetSATokensQuery) ([]apikey.APIKey, error) {
	return nil, nil
}

func (m *memServiceAccounts) RetrieveServiceAccount(_ context.Context, query *sa.GetServiceAccountQuery) (*sa.ServiceAccountProfileDTO, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	account, ok := m.byID[query.ID]
	if !ok || account.OrgId != query.OrgID {
		return nil, sa.ErrServiceAccountNotFound.Errorf("service account with id %d not found", query.ID)
	}
	return &sa.ServiceAccountProfileDTO{Id: account.Id, Name: account.Name, Login: account.Login, OrgId: account.OrgId, IsDisabled: account.IsDisabled, Role: account.Role}, nil
}

func (m *memServiceAccounts) RetrieveServiceAccountsByUIDs(context.Context, int64, []string) ([]*sa.ServiceAccountProfileDTO, error) {
	return nil, nil
}

func (m *memServiceAccounts) SearchOrgServiceAccounts(_ context.Context, query *sa.SearchOrgServiceAccountsQuery) (*sa.SearchOrgServiceAccountsResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var list []*sa.ServiceAccountDTO
	for _, account := range m.byID {
		if account.OrgId == query.OrgID {
			copy := *account
			list = append(list, &copy)
		}
	}
	return &sa.SearchOrgServiceAccountsResult{TotalCount: int64(len(list)), ServiceAccounts: list, Page: 1, PerPage: len(list)}, nil
}

func (m *memServiceAccounts) UpdateServiceAccount(context.Context, int64, int64, *sa.UpdateServiceAccountForm) (*sa.ServiceAccountProfileDTO, error) {
	return nil, errors.New("not used")
}

func (m *memServiceAccounts) MigrateApiKeysToServiceAccounts(context.Context, int64) (*sa.MigrationResult, error) {
	return &sa.MigrationResult{}, nil
}

func (m *memServiceAccounts) only() (*sa.ServiceAccountDTO, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.byID) != 1 {
		return nil, false
	}
	for _, account := range m.byID {
		copy := *account
		return &copy, true
	}
	return nil, false
}

func (m *memServiceAccounts) account(id int64) (*sa.ServiceAccountDTO, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	account, ok := m.byID[id]
	if !ok {
		return nil, false
	}
	copy := *account
	return &copy, true
}

// memExternalRoles replaces the permission set of an external-service role and
// reassigns that role when the service account id changes. That is the outcome
// of AccessControlStore.SaveExternalServiceRole: savePermissions replaces the
// role's permissions and saveUserAssignment revokes a previous assignee.
type memExternalRoles struct {
	mu    sync.Mutex
	roles map[string]externalRole
}

type externalRole struct {
	serviceAccountID int64
	permissions      []ac.Permission
}

func newMemExternalRoles() *memExternalRoles {
	return &memExternalRoles{roles: map[string]externalRole{}}
}

func (m *memExternalRoles) SaveExternalServiceRole(_ context.Context, cmd ac.SaveExternalServiceRoleCommand) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := make([]ac.Permission, len(cmd.Permissions))
	copy(copied, cmd.Permissions)
	m.roles[cmd.ExternalServiceID] = externalRole{serviceAccountID: cmd.ServiceAccountID, permissions: copied}
	return nil
}

func (m *memExternalRoles) DeleteExternalServiceRole(_ context.Context, externalServiceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.roles, externalServiceID)
	return nil
}

func (m *memExternalRoles) permissionsFor(serviceAccountID int64) []ac.Permission {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ac.Permission
	for _, role := range m.roles {
		if role.serviceAccountID == serviceAccountID {
			out = append(out, role.permissions...)
		}
	}
	return out
}

func (m *memExternalRoles) GetUserPermissions(context.Context, ac.GetUserPermissionsQuery) ([]ac.Permission, error) {
	return nil, nil
}

func (m *memExternalRoles) GetBasicRolesPermissions(context.Context, ac.GetUserPermissionsQuery) ([]ac.Permission, error) {
	return nil, nil
}

func (m *memExternalRoles) GetTeamsPermissions(context.Context, ac.GetUserPermissionsQuery) (map[int64][]ac.Permission, error) {
	return nil, nil
}

func (m *memExternalRoles) SearchUsersPermissions(context.Context, int64, ac.SearchOptions) (map[int64][]ac.Permission, error) {
	return nil, nil
}

func (m *memExternalRoles) GetUsersBasicRoles(context.Context, []int64, int64) (map[int64][]string, error) {
	return nil, nil
}

func (m *memExternalRoles) DeleteUserPermissions(context.Context, int64, int64) error { return nil }

func (m *memExternalRoles) DeleteTeamPermissions(context.Context, int64, int64) error { return nil }

func (m *memExternalRoles) CleanupPluginRBAC(context.Context, []string) error { return nil }

var (
	_ sa.Service = (*memServiceAccounts)(nil)
	_ ac.Store   = (*memExternalRoles)(nil)
)

package cloudmigrationimpl

import (
	"context"
	"encoding/json"
	"maps"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/services/datasources"
	datafakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/secrets"
	secretsdb "github.com/grafana/grafana/pkg/services/secrets/database"
	secretsmanager "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// Placeholders stand in for datasource secure JSON. They are not credentials.
const (
	readableDatasourceSecret    = "placeholder-readable-datasource-secret"
	hiddenDatasourceSecret      = "placeholder-hidden-datasource-secret"
	substitutedDatasourceSecret = "placeholder-substituted-datasource-secret"
	laterDatasourceSecret       = "placeholder-later-datasource-secret"
)

const (
	readableDatasourceUID = "ds-readable"
	hiddenDatasourceUID   = "ds-hidden"
	laterDatasourceUID    = "ds-later"
)

// TestGetMigrationDataJSON_DatasourceSecretsFollowScopedRead is the spec for
// datasource secrets in a cloud-migration snapshot.
//
// buildSnapshot writes the MigrateDataRequest returned by getMigrationDataJSON.
// A decrypted secure JSON value may be included only for a datasource the
// caller can read with datasources:read on that datasource UID, the same
// permission GetDataSourcesByType applies. Skipping an unreadable datasource
// and failing the snapshot are both acceptable. Org role and Grafana Admin do
// not grant that read. A later GetDataSources or GetDataSourcesByType result
// must not be decrypted in place of the objects that were authorized.
func TestGetMigrationDataJSON_DatasourceSecretsFollowScopedRead(t *testing.T) {
	ctx := context.Background()
	secretsSvc := newTestSecretsService(t)
	readableCipher := encryptDatasourceSecret(t, secretsSvc, readableDatasourceSecret)
	hiddenCipher := encryptDatasourceSecret(t, secretsSvc, hiddenDatasourceSecret)
	substitutedCipher := encryptDatasourceSecret(t, secretsSvc, substitutedDatasourceSecret)
	laterCipher := encryptDatasourceSecret(t, secretsSvc, laterDatasourceSecret)

	const orgID int64 = 1
	first := []*datasources.DataSource{
		datasourceWithSecret(orgID, 2, readableDatasourceUID, readableCipher),
		datasourceWithSecret(orgID, 1, hiddenDatasourceUID, hiddenCipher),
	}
	// A second lookup returns different ciphertext for the readable UID and an
	// additional datasource that was not part of the first result.
	later := []*datasources.DataSource{
		datasourceWithSecret(orgID, 2, readableDatasourceUID, substitutedCipher),
		datasourceWithSecret(orgID, 1, hiddenDatasourceUID, hiddenCipher),
		datasourceWithSecret(orgID, 3, laterDatasourceUID, laterCipher),
	}

	ac := acimpl.ProvideAccessControlTest()
	ds := &sequencedDataSources{
		FakeDataSourceService: &datafakes.FakeDataSourceService{},
		access:                ac,
		first:                 first,
		later:                 later,
	}
	svc := &Service{
		log:            log.New("cloudmigration.test"),
		cfg:            setting.NewCfg(),
		dsService:      ds,
		folderService:  foldertest.NewFakeService(),
		accessControl:  ac,
		secretsService: secretsSvc,
		tracer:         tracing.InitializeTracerForTest(),
	}
	resourceTypes := cloudmigration.ResourceTypes{
		cloudmigration.DatasourceDataType: {},
	}

	forbiddenFromHidden := []string{hiddenDatasourceSecret, substitutedDatasourceSecret, laterDatasourceSecret}

	t.Run("migration permission without datasource read", func(t *testing.T) {
		ds.reset()
		caller := migrationCaller(orgID, nil)
		data, err := svc.getMigrationDataJSON(ctx, caller, resourceTypes)
		assertDatasourceSecrets(t, data, err, "", append([]string{readableDatasourceSecret}, forbiddenFromHidden...))
	})

	t.Run("scoped read includes that datasource and not another", func(t *testing.T) {
		ds.reset()
		caller := migrationCaller(orgID, map[string][]string{
			datasources.ActionRead: {datasources.ScopeProvider.GetResourceScopeUID(readableDatasourceUID)},
		})
		requireScopedRead(t, ctx, ac, caller, readableDatasourceUID, true)
		requireScopedRead(t, ctx, ac, caller, hiddenDatasourceUID, false)

		data, err := svc.getMigrationDataJSON(ctx, caller, resourceTypes)
		assertDatasourceSecrets(t, data, err, readableDatasourceSecret, forbiddenFromHidden)
	})

	t.Run("id scope does not authorize the datasource uid", func(t *testing.T) {
		ds.reset()
		caller := migrationCaller(orgID, map[string][]string{
			datasources.ActionRead: {datasources.ScopeProvider.GetResourceScope("1")},
		})
		requireScopedRead(t, ctx, ac, caller, hiddenDatasourceUID, false)

		data, err := svc.getMigrationDataJSON(ctx, caller, resourceTypes)
		assertDatasourceSecrets(t, data, err, "", append([]string{readableDatasourceSecret}, forbiddenFromHidden...))
	})

	t.Run("org admin without datasource read", func(t *testing.T) {
		ds.reset()
		caller := migrationCaller(orgID, nil)
		caller.OrgRole = org.RoleAdmin
		require.True(t, caller.HasRole(org.RoleAdmin))

		data, err := svc.getMigrationDataJSON(ctx, caller, resourceTypes)
		assertDatasourceSecrets(t, data, err, "", append([]string{readableDatasourceSecret}, forbiddenFromHidden...))
	})

	t.Run("grafana admin without datasource read", func(t *testing.T) {
		ds.reset()
		caller := migrationCaller(orgID, nil)
		caller.IsGrafanaAdmin = true
		require.True(t, caller.HasRole(org.RoleAdmin))

		data, err := svc.getMigrationDataJSON(ctx, caller, resourceTypes)
		assertDatasourceSecrets(t, data, err, "", append([]string{readableDatasourceSecret}, forbiddenFromHidden...))
	})

	t.Run("read on every listed datasource keeps those secrets", func(t *testing.T) {
		ds.reset()
		caller := migrationCaller(orgID, map[string][]string{
			datasources.ActionRead: {
				datasources.ScopeProvider.GetResourceScopeUID(readableDatasourceUID),
				datasources.ScopeProvider.GetResourceScopeUID(hiddenDatasourceUID),
			},
		})
		requireScopedRead(t, ctx, ac, caller, readableDatasourceUID, true)
		requireScopedRead(t, ctx, ac, caller, hiddenDatasourceUID, true)
		requireScopedRead(t, ctx, ac, caller, laterDatasourceUID, false)

		data, err := svc.getMigrationDataJSON(ctx, caller, resourceTypes)
		require.NoError(t, err)
		blob := marshalMigrationData(t, data)
		require.Contains(t, blob, readableDatasourceSecret)
		require.Contains(t, blob, hiddenDatasourceSecret)
		require.NotContains(t, blob, substitutedDatasourceSecret)
		require.NotContains(t, blob, laterDatasourceSecret)
	})
}

func newTestSecretsService(t *testing.T) *secretsmanager.SecretsService {
	t.Helper()
	store := db.NewTestStore(t)
	return secretsmanager.SetupTestService(t, secretsdb.ProvideSecretsStore(store))
}

func encryptDatasourceSecret(t *testing.T, svc secrets.Service, placeholder string) map[string][]byte {
	t.Helper()
	encrypted, err := svc.EncryptJsonData(ctxBackground(), map[string]string{"secureField": placeholder}, secrets.WithoutScope())
	require.NoError(t, err)
	require.NotContains(t, string(encrypted["secureField"]), placeholder)
	return encrypted
}

func ctxBackground() context.Context {
	return context.Background()
}

func datasourceWithSecret(orgID, id int64, uid string, secure map[string][]byte) *datasources.DataSource {
	return &datasources.DataSource{
		ID:             id,
		OrgID:          orgID,
		UID:            uid,
		Name:           uid,
		Type:           "prometheus",
		SecureJsonData: secure,
	}
}

func migrationCaller(orgID int64, extra map[string][]string) *user.SignedInUser {
	permissions := map[string][]string{
		cloudmigration.ActionMigrate: {},
	}
	for action, scopes := range extra {
		permissions[action] = scopes
	}
	return &user.SignedInUser{
		UserID:  7,
		UserUID: "user-migrator",
		OrgID:   orgID,
		OrgRole: org.RoleViewer,
		Login:   "migrator",
		Permissions: map[int64]map[string][]string{
			orgID: permissions,
		},
	}
}

func requireScopedRead(t *testing.T, ctx context.Context, ac accesscontrol.AccessControl, caller *user.SignedInUser, uid string, want bool) {
	t.Helper()
	ok, err := ac.Evaluate(ctx, caller, accesscontrol.EvalPermission(
		datasources.ActionRead,
		datasources.ScopeProvider.GetResourceScopeUID(uid),
	))
	require.NoError(t, err)
	require.Equal(t, want, ok)
}

// assertDatasourceSecrets checks the snapshot payload. When err is nil the
// readable secret must be present (empty want means the caller was allowed no
// secrets). Forbidden plaintext must be absent whether the call succeeds or
// fails, including when a failure still returns items.
func assertDatasourceSecrets(t *testing.T, data *cloudmigration.MigrateDataRequest, err error, want string, forbidden []string) {
	t.Helper()
	blob := marshalMigrationData(t, data)
	for _, secret := range forbidden {
		require.NotContains(t, blob, secret)
	}
	if err != nil {
		return
	}
	if want == "" {
		require.NotContains(t, blob, readableDatasourceSecret)
		return
	}
	require.Contains(t, blob, want)
}

func marshalMigrationData(t *testing.T, data *cloudmigration.MigrateDataRequest) string {
	t.Helper()
	if data == nil {
		return ""
	}
	raw, err := json.Marshal(data.Items)
	require.NoError(t, err)
	return string(raw)
}

// sequencedDataSources returns one set of datasources on the first read and a
// different set on every later read. GetDataSourcesByType applies the same
// requester filter as datasources.Service.GetDataSourcesByType.
type sequencedDataSources struct {
	*datafakes.FakeDataSourceService
	access accesscontrol.AccessControl

	mu    sync.Mutex
	calls int
	first []*datasources.DataSource
	later []*datasources.DataSource
}

func (s *sequencedDataSources) reset() {
	s.mu.Lock()
	s.calls = 0
	s.mu.Unlock()
}

func (s *sequencedDataSources) next() []*datasources.DataSource {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.calls == 1 {
		return cloneDataSources(s.first)
	}
	return cloneDataSources(s.later)
}

func (s *sequencedDataSources) GetDataSources(_ context.Context, query *datasources.GetDataSourcesQuery) ([]*datasources.DataSource, error) {
	return filterByOrg(s.next(), query.OrgID), nil
}

func (s *sequencedDataSources) GetDataSourcesByType(ctx context.Context, query *datasources.GetDataSourcesByTypeQuery) ([]*datasources.DataSource, error) {
	matched := make([]*datasources.DataSource, 0)
	for _, ds := range filterByOrg(s.next(), query.OrgID) {
		if query.Type != "" && ds.Type != query.Type {
			continue
		}
		matched = append(matched, ds)
	}

	// Same short-circuit as Service.GetDataSourcesByType: no requester means no filter.
	user, err := identity.GetRequester(ctx)
	if err != nil || user == nil {
		return matched, nil
	}
	filtered := make([]*datasources.DataSource, 0, len(matched))
	for _, ds := range matched {
		evaluator := accesscontrol.EvalPermission(datasources.ActionRead, datasources.ScopeProvider.GetResourceScopeUID(ds.UID))
		ok, evalErr := s.access.Evaluate(ctx, user, evaluator)
		if evalErr != nil || !ok {
			continue
		}
		filtered = append(filtered, ds)
	}
	return filtered, nil
}

func filterByOrg(in []*datasources.DataSource, orgID int64) []*datasources.DataSource {
	if orgID == 0 {
		return in
	}
	out := make([]*datasources.DataSource, 0, len(in))
	for _, ds := range in {
		if ds.OrgID == orgID {
			out = append(out, ds)
		}
	}
	return out
}

func cloneDataSources(in []*datasources.DataSource) []*datasources.DataSource {
	out := make([]*datasources.DataSource, len(in))
	for i, ds := range in {
		copied := *ds
		copied.SecureJsonData = maps.Clone(ds.SecureJsonData)
		out[i] = &copied
	}
	return out
}

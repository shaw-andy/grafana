package database

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/components/satokengen"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/apikey/apikeyimpl"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// tokenQuotaEnv is the production stack that writes service account tokens:
// quota service, api key service (usage reporter plus AddAPIKey), and the
// service account store. Limits come from cfg and from quota.Service.Update.
type tokenQuotaEnv struct {
	db    db.DB
	cfg   *setting.Cfg
	quota quota.Service
	keys  apikey.Service
	store *ServiceAccountsStoreImpl
	users user.Service
	orgs  org.Service
}

func TestIntegration_ServiceAccountTokenQuota_OrgLimit(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// Shipped org_api_key default is 10 once quotas are enabled. Two is the same
	// check with a smaller cap so the over-limit request is the third insert.
	env := newTokenQuotaEnv(t, true, 2, -1, nil)
	sa := env.createServiceAccount(t, 1, "sa-org-limit")

	env.requireCreate(t, sa, "within-1")
	env.requireCreate(t, sa, "within-2")
	env.requireLimitReached(t, sa.OrgID)

	env.requireRejected(t, sa, "over-limit")
	require.Equal(t, int64(2), env.count(t, sa.OrgID))
}

func TestIntegration_ServiceAccountTokenQuota_OrgOverride(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// Config default is higher than the org's saved limit. Enforcement has to
	// follow quota.Service, which applies the override.
	env := newTokenQuotaEnv(t, true, 10, -1, nil)
	sa := env.createServiceAccount(t, 1, "sa-org-override")
	env.setOrgLimit(t, sa.OrgID, 1)

	env.requireCreate(t, sa, "within-override")
	env.requireLimitReached(t, sa.OrgID)
	env.requireRejected(t, sa, "over-override")
	require.Equal(t, int64(1), env.count(t, sa.OrgID))
}

func TestIntegration_ServiceAccountTokenQuota_ZeroMeansNone(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newTokenQuotaEnv(t, true, 10, -1, nil)
	sa := env.createServiceAccount(t, 1, "sa-zero-limit")
	env.setOrgLimit(t, sa.OrgID, 0)

	env.requireLimitReached(t, sa.OrgID)
	env.requireRejected(t, sa, "zero-limit")
	require.Equal(t, int64(0), env.count(t, sa.OrgID))
}

func TestIntegration_ServiceAccountTokenQuota_LegacyKeyCounts(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// count_api_keys.sql counts every api_key row in the org. A legacy key
	// with no service account consumes the same cap as a token.
	env := newTokenQuotaEnv(t, true, 1, -1, nil)
	sa := env.createServiceAccount(t, 1, "sa-legacy-key")

	_, err := env.keys.AddAPIKey(context.Background(), &apikey.AddCommand{
		Name:  "legacy-placeholder",
		Role:  org.RoleViewer,
		OrgID: sa.OrgID,
		Key:   "placeholder-not-a-credential",
	})
	require.NoError(t, err)
	env.requireLimitReached(t, sa.OrgID)

	env.requireRejected(t, sa, "after-legacy-key")
	require.Equal(t, int64(1), env.count(t, sa.OrgID))
}

func TestIntegration_ServiceAccountTokenQuota_OtherOrgIndependent(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newTokenQuotaEnv(t, true, 1, -1, nil)
	first := env.createServiceAccount(t, 1, "sa-org-one")
	env.requireCreate(t, first, "org-one-token")
	env.requireRejected(t, first, "org-one-over")

	secondOrg, err := env.orgs.CreateWithMember(context.Background(), &org.CreateOrgCommand{Name: "second org"})
	require.NoError(t, err)
	second := env.createServiceAccount(t, secondOrg.ID, "sa-org-two")
	env.requireCreate(t, second, "org-two-token")
	require.Equal(t, int64(1), env.count(t, second.OrgID))
	env.requireRejected(t, second, "org-two-over")
}

func TestIntegration_ServiceAccountTokenQuota_GlobalLimit(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newTokenQuotaEnv(t, true, -1, 2, nil)
	first := env.createServiceAccount(t, 1, "sa-global-one")
	env.requireCreate(t, first, "global-1")
	env.requireCreate(t, first, "global-2")

	secondOrg, err := env.orgs.CreateWithMember(context.Background(), &org.CreateOrgCommand{Name: "global second"})
	require.NoError(t, err)
	second := env.createServiceAccount(t, secondOrg.ID, "sa-global-two")

	reached, err := env.quota.CheckQuotaReached(context.Background(), apikey.QuotaTargetSrv, &quota.ScopeParameters{OrgID: second.OrgID})
	require.NoError(t, err)
	require.True(t, reached, "global api_key limit applies across orgs")

	env.requireRejected(t, second, "global-over")
	require.Equal(t, int64(0), env.count(t, second.OrgID))
	require.Equal(t, int64(2), env.count(t, 0))
}

func TestIntegration_ServiceAccountTokenQuota_IAMWriter(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newTokenQuotaEnv(t, true, 1, -1, nil)
	sa := env.createServiceAccount(t, 1, "sa-shared-with-iam")
	iam := legacy.NewLegacySQLStores(legacysql.NewDatabaseProvider(env.db))
	ns := claims.NamespaceInfo{OrgID: sa.OrgID}

	env.requireCreate(t, sa, "legacy-fills-cap")
	env.requireRejected(t, sa, "legacy-over")

	credential, hashed := newTokenMaterial(t)
	before := env.count(t, sa.OrgID)
	err := iam.CreateServiceAccountTokenWithHash(context.Background(), ns, legacy.CreateServiceAccountTokenWithHashCommand{
		TokenName:         "iam-over",
		HashedKey:         hashed,
		ServiceAccountUID: sa.UID,
	})
	_, authErr := authenticateToken(env.keys, sa.OrgID, credential)
	if err == nil || env.count(t, sa.OrgID) != before || authErr == nil {
		t.Fatalf("IAM token insert ignored the api_key cap filled by the legacy writer: created=%t rows=%d authenticates=%t", err == nil, env.count(t, sa.OrgID), authErr == nil)
	}

	// A token the IAM writer inserts also consumes the cap the legacy writer enforces.
	secondOrg, err := env.orgs.CreateWithMember(context.Background(), &org.CreateOrgCommand{Name: "iam fills cap"})
	require.NoError(t, err)
	open := env.createServiceAccount(t, secondOrg.ID, "sa-iam-fills-cap")
	credential, hashed = newTokenMaterial(t)
	err = iam.CreateServiceAccountTokenWithHash(context.Background(), claims.NamespaceInfo{OrgID: open.OrgID}, legacy.CreateServiceAccountTokenWithHashCommand{
		TokenName:         "iam-within",
		HashedKey:         hashed,
		ServiceAccountUID: open.UID,
	})
	require.NoError(t, err)
	identityID, err := authenticateToken(env.keys, open.OrgID, credential)
	require.NoError(t, err)
	require.Equal(t, saID(open), identityID)
	env.requireLimitReached(t, open.OrgID)
	env.requireRejected(t, open, "legacy-after-iam")
}

func TestIntegration_ServiceAccountTokenQuota_Disabled(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// quotas are off in the shipped defaults. The numeric cap must not apply.
	env := newTokenQuotaEnv(t, false, 1, 1, nil)
	sa := env.createServiceAccount(t, 1, "sa-quota-disabled")
	env.requireCreate(t, sa, "disabled-1")
	env.requireCreate(t, sa, "disabled-2")
	require.Equal(t, int64(2), env.count(t, sa.OrgID))
}

func TestIntegration_ServiceAccountTokenQuota_Concurrent(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const (
		limit   int64 = 1
		writers       = 8
	)
	env := newTokenQuotaEnv(t, true, limit, -1, func(inner quota.Service) quota.Service {
		return newGatingQuota(inner, writers)
	})
	sa := env.createServiceAccount(t, 1, "sa-concurrent")
	start := make(chan struct{})
	var wg sync.WaitGroup
	type result struct {
		createErr error
		authErr   error
	}
	results := make([]result, writers)
	var maxRows int64
	var maxMu sync.Mutex
	stop := make(chan struct{})
	var poll sync.WaitGroup
	poll.Add(1)
	go func() {
		defer poll.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, err := env.countOrg(sa.OrgID)
			if err == nil {
				maxMu.Lock()
				if n > maxRows {
					maxRows = n
				}
				maxMu.Unlock()
			}
			time.Sleep(time.Millisecond)
		}
	}()

	for i := range writers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			generated, genErr := satokengen.New("sa")
			if genErr != nil {
				results[i] = result{createErr: genErr, authErr: genErr}
				return
			}
			_, createErr := env.store.AddServiceAccountToken(context.Background(), sa.ID, &serviceaccounts.AddServiceAccountTokenCommand{
				Name:  "concurrent-" + strconv.Itoa(i),
				OrgId: sa.OrgID,
				Key:   generated.HashedKey,
			})
			_, authErr := authenticateToken(env.keys, sa.OrgID, generated.ClientSecret)
			results[i] = result{createErr: createErr, authErr: authErr}
		}(i)
	}
	close(start)
	wg.Wait()
	close(stop)
	poll.Wait()

	authenticated := 0
	for _, r := range results {
		if r.authErr == nil {
			authenticated++
		}
		if r.createErr != nil && r.authErr == nil {
			t.Errorf("a rejected create left a token that authenticates as the service account")
		}
	}
	if authenticated > int(limit) || env.count(t, sa.OrgID) > limit || maxRows > limit {
		t.Fatalf("concurrent creates exceeded api_key quota: authenticated=%d rows=%d maxRows=%d limit=%d", authenticated, env.count(t, sa.OrgID), maxRows, limit)
	}
	require.Equal(t, int(limit), authenticated)
}

func newTokenQuotaEnv(t *testing.T, enabled bool, orgLimit, globalLimit int64, wrap func(quota.Service) quota.Service) *tokenQuotaEnv {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.Quota.Enabled = enabled
	cfg.Quota.Org.User = 10
	cfg.Quota.Org.DataSource = 10
	cfg.Quota.Org.Dashboard = 10
	cfg.Quota.Org.ApiKey = orgLimit
	cfg.Quota.Org.AlertRule = 100
	cfg.Quota.User.Org = 10
	cfg.Quota.Global.User = -1
	cfg.Quota.Global.Org = -1
	cfg.Quota.Global.DataSource = -1
	cfg.Quota.Global.Dashboard = -1
	cfg.Quota.Global.ApiKey = globalLimit
	cfg.Quota.Global.Session = -1
	cfg.Quota.Global.File = -1
	cfg.Quota.Global.AlertRule = -1
	cfg.Quota.Global.Correlations = -1

	sqlStore := db.NewTestStore(t, sqlstore.WithCfg(cfg))
	provider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaSvc := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(sqlStore), provider)
	if wrap != nil {
		quotaSvc = wrap(quotaSvc)
	}
	keys, err := apikeyimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaSvc)
	require.NoError(t, err)
	orgs, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaSvc)
	require.NoError(t, err)
	users, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sqlStore), orgs, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaSvc, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)
	store := ProvideServiceAccountsStore(cfg, sqlStore, keys, kvstore.ProvideService(sqlStore), users, orgs)
	return &tokenQuotaEnv{db: sqlStore, cfg: cfg, quota: quotaSvc, keys: keys, store: store, users: users, orgs: orgs}
}

func (e *tokenQuotaEnv) createServiceAccount(t *testing.T, orgID int64, login string) *user.User {
	t.Helper()
	sa, err := e.users.Create(context.Background(), &user.CreateUserCommand{
		Login:            login,
		Name:             login,
		OrgID:            orgID,
		IsServiceAccount: true,
		DefaultOrgRole:   string(org.RoleViewer),
	})
	require.NoError(t, err)
	require.NotEmpty(t, sa.UID)
	return sa
}

func (e *tokenQuotaEnv) setOrgLimit(t *testing.T, orgID, limit int64) {
	t.Helper()
	err := e.quota.Update(context.Background(), &quota.UpdateQuotaCmd{
		Target: string(apikey.QuotaTarget),
		Limit:  limit,
		OrgID:  orgID,
	})
	require.NoError(t, err)
}

func (e *tokenQuotaEnv) requireLimitReached(t *testing.T, orgID int64) {
	t.Helper()
	reached, err := e.quota.CheckQuotaReached(context.Background(), apikey.QuotaTargetSrv, &quota.ScopeParameters{OrgID: orgID})
	require.NoError(t, err)
	require.True(t, reached)
}

func (e *tokenQuotaEnv) requireCreate(t *testing.T, sa *user.User, name string) {
	t.Helper()
	credential, hashed := newTokenMaterial(t)
	before := e.count(t, sa.OrgID)
	_, err := e.store.AddServiceAccountToken(context.Background(), sa.ID, &serviceaccounts.AddServiceAccountTokenCommand{
		Name:  name,
		OrgId: sa.OrgID,
		Key:   hashed,
	})
	require.NoError(t, err)
	require.Equal(t, before+1, e.count(t, sa.OrgID))

	identityID, err := authenticateToken(e.keys, sa.OrgID, credential)
	require.NoError(t, err)
	require.Equal(t, saID(sa), identityID)
}

func (e *tokenQuotaEnv) requireRejected(t *testing.T, sa *user.User, name string) {
	t.Helper()
	credential, hashed := newTokenMaterial(t)
	before := e.count(t, sa.OrgID)
	_, err := e.store.AddServiceAccountToken(context.Background(), sa.ID, &serviceaccounts.AddServiceAccountTokenCommand{
		Name:  name,
		OrgId: sa.OrgID,
		Key:   hashed,
	})
	after := e.count(t, sa.OrgID)
	_, authErr := authenticateToken(e.keys, sa.OrgID, credential)
	if err == nil || after != before || authErr == nil {
		t.Fatalf("api_key quota did not reject the token: created=%t rowsBefore=%d rowsAfter=%d authenticates=%t", err == nil, before, after, authErr == nil)
	}
}

func (e *tokenQuotaEnv) count(t *testing.T, orgID int64) int64 {
	t.Helper()
	n, err := e.countOrg(orgID)
	require.NoError(t, err)
	return n
}

func (e *tokenQuotaEnv) countOrg(orgID int64) (int64, error) {
	var n int64
	err := e.db.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		query := sess.Table("api_key")
		if orgID != 0 {
			query = query.Where("org_id = ?", orgID)
		}
		n, err = query.Count()
		return err
	})
	return n, err
}

func newTokenMaterial(t *testing.T) (credential, hashed string) {
	t.Helper()
	generated, err := satokengen.New("sa")
	require.NoError(t, err)
	return generated.ClientSecret, generated.HashedKey
}

func authenticateToken(keys apikey.Service, orgID int64, credential string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, "http://grafana.example/api/org", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+credential)
	identity, err := clients.ProvideAPIKey(keys, tracing.InitializeTracerForTest()).Authenticate(context.Background(), &authn.Request{
		HTTPRequest: req,
		OrgID:       orgID,
	})
	if err != nil {
		return "", err
	}
	if identity == nil || identity.Type != claims.TypeServiceAccount {
		return "", errNotServiceAccount
	}
	return identity.ID, nil
}

type errString string

func (e errString) Error() string { return string(e) }

const errNotServiceAccount errString = "authenticated identity is not a service account"

func saID(sa *user.User) string {
	return strconv.FormatInt(sa.ID, 10)
}

// gatingQuota holds callers that observed a free api_key slot until every
// peer has also observed it, or until hold elapses. A check that returns
// before the insert lets every peer through. A check that runs while the
// insert transaction already holds the write lock does not admit the peers,
// so the hold expires and the next caller sees the committed row.
type gatingQuota struct {
	quota.Service
	parties int
	hold    time.Duration

	mu      sync.Mutex
	waiting int
	release chan struct{}
	once    sync.Once
}

func newGatingQuota(inner quota.Service, parties int) *gatingQuota {
	return &gatingQuota{
		Service: inner,
		parties: parties,
		hold:    400 * time.Millisecond,
		release: make(chan struct{}),
	}
}

func (g *gatingQuota) CheckQuotaReached(ctx context.Context, target quota.TargetSrv, params *quota.ScopeParameters) (bool, error) {
	reached, err := g.Service.CheckQuotaReached(ctx, target, params)
	if err != nil || reached || target != apikey.QuotaTargetSrv {
		return reached, err
	}
	g.waitForPeers()
	return reached, err
}

func (g *gatingQuota) waitForPeers() {
	g.mu.Lock()
	g.waiting++
	n := g.waiting
	g.mu.Unlock()
	if n >= g.parties {
		g.once.Do(func() { close(g.release) })
		return
	}
	timer := time.NewTimer(g.hold)
	defer timer.Stop()
	select {
	case <-g.release:
	case <-timer.C:
		g.once.Do(func() { close(g.release) })
	}
}

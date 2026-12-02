package legacy

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/components/satokengen"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/apikey/apikeyimpl"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestIntegration_IAMServiceAccountTokenQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newIAMQuotaEnv(t, true, 1, -1)
	sa := env.createServiceAccount(t, "sa-iam-quota")
	env.requireIAMCreate(t, sa, "iam-within")
	env.requireLimitReached(t, sa.OrgID)

	env.requireIAMRejected(t, sa, "iam-over")
	require.Equal(t, int64(1), env.count(t, sa.OrgID))
}

func TestIntegration_IAMServiceAccountTokenQuota_Concurrent(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const (
		limit   int64 = 1
		writers       = 8
	)
	env := newIAMQuotaEnv(t, true, limit, -1)
	sa := env.createServiceAccount(t, "sa-iam-concurrent")
	start := make(chan struct{})
	var wg sync.WaitGroup
	authenticated := make([]bool, writers)
	for i := range writers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			generated, genErr := satokengen.New("sa")
			if genErr != nil {
				return
			}
			err := env.iam.CreateServiceAccountTokenWithHash(context.Background(), claims.NamespaceInfo{OrgID: sa.OrgID}, CreateServiceAccountTokenWithHashCommand{
				TokenName:         "iam-concurrent-" + formatInt(int64(i)),
				HashedKey:         generated.HashedKey,
				ServiceAccountUID: sa.UID,
			})
			if _, authErr := authenticateIAMToken(env.keys, sa.OrgID, generated.ClientSecret); authErr == nil {
				authenticated[i] = true
			}
			_ = err
		}(i)
	}
	close(start)
	wg.Wait()

	got := 0
	for _, ok := range authenticated {
		if ok {
			got++
		}
	}
	if int64(got) > limit || env.count(t, sa.OrgID) > limit {
		t.Fatalf("concurrent IAM token creates exceeded api_key quota: authenticated=%d rows=%d limit=%d", got, env.count(t, sa.OrgID), limit)
	}
	require.Equal(t, int(limit), got)
}

func TestIntegration_IAMServiceAccountTokenQuota_Disabled(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newIAMQuotaEnv(t, false, 1, 1)
	sa := env.createServiceAccount(t, "sa-iam-disabled")
	env.requireIAMCreate(t, sa, "iam-disabled-1")
	env.requireIAMCreate(t, sa, "iam-disabled-2")
	require.Equal(t, int64(2), env.count(t, sa.OrgID))
}

type iamQuotaEnv struct {
	db    db.DB
	quota quota.Service
	keys  apikey.Service
	iam   LegacyIdentityStore
}

type iamAccount struct {
	ID    int64
	UID   string
	OrgID int64
}

func newIAMQuotaEnv(t *testing.T, enabled bool, orgLimit, globalLimit int64) *iamQuotaEnv {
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
	keys, err := apikeyimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaSvc)
	require.NoError(t, err)
	return &iamQuotaEnv{
		db:    sqlStore,
		quota: quotaSvc,
		keys:  keys,
		iam:   NewLegacySQLStores(legacysql.NewDatabaseProvider(sqlStore)),
	}
}

func (e *iamQuotaEnv) createServiceAccount(t *testing.T, login string) iamAccount {
	t.Helper()
	res, err := e.iam.CreateServiceAccount(context.Background(), claims.NamespaceInfo{OrgID: 1}, CreateServiceAccountCommand{
		UID:   login,
		Name:  login,
		Login: login,
		Role:  string(org.RoleViewer),
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.ServiceAccount.UID)
	return iamAccount{ID: res.ServiceAccount.ID, UID: res.ServiceAccount.UID, OrgID: 1}
}

func (e *iamQuotaEnv) requireLimitReached(t *testing.T, orgID int64) {
	t.Helper()
	reached, err := e.quota.CheckQuotaReached(context.Background(), apikey.QuotaTargetSrv, &quota.ScopeParameters{OrgID: orgID})
	require.NoError(t, err)
	require.True(t, reached)
}

func (e *iamQuotaEnv) requireIAMCreate(t *testing.T, sa iamAccount, name string) {
	t.Helper()
	credential, hashed := newIAMToken(t)
	err := e.iam.CreateServiceAccountTokenWithHash(context.Background(), claims.NamespaceInfo{OrgID: sa.OrgID}, CreateServiceAccountTokenWithHashCommand{
		TokenName:         name,
		HashedKey:         hashed,
		ServiceAccountUID: sa.UID,
	})
	require.NoError(t, err)
	identityID, err := authenticateIAMToken(e.keys, sa.OrgID, credential)
	require.NoError(t, err)
	require.Equal(t, formatInt(sa.ID), identityID)
}

func (e *iamQuotaEnv) requireIAMRejected(t *testing.T, sa iamAccount, name string) {
	t.Helper()
	credential, hashed := newIAMToken(t)
	before := e.count(t, sa.OrgID)
	err := e.iam.CreateServiceAccountTokenWithHash(context.Background(), claims.NamespaceInfo{OrgID: sa.OrgID}, CreateServiceAccountTokenWithHashCommand{
		TokenName:         name,
		HashedKey:         hashed,
		ServiceAccountUID: sa.UID,
	})
	_, authErr := authenticateIAMToken(e.keys, sa.OrgID, credential)
	if err == nil || e.count(t, sa.OrgID) != before || authErr == nil {
		t.Fatalf("IAM token insert ignored the api_key cap: created=%t rowsBefore=%d rowsAfter=%d authenticates=%t", err == nil, before, e.count(t, sa.OrgID), authErr == nil)
	}
}

func (e *iamQuotaEnv) count(t *testing.T, orgID int64) int64 {
	t.Helper()
	var n int64
	err := e.db.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		n, err = sess.Table("api_key").Where("org_id = ?", orgID).Count()
		return err
	})
	require.NoError(t, err)
	return n
}

func newIAMToken(t *testing.T) (credential, hashed string) {
	t.Helper()
	generated, err := satokengen.New("sa")
	require.NoError(t, err)
	return generated.ClientSecret, generated.HashedKey
}

func authenticateIAMToken(keys apikey.Service, orgID int64, credential string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, "http://grafana.example/api/org", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+credential)
	identity, err := clients.ProvideAPIKey(keys, tracing.InitializeTracerForTest()).Authenticate(context.Background(), &authn.Request{
		HTTPRequest: req,
		OrgID:       orgID,
	})
	if err != nil || identity == nil || identity.Type != claims.TypeServiceAccount {
		if err == nil {
			err = errIAMNotServiceAccount
		}
		return "", err
	}
	return identity.ID, nil
}

type iamErr string

func (e iamErr) Error() string { return string(e) }

const errIAMNotServiceAccount iamErr = "authenticated identity is not a service account"

func formatInt(v int64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

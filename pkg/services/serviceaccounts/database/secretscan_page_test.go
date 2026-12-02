package database

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/satokengen"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/services/serviceaccounts/secretscan"
	"github.com/grafana/grafana/pkg/services/serviceaccounts/tests"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
)

type accountRef struct {
	id    int64
	orgID int64
}

// pageSize is the fixed cap in ListTokens. CheckTokens loads that one page,
// ordered by name, and only then skips expired and revoked rows.
const pageSize = maxRetrievedTokens

const inPageTokenName = "a-0000"
const omittedTokenName = "z-omitted"
const inPageTokenHash = "placeholder-hash-in-page"

// TestIntegrationSecretScanRevokesLeakedTokenOutsideFixedPage confirms that a
// leaked service account token is revoked even when its name sorts after the
// first page of api_key rows. The scanner stand-in follows the request the
// product client sends: it only reports a hash that was included in the POST
// body. Revocation is then checked with the real API-key authenticator.
func TestIntegrationSecretScanRevokesLeakedTokenOutsideFixedPage(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	t.Run("expired and revoked rows consume the page", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		sqlStore, store := setupTestDatabase(t)
		fillerSA := createOrgServiceAccount(t, store, "filler-org", "filler")
		victimSA := createOrgServiceAccount(t, store, "victim-org", "victim")

		// One still-valid token sorts inside the page. The other pageSize-1 rows
		// are expired or revoked and sort before the omitted token, so fewer than
		// pageSize tokens are still valid. The filler rows belong to another
		// organization: CheckTokens lists every organization in one page.
		victim := insertTokenPage(t, sqlStore, fillerSA, victimSA, func(i int) (bool, *int64) {
			if i%2 == 0 {
				expired := int64(1)
				return false, &expired
			}
			return true, nil
		})
		revokedFiller, err := store.apiKeyService.GetAPIKeyByHash(context.Background(), "placeholder-hash-0001")
		require.NoError(t, err)
		require.NotNil(t, revokedFiller.IsRevoked)
		require.True(t, *revokedFiller.IsRevoked)
		expiredFiller, err := store.apiKeyService.GetAPIKeyByHash(context.Background(), "placeholder-hash-0002")
		require.NoError(t, err)
		require.NotNil(t, expiredFiller.Expires)
		require.Less(t, *expiredFiller.Expires, time.Now().Unix())
		assertLeakOutsidePageIsRevoked(t, store, victim)
	})

	t.Run("other active tokens consume the page", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		sqlStore, store := setupTestDatabase(t)
		fillerSA := createOrgServiceAccount(t, store, "filler-org-active", "filler-active")
		victimSA := createOrgServiceAccount(t, store, "victim-org-active", "victim-active")

		victim := insertTokenPage(t, sqlStore, fillerSA, victimSA, func(int) (bool, *int64) {
			return false, nil
		})
		assertLeakOutsidePageIsRevoked(t, store, victim)
	})
}

// TestIntegrationListTokensIncludesTokenOutsideFixedPage covers the other
// callers of ListTokens. The service-account token API and the service-account
// retrieve handler build this filtered query, and external-account token
// deletion lists with the same org and service-account filter. None of them
// request another page. The unfiltered query is the one secret scanning uses.
func TestIntegrationListTokensIncludesTokenOutsideFixedPage(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	t.Run("expired and revoked rows hide a later token", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		sqlStore, store := setupTestDatabase(t)
		sa := tests.SetupUserServiceAccount(t, sqlStore, store.cfg, tests.TestUser{
			Login:            "list-sa",
			Name:             "list",
			IsServiceAccount: true,
		})
		insertListedTokens(t, sqlStore, sa, true)
		assertTokenListed(t, store, sa.OrgID, sa.ID)
	})

	t.Run("other active tokens hide a later token", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		sqlStore, store := setupTestDatabase(t)
		sa := tests.SetupUserServiceAccount(t, sqlStore, store.cfg, tests.TestUser{
			Login:            "list-sa-active",
			Name:             "list-active",
			IsServiceAccount: true,
		})
		insertListedTokens(t, sqlStore, sa, false)
		assertTokenListed(t, store, sa.OrgID, sa.ID)
	})
}

type generatedToken struct {
	hash   string
	secret string
}

func createOrgServiceAccount(t *testing.T, store *ServiceAccountsStoreImpl, orgName, saName string) accountRef {
	t.Helper()
	ctx := context.Background()
	created, err := store.orgService.CreateWithMember(ctx, &org.CreateOrgCommand{Name: orgName})
	require.NoError(t, err)
	role := org.RoleViewer
	sa, err := store.CreateServiceAccount(ctx, created.ID, &serviceaccounts.CreateServiceAccountForm{
		Name: saName,
		Role: &role,
	})
	require.NoError(t, err)
	return accountRef{id: sa.Id, orgID: sa.OrgId}
}

func insertTokenPage(t *testing.T, sqlStore db.DB, fillerSA, victimSA accountRef, fillerState func(i int) (revoked bool, expires *int64)) generatedToken {
	t.Helper()

	generated, err := satokengen.New("sa")
	require.NoError(t, err)

	notRevoked := false
	revoked := true
	now := time.Now().UTC().Truncate(time.Second)
	rows := make([]apikey.APIKey, 0, pageSize+1)

	// Sorts first, so it is inside the single page the scan loads.
	rows = append(rows, apikey.APIKey{
		OrgID:            victimSA.orgID,
		Name:             inPageTokenName,
		Key:              inPageTokenHash,
		Role:             org.RoleViewer,
		Created:          now,
		Updated:          now,
		ServiceAccountId: &victimSA.id,
		IsRevoked:        &notRevoked,
	})

	for i := 1; i < pageSize; i++ {
		isRevoked, expires := fillerState(i)
		revokedPtr := &notRevoked
		if isRevoked {
			revokedPtr = &revoked
		}
		fillerID := fillerSA.id
		rows = append(rows, apikey.APIKey{
			OrgID:            fillerSA.orgID,
			Name:             fmt.Sprintf("a-%04d", i),
			Key:              fmt.Sprintf("placeholder-hash-%04d", i),
			Role:             org.RoleViewer,
			Created:          now,
			Updated:          now,
			Expires:          expires,
			ServiceAccountId: &fillerID,
			IsRevoked:        revokedPtr,
		})
	}

	// Sorts after every "a-*" name, so it is past the fixed page.
	victimID := victimSA.id
	rows = append(rows, apikey.APIKey{
		OrgID:            victimSA.orgID,
		Name:             omittedTokenName,
		Key:              generated.HashedKey,
		Role:             org.RoleViewer,
		Created:          now,
		Updated:          now,
		ServiceAccountId: &victimID,
		IsRevoked:        &notRevoked,
	})

	require.NoError(t, sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Insert(&rows)
		return err
	}))

	return generatedToken{hash: generated.HashedKey, secret: generated.ClientSecret}
}

func assertLeakOutsidePageIsRevoked(t *testing.T, store *ServiceAccountsStoreImpl, victim generatedToken) {
	t.Helper()
	ctx := context.Background()

	authClient := clients.ProvideAPIKey(store.apiKeyService, tracing.InitializeTracerForTest())
	require.NoError(t, authenticate(t, authClient, victim.secret), "omitted token must authenticate before the scan")

	leaked := map[string]struct{}{
		inPageTokenHash: {},
		victim.hash:     {},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { _ = r.Body.Close() }()
		var body struct {
			Hashes []string `json:"hashes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		found := make([]secretscan.Token, 0)
		for _, hash := range body.Hashes {
			if _, ok := leaked[hash]; !ok {
				continue
			}
			found = append(found, secretscan.Token{
				Type:       "grafana_service_account",
				Hash:       hash,
				URL:        "http://example.invalid/report",
				ReportedAt: "2006-01-20T01:02:03Z",
			})
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(found); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)

	cfg := store.cfg
	cfg.Env = setting.Dev
	section := cfg.Raw.Section("secretscan")
	section.Key("base_url").SetValue(server.URL)
	section.Key("revoke").SetValue("true")
	section.Key("oncall_url").SetValue("")

	service, err := secretscan.NewService(store, cfg)
	require.NoError(t, err)
	require.NoError(t, service.CheckTokens(ctx))

	inPage, err := store.apiKeyService.GetAPIKeyByHash(ctx, inPageTokenHash)
	require.NoError(t, err)
	omitted, err := store.apiKeyService.GetAPIKeyByHash(ctx, victim.hash)
	require.NoError(t, err)

	inPageRevoked := inPage.IsRevoked != nil && *inPage.IsRevoked
	omittedRevoked := omitted.IsRevoked != nil && *omitted.IsRevoked
	omittedAuthErr := authenticate(t, authClient, victim.secret)
	t.Logf("in_page_revoked=%v omitted_revoked=%v omitted_auth_error=%v", inPageRevoked, omittedRevoked, omittedAuthErr != nil)

	require.True(t, inPageRevoked, "token inside the first page was not revoked")
	require.True(t, omittedRevoked, "leaked token past the first page was not revoked")
	require.Error(t, omittedAuthErr, "leaked token past the first page still authenticates")
}

func authenticate(t *testing.T, client *clients.APIKey, clientSecret string) error {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://grafana.example/api/org", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+clientSecret)
	_, err = client.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	return err
}

func insertListedTokens(t *testing.T, sqlStore db.DB, sa *user.User, expireOrRevoke bool) {
	t.Helper()
	notRevoked := false
	revoked := true
	expired := int64(1)
	now := time.Now().UTC().Truncate(time.Second)
	saID := sa.ID
	rows := make([]apikey.APIKey, 0, pageSize+1)
	for i := 0; i < pageSize; i++ {
		isRevoked := &notRevoked
		var expires *int64
		if expireOrRevoke {
			if i%2 == 0 {
				expires = &expired
			} else {
				isRevoked = &revoked
			}
		}
		rows = append(rows, apikey.APIKey{
			OrgID:            sa.OrgID,
			Name:             fmt.Sprintf("a-%04d", i),
			Key:              fmt.Sprintf("placeholder-hash-list-%04d", i),
			Role:             org.RoleViewer,
			Created:          now,
			Updated:          now,
			Expires:          expires,
			ServiceAccountId: &saID,
			IsRevoked:        isRevoked,
		})
	}
	rows = append(rows, apikey.APIKey{
		OrgID:            sa.OrgID,
		Name:             omittedTokenName,
		Key:              "placeholder-hash-list-omitted",
		Role:             org.RoleViewer,
		Created:          now,
		Updated:          now,
		ServiceAccountId: &saID,
		IsRevoked:        &notRevoked,
	})
	require.NoError(t, sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Insert(&rows)
		return err
	}))
}

func assertTokenListed(t *testing.T, store *ServiceAccountsStoreImpl, orgID, saID int64) {
	t.Helper()
	ctx := context.Background()

	filtered, err := store.ListTokens(ctx, &serviceaccounts.GetSATokensQuery{
		OrgID:            &orgID,
		ServiceAccountID: &saID,
	})
	require.NoError(t, err)
	global, err := store.ListTokens(ctx, &serviceaccounts.GetSATokensQuery{})
	require.NoError(t, err)

	filteredHasOmitted := tokenNames(filtered)[omittedTokenName]
	globalHasOmitted := tokenNames(global)[omittedTokenName]
	t.Logf("filtered_rows=%d filtered_has_omitted=%v global_rows=%d global_has_omitted=%v", len(filtered), filteredHasOmitted, len(global), globalHasOmitted)
	require.True(t, filteredHasOmitted, "filtered list omitted the token past the first page")
	require.True(t, globalHasOmitted, "unfiltered list omitted the token past the first page")
}

func tokenNames(tokens []apikey.APIKey) map[string]bool {
	names := make(map[string]bool, len(tokens))
	for _, token := range tokens {
		names[token.Name] = true
	}
	return names
}

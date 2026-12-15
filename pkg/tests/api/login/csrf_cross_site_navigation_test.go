package login

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/services/auth/authimpl"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

// placeholderPassword is an obvious non-secret used only to sign the test user in.
const placeholderPassword = "placeholder"

// TestIntegrationCrossSiteGetNavigationDoesNotMutateSession asserts that a top-level
// cross-site GET, which carries the session cookie and omits Origin, cannot end the
// session or change the active organization.
//
// The request includes the metadata a browser attaches to a cross-site document
// navigation (Sec-Fetch-Site: cross-site) and does not set Origin. A fix may reject
// that request, or stop these actions from being performed with GET. Either way the
	// session must still authenticate, the active organization must stay the same, and
	// the session credential must not be rotated.
func TestIntegrationCrossSiteGetNavigationDoesNotMutateSession(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	grafDir, cfgPath := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{
		DisableAnonymous: true,
	})
	addr, env := testinfra.StartGrafanaEnv(t, grafDir, cfgPath)

	created := testinfra.CreateUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
		Login:    "csrf-victim",
		Email:    "csrf-victim@example.com",
		Password: placeholderPassword,
	})

	orgSvc := newOrgService(t, env.SQLStore, env.Cfg)
	otherOrg, err := orgSvc.CreateWithMember(context.Background(), &org.CreateOrgCommand{
		Name:   fmt.Sprintf("csrf-other-org-%d", created.ID),
		UserID: created.ID,
	})
	require.NoError(t, err)
	require.NotEqual(t, created.OrgID, otherOrg.ID, "the user must already belong to two different organizations")

	session := login(t, addr, "csrf-victim", placeholderPassword)
	t.Logf("session cookie SameSite=%v HttpOnly=%v", session.SameSite, session.HttpOnly)

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	activeOrg, orgs := signedInOrg(t, client, addr, session)
	require.Equal(t, created.OrgID, activeOrg)
	require.ElementsMatch(t, []int64{created.OrgID, otherOrg.ID}, orgs)

	t.Run("rotate session", func(t *testing.T) {
		// A session that was just created is inside the rotation skip window.
		// Wait it out so a cross-site GET can reach the rotation itself.
		time.Sleep(authimpl.SkipRotationTime + time.Second)

		resp := crossSiteGET(t, client, addr, "/user/auth-tokens/rotate", session)
		resp.Body.Close()
		require.False(t, sessionCookieReplaced(resp, session), "cross-site GET rotated the session credential")

		status, profile := getProfile(t, client, addr, "/api/user", session)
		require.Equal(t, http.StatusOK, status, "cross-site session rotation rejected the existing session")
		require.Equal(t, activeOrg, profile.OrgID)
	})

	t.Run("switch organization", func(t *testing.T) {
		resp := crossSiteGET(t, client, addr, fmt.Sprintf("/profile/switch-org/%d", otherOrg.ID), session)
		resp.Body.Close()
		require.False(t, sessionCookieCleared(resp, session.Name), "cross-site organization switch cleared the session cookie")

		gotOrg, gotOrgs := signedInOrg(t, client, addr, session)
		require.Equal(t, activeOrg, gotOrg, "cross-site GET changed the active organization")
		require.ElementsMatch(t, orgs, gotOrgs)
	})

	t.Run("logout", func(t *testing.T) {
		resp := crossSiteGET(t, client, addr, "/logout", session)
		resp.Body.Close()
		require.False(t, sessionCookieCleared(resp, session.Name), "cross-site logout cleared the session cookie")

		status, profile := getProfile(t, client, addr, "/api/user", session)
		require.Equal(t, http.StatusOK, status, "cross-site GET /logout ended the session: %+v", profile)
		require.Equal(t, activeOrg, profile.OrgID, "session no longer reports the original organization")
	})
}

func newOrgService(t *testing.T, store db.DB, cfg *setting.Cfg) org.Service {
	t.Helper()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(store), cfgProvider)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(store), cfg, quotaService)
	require.NoError(t, err)
	return orgSvc
}

func login(t *testing.T, addr, username, password string) *http.Cookie {
	t.Helper()

	payload, err := json.Marshal(dtos.LoginCommand{User: username, Password: password})
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/login", addr), bytes.NewReader(payload))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "login failed, status %d, body length %d", resp.StatusCode, len(body))

	var session *http.Cookie
	for _, c := range resp.Cookies() {
		if c.HttpOnly {
			require.Nil(t, session, "login set more than one HttpOnly cookie")
			session = c
		}
	}
	require.NotNil(t, session, "login did not set an HttpOnly session cookie")
	return session
}

// crossSiteGET is a top-level navigation from another site: the session cookie is
// attached, Origin is omitted, and the fetch metadata marks the request cross-site.
func crossSiteGET(t *testing.T, client *http.Client, addr, path string, session *http.Cookie) *http.Response {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s%s", addr, path), nil)
	require.NoError(t, err)
	req.AddCookie(session)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-User", "?1")
	require.Empty(t, req.Header.Get("Origin"))

	resp, err := client.Do(req)
	require.NoError(t, err)
	return resp
}

type profileResponse struct {
	Login string `json:"login"`
	OrgID int64  `json:"orgId"`
}

type orgMembership struct {
	OrgID int64 `json:"orgId"`
}

func signedInOrg(t *testing.T, client *http.Client, addr string, session *http.Cookie) (int64, []int64) {
	t.Helper()

	status, profile := getProfile(t, client, addr, "/api/user", session)
	require.Equal(t, http.StatusOK, status, "session did not authenticate: %+v", profile)
	require.Equal(t, "csrf-victim", profile.Login)

	status, raw := getRaw(t, client, addr, "/api/user/orgs", session)
	require.Equal(t, http.StatusOK, status, "listing organizations failed: %s", raw)

	var memberships []orgMembership
	require.NoError(t, json.Unmarshal(raw, &memberships))
	ids := make([]int64, 0, len(memberships))
	for _, m := range memberships {
		ids = append(ids, m.OrgID)
	}
	return profile.OrgID, ids
}

func getProfile(t *testing.T, client *http.Client, addr, path string, session *http.Cookie) (int, profileResponse) {
	t.Helper()
	status, raw := getRaw(t, client, addr, path, session)
	var profile profileResponse
	if status == http.StatusOK {
		require.NoError(t, json.Unmarshal(raw, &profile))
	}
	return status, profile
}

func getRaw(t *testing.T, client *http.Client, addr, path string, session *http.Cookie) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s%s", addr, path), nil)
	require.NoError(t, err)
	req.AddCookie(session)
	// Same-site follow-up reads. Origin matches the server, so a fix that
	// requires a matching Origin still allows the caller to observe state.
	req.Header.Set("Origin", "http://"+req.URL.Host)
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body
}

func sessionCookieReplaced(resp *http.Response, session *http.Cookie) bool {
	for _, c := range resp.Cookies() {
		if c.Name == session.Name && c.Value != "" && c.Value != session.Value {
			return true
		}
	}
	return false
}

func sessionCookieCleared(resp *http.Response, name string) bool {
	for _, c := range resp.Cookies() {
		if c.Name != name {
			continue
		}
		if c.MaxAge < 0 || c.Value == "" {
			return true
		}
		if !c.Expires.IsZero() && c.Expires.Before(time.Now()) {
			return true
		}
	}
	return false
}

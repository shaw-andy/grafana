package orginvite

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

// placeholderPassword is not a credential. Invite completion requires a
// password that satisfies the minimum length check.
const placeholderPassword = "placeholder-password"

const invitedRole = "Editor"

// TestIntegrationOrgInviteQuotaBypass is the spec for organization user quota
// on every invite path that inserts a membership.
//
// The cap must hold at the moment the membership is inserted. Re-reading the
// member count earlier, including at invite creation or at the start of
// completion, is not enough: a membership committed after that read must still
// cause the completion to be refused, and a refusal must not leave the invitee
// behind as a user or as a member. These assertions fail while completion
// inserts the membership without enforcing the cap in the same transaction.
func TestIntegrationOrgInviteQuotaBypass(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	dir, cfgPath := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{
		DisableAnonymous: true,
		EnableQuota:      true,
		DBMaxConns:       20,
	})
	cfgFile, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0o644)
	require.NoError(t, err)
	_, err = cfgFile.WriteString("\n[users]\nallow_sign_up = true\nauto_assign_org = false\n")
	require.NoError(t, err)
	require.NoError(t, cfgFile.Close())

	addr, env := testinfra.StartGrafanaEnv(t, dir, cfgPath)
	client := &apiClient{
		t:        t,
		base:     "http://" + addr,
		user:     env.Cfg.AdminUser,
		password: env.Cfg.AdminPassword,
		http:     &http.Client{Timeout: 30 * time.Second},
	}

	t.Run("direct add is rejected once the organization is at the cap", func(t *testing.T) {
		client.t = t
		orgID := client.createOrg("quota-direct-add")
		client.setOrgUserLimit(orgID, 1)
		email := "direct-add@example.com"
		client.createUser(email)

		status, body := client.postJSON("/api/org/users", map[string]any{
			"loginOrEmail": email,
			"role":         invitedRole,
		})
		require.Equalf(t, http.StatusForbidden, status, "body=%s", body)
		require.Contains(t, strings.ToLower(string(body)), "quota")
		require.NotContains(t, client.memberEmails(), email)
		require.Equal(t, int64(1), client.orgUserUsage())
	})

	t.Run("inviting an existing user is rejected once the organization is at the cap", func(t *testing.T) {
		client.t = t
		orgID := client.createOrg("quota-existing-invite")
		client.setOrgUserLimit(orgID, 1)
		email := "existing-invite@example.com"
		client.createUser(email)

		status, body := client.postJSON("/api/org/invites", map[string]any{
			"loginOrEmail": email,
			"role":         invitedRole,
			"sendEmail":    false,
		})
		require.NotEqualf(t, http.StatusOK, status, "existing-user invite added a member at the cap: %s", body)
		require.NotContains(t, client.memberEmails(), email)
		member := client.memberByEmail(email)
		require.Nil(t, member)
		require.Equal(t, int64(1), client.orgUserUsage())
	})

	t.Run("pending invites issued under the cap cannot be completed above it", func(t *testing.T) {
		client.t = t
		orgID := client.createOrg("quota-pending-complete")
		// One member (the creator) and a high cap, so every invite is issued
		// while the organization is under the cap.
		client.setOrgUserLimit(orgID, 10)
		require.Equal(t, int64(1), client.orgUserUsage())

		emails := []string{
			"pending-one@example.com",
			"pending-two@example.com",
			"pending-three@example.com",
		}
		for _, email := range emails {
			status, body := client.postJSON("/api/org/invites", map[string]any{
				"loginOrEmail": email,
				"name":         email,
				"role":         invitedRole,
				"sendEmail":    false,
			})
			require.Equalf(t, http.StatusOK, status, "invite create for %s: %s", email, body)
		}
		invites := client.pendingInvites()
		require.Len(t, invites, len(emails))

		// The server administrator lowers the cap to one free slot after the
		// invites exist. Completion has to notice.
		const limit int64 = 2
		client.setOrgUserLimit(orgID, limit)

		for _, invite := range invites {
			status, body := client.completeInvite(invite)
			if status == http.StatusOK {
				continue
			}
			require.NotContainsf(t, strings.ToLower(string(body)), "locked", "completion failed on a database lock: %s", body)
			require.NotContainsf(t, strings.ToLower(string(body)), "busy", "completion failed on a database lock: %s", body)
		}

		client.requireMembershipWithinCap(emails, limit)
	})

	t.Run("concurrent completions cannot pass a quota check made before the insert", func(t *testing.T) {
		client.t = t
		orgID := client.createOrg("quota-concurrent-complete")
		client.setOrgUserLimit(orgID, 10)
		emails := []string{
			"race-one@example.com",
			"race-two@example.com",
			"race-three@example.com",
			"race-four@example.com",
		}
		for _, email := range emails {
			status, body := client.postJSON("/api/org/invites", map[string]any{
				"loginOrEmail": email,
				"name":         email,
				"role":         invitedRole,
				"sendEmail":    false,
			})
			require.Equalf(t, http.StatusOK, status, "invite create for %s: %s", email, body)
		}
		invites := client.pendingInvites()
		require.Len(t, invites, len(emails))

		const limit int64 = 2
		client.setOrgUserLimit(orgID, limit)

		start := make(chan struct{})
		var wg sync.WaitGroup
		statuses := make([]int, len(invites))
		bodies := make([][]byte, len(invites))
		for i, invite := range invites {
			wg.Add(1)
			go func(i int, invite pendingInvite) {
				defer wg.Done()
				<-start
				statuses[i], bodies[i] = client.completeInvite(invite)
			}(i, invite)
		}
		close(start)
		wg.Wait()

		for i, status := range statuses {
			if status == http.StatusOK {
				continue
			}
			body := strings.ToLower(string(bodies[i]))
			require.NotContainsf(t, body, "locked", "completion %d failed on a database lock: %s", i, bodies[i])
			require.NotContainsf(t, body, "busy", "completion %d failed on a database lock: %s", i, bodies[i])
		}
		client.requireMembershipWithinCap(emails, limit)
	})

	t.Run("a membership inserted while completion is in flight still keeps the cap", func(t *testing.T) {
		client.t = t
		orgID := client.createOrg("quota-inflight-complete")
		client.setOrgUserLimit(orgID, 10)
		email := "inflight@example.com"
		status, body := client.postJSON("/api/org/invites", map[string]any{
			"loginOrEmail": email,
			"name":         email,
			"role":         invitedRole,
			"sendEmail":    false,
		})
		require.Equalf(t, http.StatusOK, status, "body=%s", body)
		invites := client.pendingInvites()
		require.Len(t, invites, 1)

		fillerEmail := "inflight-filler@example.com"
		fillerID := client.createUser(fillerEmail)

		const limit int64 = 2
		client.setOrgUserLimit(orgID, limit)

		// Hold a write transaction across the completion attempt, then commit
		// one more member before the completion's insert can land. A quota
		// read that happened before this commit must not be reused.
		started := make(chan struct{})
		release := make(chan struct{})
		txErr := make(chan error, 1)
		go func() {
			txErr <- env.SQLStore.WithTransactionalDbSession(context.Background(), func(sess *db.Session) error {
				if _, err := sess.Exec("UPDATE org SET version = version + 1 WHERE id = ?", orgID); err != nil {
					return err
				}
				close(started)
				<-release
				now := time.Now()
				_, err := sess.Table("org_user").Insert(&org.OrgUser{
					OrgID:   orgID,
					UserID:  fillerID,
					Role:    org.RoleViewer,
					Created: now,
					Updated: now,
				})
				return err
			})
		}()

		<-started
		done := make(chan struct{})
		var completeStatus int
		var completeBody []byte
		go func() {
			defer close(done)
			completeStatus, completeBody = client.completeInvite(invites[0])
		}()

		select {
		case <-done:
			// Completion finished without waiting for the write lock. The
			// membership it inserted is still subject to the cap once the
			// overlapping member commits.
		case <-time.After(500 * time.Millisecond):
		}
		close(release)

		require.NoError(t, <-txErr)
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("invite completion did not finish after the overlapping membership committed")
		}

		if completeStatus != http.StatusOK {
			lower := strings.ToLower(string(completeBody))
			require.NotContains(t, lower, "locked", "completion failed on a database lock: %s", completeBody)
			require.NotContains(t, lower, "busy", "completion failed on a database lock: %s", completeBody)
		}

		require.LessOrEqual(t, client.orgUserUsage(), limit)
		require.NotContains(t, client.memberEmails(), email)
		if completeStatus != http.StatusOK {
			status, body := client.lookupUser(email)
			require.Equalf(t, http.StatusNotFound, status, "refused completion left a user behind: %s", body)
		} else {
			t.Fatalf("completion succeeded while another membership consumed the last slot: %s", completeBody)
		}
		require.Contains(t, client.memberEmails(), fillerEmail)
		require.Equal(t, limit, client.orgUserUsage())
	})

	t.Run("signup completion cannot apply a pending invite above the cap", func(t *testing.T) {
		client.t = t
		orgID := client.createOrg("quota-signup-invite")
		client.setOrgUserLimit(orgID, 10)
		email := "signup-invite@example.com"
		status, body := client.postJSON("/api/org/invites", map[string]any{
			"loginOrEmail": email,
			"name":         email,
			"role":         invitedRole,
			"sendEmail":    false,
		})
		require.Equalf(t, http.StatusOK, status, "body=%s", body)
		require.Len(t, client.pendingInvites(), 1)

		const limit int64 = 1
		client.setOrgUserLimit(orgID, limit)

		status, body = client.postJSONNoAuth("/api/user/signup/step2", map[string]any{
			"email":    email,
			"name":     "Signup Invite",
			"username": "signup-invite",
			"password": placeholderPassword,
		})
		if status != http.StatusOK {
			lower := strings.ToLower(string(body))
			require.NotContains(t, lower, "locked", "signup failed on a database lock: %s", body)
			require.NotContains(t, lower, "busy", "signup failed on a database lock: %s", body)
			require.Containsf(t, lower, "quota", "signup failed before the invite could be applied: %s", body)
		}

		// Signup may create the account. This organization must not gain the
		// invitee, and the pending invite must not have been consumed.
		require.Equal(t, limit, client.orgUserUsage())
		require.NotContains(t, client.memberEmails(), email)
		pending := client.pendingInvites()
		require.Len(t, pending, 1)
		require.Equal(t, email, pending[0].Email)
		if status == http.StatusOK {
			lookupStatus, lookupBody := client.lookupUser(email)
			require.Equalf(t, http.StatusOK, lookupStatus, "signup reported success without creating the account: %s", lookupBody)
		}
	})
}

type pendingInvite struct {
	Email string `json:"email"`
	Code  string `json:"code"`
	Role  string `json:"role"`
}

type orgMember struct {
	Email string `json:"email"`
	Login string `json:"login"`
	Role  string `json:"role"`
}

type apiClient struct {
	t        *testing.T
	base     string
	user     string
	password string
	http     *http.Client
}

func (c *apiClient) createOrg(name string) int64 {
	c.t.Helper()
	// Org creation is quota-checked against the caller's active organization.
	// Return to the main organization, whose member cap stays at the default,
	// so a previous case that filled its own cap cannot block the next one.
	status, body := c.postJSON("/api/user/using/1", nil)
	require.Equalf(c.t, http.StatusOK, status, "switch to main org: %s", body)
	status, body = c.postJSON("/api/orgs", map[string]string{"name": name})
	require.Equalf(c.t, http.StatusOK, status, "create org: %s", body)
	var created struct {
		OrgID int64 `json:"orgId"`
	}
	require.NoError(c.t, json.Unmarshal(body, &created))
	require.NotZero(c.t, created.OrgID)
	status, body = c.postJSON(fmt.Sprintf("/api/user/using/%d", created.OrgID), nil)
	require.Equalf(c.t, http.StatusOK, status, "switch org: %s", body)
	return created.OrgID
}

func (c *apiClient) setOrgUserLimit(orgID, limit int64) {
	c.t.Helper()
	status, body := c.doJSON(http.MethodPut, fmt.Sprintf("/api/orgs/%d/quotas/org_user", orgID), map[string]any{
		"limit":  limit,
		"target": "org_user",
	}, true)
	require.Equalf(c.t, http.StatusOK, status, "set quota: %s", body)

	var quotas []struct {
		Target string `json:"target"`
		Limit  int64  `json:"limit"`
		Used   int64  `json:"used"`
	}
	status, body = c.doJSON(http.MethodGet, "/api/org/quotas", nil, true)
	require.Equalf(c.t, http.StatusOK, status, "get quotas: %s", body)
	require.NoError(c.t, json.Unmarshal(body, &quotas))
	var found bool
	for _, q := range quotas {
		if q.Target == "org_user" {
			found = true
			require.Equal(c.t, limit, q.Limit)
		}
	}
	require.True(c.t, found, "org_user quota missing: %s", body)
}

func (c *apiClient) createUser(email string) int64 {
	c.t.Helper()
	login := strings.ReplaceAll(strings.Split(email, "@")[0], ".", "-")
	status, body := c.postJSON("/api/admin/users", map[string]any{
		"email":    email,
		"login":    login,
		"name":     login,
		"password": placeholderPassword,
	})
	require.Equalf(c.t, http.StatusOK, status, "create user %s: %s", email, body)
	var created struct {
		ID int64 `json:"id"`
	}
	require.NoError(c.t, json.Unmarshal(body, &created))
	require.NotZero(c.t, created.ID)
	return created.ID
}

func (c *apiClient) pendingInvites() []pendingInvite {
	c.t.Helper()
	status, body := c.doJSON(http.MethodGet, "/api/org/invites", nil, true)
	require.Equalf(c.t, http.StatusOK, status, "list invites: %s", body)
	var invites []pendingInvite
	require.NoError(c.t, json.Unmarshal(body, &invites))
	return invites
}

func (c *apiClient) completeInvite(invite pendingInvite) (int, []byte) {
	c.t.Helper()
	username := strings.ReplaceAll(strings.Split(invite.Email, "@")[0], ".", "-")
	return c.postJSONNoAuth("/api/user/invite/complete", map[string]any{
		"inviteCode": invite.Code,
		"email":      invite.Email,
		"name":       invite.Email,
		"username":   username,
		"password":   placeholderPassword,
	})
}

func (c *apiClient) memberEmails() []string {
	c.t.Helper()
	members := c.members()
	emails := make([]string, 0, len(members))
	for _, member := range members {
		emails = append(emails, member.Email)
	}
	return emails
}

func (c *apiClient) memberByEmail(email string) *orgMember {
	c.t.Helper()
	for _, member := range c.members() {
		if strings.EqualFold(member.Email, email) {
			copy := member
			return &copy
		}
	}
	return nil
}

func (c *apiClient) members() []orgMember {
	c.t.Helper()
	status, body := c.doJSON(http.MethodGet, "/api/org/users", nil, true)
	require.Equalf(c.t, http.StatusOK, status, "list members: %s", body)
	var members []orgMember
	require.NoError(c.t, json.Unmarshal(body, &members))
	return members
}

func (c *apiClient) orgUserUsage() int64 {
	c.t.Helper()
	status, body := c.doJSON(http.MethodGet, "/api/org/quotas", nil, true)
	require.Equalf(c.t, http.StatusOK, status, "get quotas: %s", body)
	var quotas []struct {
		Target string `json:"target"`
		Used   int64  `json:"used"`
	}
	require.NoError(c.t, json.Unmarshal(body, &quotas))
	for _, q := range quotas {
		if q.Target == "org_user" {
			return q.Used
		}
	}
	c.t.Fatalf("org_user quota missing: %s", body)
	return 0
}

func (c *apiClient) lookupUser(email string) (int, []byte) {
	c.t.Helper()
	return c.doJSON(http.MethodGet, "/api/users/lookup?loginOrEmail="+url.QueryEscape(email), nil, true)
}

// requireMembershipWithinCap checks the quota after every issued invite has
// been completed. The organization must be full, because a slot was free when
// the invites were issued, and it must not be over the cap. An invitee who did
// not become a member must not exist as a user either: creating the account
// and then refusing the membership is still the bypass's side effect.
func (c *apiClient) requireMembershipWithinCap(emails []string, limit int64) {
	c.t.Helper()
	require.Equal(c.t, limit, c.orgUserUsage(), "membership count after invite completion")
	require.LessOrEqual(c.t, int64(len(c.members())), limit)
	for _, email := range emails {
		member := c.memberByEmail(email)
		if member != nil {
			require.Equal(c.t, invitedRole, member.Role, "invitee %s joined with a different role", email)
			continue
		}
		status, body := c.lookupUser(email)
		require.Equalf(c.t, http.StatusNotFound, status, "invitee %s was not given a membership but the account was created: %s", email, body)
	}
}

func (c *apiClient) postJSON(path string, payload any) (int, []byte) {
	c.t.Helper()
	return c.doJSON(http.MethodPost, path, payload, true)
}

func (c *apiClient) postJSONNoAuth(path string, payload any) (int, []byte) {
	c.t.Helper()
	return c.doJSON(http.MethodPost, path, payload, false)
}

func (c *apiClient) doJSON(method, path string, payload any, auth bool) (int, []byte) {
	c.t.Helper()
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		require.NoError(c.t, err)
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	require.NoError(c.t, err)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth {
		req.SetBasicAuth(c.user, c.password)
	}
	resp, err := c.http.Do(req)
	require.NoError(c.t, err)
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(c.t, err)
	return resp.StatusCode, respBody
}

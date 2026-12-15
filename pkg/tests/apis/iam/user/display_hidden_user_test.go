package user

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	iam "github.com/grafana/grafana/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationDisplayHiddenUsers checks that a signed-in user who is not a
// Grafana server administrator cannot learn a hidden account's login, email,
// display name, uid, or internal id from the identity display route.
//
// hidden_users is the operator setting that keeps those accounts out of user
// search. Display must apply the same rule for lookups by internal id and by
// uid, including service accounts, whether the row is resolved from legacy SQL
// or from the search index. Grafana server administrators, and the hidden
// account itself, still receive the display entry. A non-hidden account
// requested in the same call is still returned.
//
// The test fails while display returns hidden identities.
func TestIntegrationDisplayHiddenUsers(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	for _, mode := range []rest.DualWriterMode{rest.Mode0, rest.Mode5} {
		t.Run(fmt.Sprintf("dual writer mode %d", mode), func(t *testing.T) {
			helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
				AppModeProduction:      false,
				DisableAnonymous:       true,
				RBACSingleOrganization: true,
				APIServerStorageType:   "unified",
				UnifiedStorageConfig: map[string]setting.UnifiedStorageConfig{
					"users.iam.grafana.app":           {DualWriterMode: mode},
					"serviceaccounts.iam.grafana.app": {DualWriterMode: mode},
				},
				EnableFeatureToggles: []string{
					featuremgmt.FlagGrafanaAPIServerWithExperimentalAPIs,
					featuremgmt.FlagKubernetesUsersApi,
				},
			})
			t.Cleanup(helper.Shutdown)

			require.True(t, helper.Org1.Admin.Identity.GetIsGrafanaAdmin())
			require.False(t, helper.Org1.Viewer.Identity.GetIsGrafanaAdmin())

			t.Run("legacy user looked up by internal id and uid", func(t *testing.T) {
				hidden := helper.CreateUser("hidden-display-user", apis.Org1, org.RoleNone, nil)
				hiddenID := mustInternalID(t, hidden)
				hiddenUID := hidden.Identity.GetRawIdentifier()
				login := hidden.Identity.GetLogin()
				email := hidden.Identity.GetEmail()
				require.NotEmpty(t, hiddenUID)
				require.NotEmpty(t, login)
				require.NotEmpty(t, email)

				// An empty profile name is the case that falls back to login, then email.
				clearUserName(t, helper, hiddenID)

				visible := helper.Org1.Editor
				visibleID := mustInternalID(t, visible)

				withHiddenLogin(t, helper, login, func() {
					assertHiddenDisplay(t, helper, hidden, hiddenID, hiddenUID, login, email, visible, visibleID)
				})
			})

			t.Run("service account looked up by internal id", func(t *testing.T) {
				sa := helper.CreateServiceAccount(helper.Org1.Admin, "hidden-sa", helper.Org1.OrgID, org.RoleNone)
				require.NotZero(t, sa.Id)
				require.NotEmpty(t, sa.Login)
				require.NotEmpty(t, sa.UID)
				clearUserName(t, helper, sa.Id)

				visible := helper.Org1.Editor
				visibleID := mustInternalID(t, visible)

				withHiddenLogin(t, helper, sa.Login, func() {
					// Service accounts have no signed-in session in this helper.
					// Server admins still see them; every other signed-in user does not.
					assertCallerCannotSeeHidden(t, helper, helper.Org1.Viewer, sa.Id, sa.UID, sa.Login, "", visible, visibleID)
					assertCallerSeesHidden(t, helper, helper.Org1.Admin, sa.Id, sa.UID, sa.Login)
				})
			})

		})
	}
}

// TestIntegrationDisplayHiddenUsersDefaultConfig is the same disclosure check
// with no experimental API flags, which is how Grafana starts by default.
func TestIntegrationDisplayHiddenUsersDefaultConfig(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		AppModeProduction:      false,
		DisableAnonymous:       true,
		RBACSingleOrganization: true,
	})
	t.Cleanup(helper.Shutdown)

	hidden := helper.CreateUser("hidden-display-user", apis.Org1, org.RoleNone, nil)
	hiddenID := mustInternalID(t, hidden)
	hiddenUID := hidden.Identity.GetRawIdentifier()
	login := hidden.Identity.GetLogin()
	email := hidden.Identity.GetEmail()
	clearUserName(t, helper, hiddenID)

	visible := helper.Org1.Editor
	withHiddenLogin(t, helper, login, func() {
		assertHiddenDisplay(t, helper, hidden, hiddenID, hiddenUID, login, email, visible, mustInternalID(t, visible))
	})
}

func assertHiddenDisplay(t *testing.T, helper *apis.K8sTestHelper, hidden apis.User, hiddenID int64, hiddenUID, login, email string, visible apis.User, visibleID int64) {
	t.Helper()

	assertCallerCannotSeeHidden(t, helper, helper.Org1.Viewer, hiddenID, hiddenUID, login, email, visible, visibleID)
	assertCallerSeesHidden(t, helper, helper.Org1.Admin, hiddenID, hiddenUID, login)
	assertCallerSeesHidden(t, helper, hidden, hiddenID, hiddenUID, login)
}

func assertCallerCannotSeeHidden(t *testing.T, helper *apis.K8sTestHelper, caller apis.User, hiddenID int64, hiddenUID, login, email string, visible apis.User, visibleID int64) {
	t.Helper()

	idKey := strconv.FormatInt(hiddenID, 10)
	visibleKey := strconv.FormatInt(visibleID, 10)

	// Numeric id, typed id, and uid. The id forms are how a caller walks accounts
	// without already knowing a login.
	byID, status, body := getDisplay(t, helper, caller, idKey, "user:"+idKey, visibleKey)
	require.Equal(t, http.StatusOK, status, "a signed-in non-admin can call display: %s", body)
	requireIdentityPresent(t, byID, visibleID)
	assertNoHiddenIdentity(t, byID, hiddenID, hiddenUID, login, email)
	raw := string(body)
	require.NotContains(t, raw, login)
	if email != "" {
		require.NotContains(t, raw, email)
	}
	require.NotContains(t, raw, hiddenUID)

	byUID, status, body := getDisplay(t, helper, caller, hiddenUID, "user:"+hiddenUID, visible.Identity.GetRawIdentifier())
	require.Equal(t, http.StatusOK, status, "display by uid: %s", body)
	requireIdentityPresent(t, byUID, visibleID)
	assertNoHiddenIdentity(t, byUID, hiddenID, hiddenUID, login, email)
	raw = string(body)
	require.NotContains(t, raw, login)
	if email != "" {
		require.NotContains(t, raw, email)
	}
}

func assertCallerSeesHidden(t *testing.T, helper *apis.K8sTestHelper, caller apis.User, hiddenID int64, hiddenUID, login string) {
	t.Helper()

	res, status, body := getDisplay(t, helper, caller, strconv.FormatInt(hiddenID, 10))
	require.Equal(t, http.StatusOK, status, "display for a caller who may see the account: %s", body)
	item := findByInternalID(res, hiddenID)
	require.NotNil(t, item, "caller %s should receive the hidden account", caller.Identity.GetLogin())
	require.Equal(t, hiddenUID, item.Identity.Name)
	require.NotEmpty(t, item.DisplayName)
	// Empty profile name falls back to the login. Callers who are allowed to see
	// the account still receive that fallback.
	require.Equal(t, login, item.DisplayName)
}

func assertNoHiddenIdentity(t *testing.T, res *iam.DisplayList, hiddenID int64, hiddenUID, login, email string) {
	t.Helper()
	for _, item := range res.Items {
		if hiddenID != 0 {
			require.NotEqual(t, hiddenID, item.InternalID)
		}
		require.NotEqual(t, hiddenUID, item.Identity.Name)
		if login != "" {
			require.NotEqual(t, login, item.DisplayName)
		}
		if email != "" {
			require.NotEqual(t, email, item.DisplayName)
		}
	}
}

func requireIdentityPresent(t *testing.T, res *iam.DisplayList, id int64) {
	t.Helper()
	require.NotNil(t, findByInternalID(res, id), "non-hidden identity %d should still be returned", id)
}

func findByInternalID(res *iam.DisplayList, id int64) *iam.Display {
	if res == nil {
		return nil
	}
	for i := range res.Items {
		if res.Items[i].InternalID == id {
			return &res.Items[i]
		}
	}
	return nil
}

func getDisplay(t *testing.T, helper *apis.K8sTestHelper, caller apis.User, keys ...string) (*iam.DisplayList, int, []byte) {
	t.Helper()
	ns := helper.Namespacer(caller.Identity.GetOrgID())
	q := url.Values{}
	for _, key := range keys {
		q.Add("key", key)
	}
	path := fmt.Sprintf("/apis/iam.grafana.app/v0alpha1/namespaces/%s/display?%s", ns, q.Encode())
	res := &iam.DisplayList{}
	rsp := apis.DoRequest(helper, apis.RequestParams{
		User:   caller,
		Method: http.MethodGet,
		Path:   path,
	}, res)
	if rsp.Response == nil {
		t.Fatalf("no response for %s", path)
	}
	return res, rsp.Response.StatusCode, rsp.Body
}

func withHiddenLogin(t *testing.T, helper *apis.K8sTestHelper, login string, fn func()) {
	t.Helper()
	helper.GetEnv().Cfg.HiddenUsers[login] = struct{}{}
	t.Cleanup(func() {
		delete(helper.GetEnv().Cfg.HiddenUsers, login)
	})
	fn()
}

func clearUserName(t *testing.T, helper *apis.K8sTestHelper, id int64) {
	t.Helper()
	err := helper.GetEnv().SQLStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Exec("UPDATE "+helper.GetEnv().SQLStore.Quote("user")+" SET name = ? WHERE id = ?", "", id)
		return err
	})
	require.NoError(t, err)
}

func mustInternalID(t *testing.T, u apis.User) int64 {
	t.Helper()
	id, err := u.Identity.GetInternalID()
	require.NoError(t, err)
	require.NotZero(t, id)
	return id
}

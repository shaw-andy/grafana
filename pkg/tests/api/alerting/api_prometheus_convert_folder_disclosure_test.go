package alerting

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationHiddenImportedFolderTitleIsNotDisclosedByRuleImport is the spec for
// folder-existence disclosure on Prometheus rule import.
//
// An administrator imports a namespace, which creates a root folder whose UID is a
// hash of the title. After the Editor role is removed from that folder, an Editor
// who can still call the convert API must not be able to tell that title from a
// title that was never imported. A taken hashed UID comes back as HTTP 404, because
// the not-found lookup is joined with the create conflict and preferred over it,
// while a free title is HTTP 202.
//
// The test fails while that difference exists. A fix must make the hidden title
// and a free title return the same HTTP 202 body, must not write the probe rule
// into the folder the editor cannot see, and must leave that folder unreadable.
func TestIntegrationHiddenImportedFolderTitleIsNotDisclosedByRuleImport(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	addr, env := getStandardSharedEnv(t)
	admin := newAlertingApiClient(addr, "admin", "admin")

	editorLogin := "editor-disclose-" + uuid.NewString()
	createUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
		DefaultOrgRole: string(org.RoleEditor),
		OrgID:          1,
		Password:       "editor",
		Login:          editorLogin,
	})
	editor := newAlertingApiClient(addr, editorLogin, "editor")

	ds := admin.CreateDatasource(t, "prometheus")
	dsUID := ds.Body.Datasource.UID
	require.NotEmpty(t, dsUID)
	t.Cleanup(func() {
		admin.DeleteDatasource(t, dsUID)
	})

	adminID := signedInUserID(t, admin)

	// POST /api/convert/prometheus/config/v1/rules and
	// POST /api/convert/prometheus/config/v1/rules/{NamespaceTitle} both call
	// RouteConvertPrometheusPostRuleGroups. The cortex/loki aliases delegate to
	// those same handlers; one of them is included so the alias is not a separate path.
	cases := []struct {
		name string
		post func(t *testing.T, client apiClient, title string, group apimodels.PrometheusRuleGroup) (int, string)
	}{
		{
			name: "post rules map",
			post: func(t *testing.T, client apiClient, title string, group apimodels.PrometheusRuleGroup) (int, string) {
				t.Helper()
				_, status, body := client.RawConvertPrometheusPostRuleGroups(t, dsUID, map[string][]apimodels.PrometheusRuleGroup{
					title: {group},
				}, map[string]string{"Content-Type": "application/json"})
				return status, body
			},
		},
		{
			name: "post one namespace",
			post: func(t *testing.T, client apiClient, title string, group apimodels.PrometheusRuleGroup) (int, string) {
				t.Helper()
				_, status, body := client.RawConvertPrometheusPostRuleGroup(t, title, dsUID, group, map[string]string{"Content-Type": "application/json"})
				return status, body
			},
		},
		{
			name: "post rules map via cortex alias",
			post: func(t *testing.T, client apiClient, title string, group apimodels.PrometheusRuleGroup) (int, string) {
				t.Helper()
				client.prometheusConversionUseLokiPaths = true
				_, status, body := client.RawConvertPrometheusPostRuleGroups(t, dsUID, map[string][]apimodels.PrometheusRuleGroup{
					title: {group},
				}, map[string]string{"Content-Type": "application/json"})
				return status, body
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
			hiddenTitle := "hidden" + suffix
			freshTitle := "fresh" + suffix
			originalAlert := "original-" + suffix
			probeAlert := "probe-" + suffix
			freshAlert := "fresh-alert-" + suffix

			adminStatus, adminBody := tc.post(t, admin, hiddenTitle, promGroup("original-group", originalAlert))
			require.Equalf(t, http.StatusAccepted, adminStatus, "admin import of a new namespace failed: %s", adminBody)

			hidden := waitForFolderTitle(t, admin, hiddenTitle)
			t.Cleanup(func() {
				deleteFoldersByTitle(t, addr, hiddenTitle)
				deleteFoldersByTitle(t, addr, freshTitle)
			})

			setFolderPermissions(t, addr, hidden.UID, []map[string]interface{}{
				{"userId": adminID, "permission": 4},
			})

			require.Eventually(t, func() bool {
				editor.ReloadCachedPermissions(t)
				_, seen := folderByTitle(listFolders(t, editor), hiddenTitle)
				return !seen
			}, 15*time.Second, 250*time.Millisecond, "editor folder list still contains %q", hiddenTitle)

			folderStatus, folderBody := getFolder(t, editor, hidden.UID)
			require.NotEqualf(t, http.StatusOK, folderStatus, "editor can read the hidden folder: %s", folderBody)

			// Reads and deletes look the folder up by title and do not create one.
			// A hidden title and a title that was never imported must match, and the
			// delete must not remove the folder the editor cannot see.
			unknownTitle := "unknown" + suffix
			hiddenGet, hiddenGetBody := getConvertNamespace(t, editor, hiddenTitle)
			unknownGet, unknownGetBody := getConvertNamespace(t, editor, unknownTitle)
			require.Equalf(t, unknownGet, hiddenGet, "GET namespace disclosed a hidden title\nhidden: %d %s\nunknown: %d %s", hiddenGet, hiddenGetBody, unknownGet, unknownGetBody)
			require.Equalf(t, normalizeTitle(unknownGetBody, unknownTitle), normalizeTitle(hiddenGetBody, hiddenTitle), "GET namespace body disclosed a hidden title")

			_, hiddenDel, hiddenDelBody := editor.RawConvertPrometheusDeleteNamespace(t, hiddenTitle, nil)
			_, unknownDel, unknownDelBody := editor.RawConvertPrometheusDeleteNamespace(t, unknownTitle, nil)
			require.Equalf(t, unknownDel, hiddenDel, "DELETE namespace disclosed a hidden title\nhidden: %d %s\nunknown: %d %s", hiddenDel, hiddenDelBody, unknownDel, unknownDelBody)
			require.Equalf(t, normalizeTitle(unknownDelBody, unknownTitle), normalizeTitle(hiddenDelBody, hiddenTitle), "DELETE namespace body disclosed a hidden title")
			_, stillThere := folderByTitle(listFolders(t, admin), hiddenTitle)
			require.True(t, stillThere, "delete of a hidden title removed the folder")

			freshStatus, freshBody := tc.post(t, editor, freshTitle, promGroup("fresh-group", freshAlert))
			require.Equalf(t, http.StatusAccepted, freshStatus, "editor could not import a namespace title that does not exist yet: %s", freshBody)

			hiddenStatus, hiddenBody := tc.post(t, editor, hiddenTitle, promGroup("probe-group", probeAlert))
			require.Equalf(t, freshStatus, hiddenStatus, "import of a hidden namespace title must be indistinguishable from a new title\nhidden: %d %s\nfresh: %d %s", hiddenStatus, hiddenBody, freshStatus, freshBody)
			require.Equalf(t, normalizeTitle(freshBody, freshTitle), normalizeTitle(hiddenBody, hiddenTitle), "import body disclosed whether the namespace title already existed\nhidden: %s\nfresh: %s", hiddenBody, freshBody)
			require.Equalf(t, http.StatusAccepted, hiddenStatus, "hidden title import must succeed the same way a new title does: %s", hiddenBody)
			require.NotContains(t, hiddenBody, "version-mismatch")
			require.NotContains(t, hiddenBody, "changed by someone else")
			require.NotContains(t, hiddenBody, "already exists")

			rules, rulesStatus, rulesBody := admin.GetAllRulesGroupInFolderWithStatus(t, hidden.UID)
			require.Equalf(t, http.StatusAccepted, rulesStatus, "admin could not read rules in the hidden folder: %s", rulesBody)
			rulesJSON := string(rulesBody)
			require.Contains(t, rulesJSON, originalAlert, "original imported rule disappeared: %#v", rules)
			require.NotContains(t, rulesJSON, probeAlert, "probe rule was written into the folder the editor cannot see")

			folderStatus, folderBody = getFolder(t, editor, hidden.UID)
			require.NotEqualf(t, http.StatusOK, folderStatus, "import revealed the hidden folder to the editor: %s", folderBody)
		})
	}

	t.Run("inaccessible parent is not an oracle", func(t *testing.T) {
		suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
		parentUID := "parent" + suffix[:8]
		parentTitle := "parent-" + suffix
		hiddenTitle := "child" + suffix
		freshTitle := "otherchild" + suffix

		admin.CreateFolder(t, parentUID, parentTitle)
		t.Cleanup(func() {
			deleteFoldersByTitle(t, addr, hiddenTitle)
			deleteFoldersByTitle(t, addr, freshTitle)
			for _, child := range listChildFolders(t, newAlertingApiClient(addr, "admin", "admin"), parentUID) {
				deleteFolder(t, addr, child.UID)
			}
			deleteFolder(t, addr, parentUID)
		})

		headers := map[string]string{
			"Content-Type":                  "application/json",
			"X-Grafana-Alerting-Folder-UID": parentUID,
		}
		_, status, body := admin.RawConvertPrometheusPostRuleGroups(t, dsUID, map[string][]apimodels.PrometheusRuleGroup{
			hiddenTitle: {promGroup("child-group", "child-original-"+suffix)},
		}, headers)
		require.Equalf(t, http.StatusAccepted, status, "admin import under a parent folder failed: %s", body)

		setFolderPermissions(t, addr, parentUID, []map[string]interface{}{
			{"userId": adminID, "permission": 4},
		})
		editor.ReloadCachedPermissions(t)

		post := func(title, alert string) (int, string) {
			t.Helper()
			_, st, b := editor.RawConvertPrometheusPostRuleGroups(t, dsUID, map[string][]apimodels.PrometheusRuleGroup{
				title: {promGroup("g-"+alert, alert)},
			}, headers)
			return st, b
		}
		hiddenStatus, hiddenBody := post(hiddenTitle, "child-probe-"+suffix)
		freshStatus, freshBody := post(freshTitle, "child-fresh-"+suffix)
		require.Equalf(t, freshStatus, hiddenStatus, "import under a parent the editor cannot read disclosed a child title\nhidden: %d %s\nfresh: %d %s", hiddenStatus, hiddenBody, freshStatus, freshBody)
		require.Equalf(t, normalizeTitle(freshBody, freshTitle), normalizeTitle(hiddenBody, hiddenTitle), "import body under an unreadable parent disclosed a child title")
		require.NotEqualf(t, http.StatusAccepted, hiddenStatus, "editor imported into a parent folder they cannot read: %s", hiddenBody)
	})
}

func promGroup(group, alert string) apimodels.PrometheusRuleGroup {
	forDuration := model.Duration(10 * time.Second)
	interval, err := model.ParseDuration("20s")
	if err != nil {
		panic(err)
	}
	return apimodels.PrometheusRuleGroup{
		Name:     group,
		Interval: interval,
		Rules: []apimodels.PrometheusRule{{
			Alert: alert,
			Expr:  "vector(1)",
			For:   &forDuration,
		}},
	}
}

func signedInUserID(t *testing.T, client apiClient) int64 {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, client.url+"/api/user", nil)
	require.NoError(t, err)
	user, status, body := sendRequestJSON[struct {
		ID int64 `json:"id"`
	}](t, req, http.StatusOK)
	requireStatusCode(t, http.StatusOK, status, body)
	require.NotZero(t, user.ID)
	return user.ID
}

func listFolders(t *testing.T, client apiClient) []dtos.FolderSearchHit {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, client.url+"/api/folders?limit=5000", nil)
	require.NoError(t, err)
	hits, status, body := sendRequestJSON[[]dtos.FolderSearchHit](t, req, http.StatusOK)
	requireStatusCode(t, http.StatusOK, status, body)
	return hits
}

func folderByTitle(hits []dtos.FolderSearchHit, title string) (dtos.FolderSearchHit, bool) {
	for _, hit := range hits {
		if hit.Title == title {
			return hit, true
		}
	}
	return dtos.FolderSearchHit{}, false
}

func waitForFolderTitle(t *testing.T, client apiClient, title string) dtos.FolderSearchHit {
	t.Helper()
	var found dtos.FolderSearchHit
	require.Eventually(t, func() bool {
		hit, ok := folderByTitle(listFolders(t, client), title)
		if ok {
			found = hit
		}
		return ok
	}, 20*time.Second, 250*time.Millisecond, "folder %q was not listed", title)
	return found
}

func getFolder(t *testing.T, client apiClient, uid string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/folders/%s", client.url, uid), nil)
	require.NoError(t, err)
	_, status, body := sendRequestJSON[map[string]any](t, req, http.StatusOK)
	return status, body
}

func getConvertNamespace(t *testing.T, client apiClient, title string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/convert/prometheus/config/v1/rules/%s", client.url, title), nil)
	require.NoError(t, err)
	body, status, err := sendRequestRaw(t, req)
	require.NoError(t, err)
	return status, string(body)
}

func listChildFolders(t *testing.T, client apiClient, parentUID string) []dtos.FolderSearchHit {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/folders?limit=5000&parentUid=%s", client.url, parentUID), nil)
	require.NoError(t, err)
	hits, status, body := sendRequestJSON[[]dtos.FolderSearchHit](t, req, http.StatusOK)
	requireStatusCode(t, http.StatusOK, status, body)
	return hits
}

func normalizeTitle(body, title string) string {
	return strings.ReplaceAll(body, title, "<title>")
}

func deleteFoldersByTitle(t *testing.T, addr, title string) {
	t.Helper()
	admin := newAlertingApiClient(addr, "admin", "admin")
	for _, hit := range listFolders(t, admin) {
		if hit.Title == title {
			deleteFolder(t, addr, hit.UID)
		}
	}
}

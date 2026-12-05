package folder

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/dashboards/dashboardaccess"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationFileProvisioningDoesNotAdoptEditorOwnedFolder is the spec for
// title-based folder adoption in classic file provisioning.
//
// An Editor can create a root folder, which grants that user folder admin, and
// can then remove the Editor and Viewer grants. Dashboard file provisioning
// (the folder field, and foldersFromFilesStructure) and alert-rule file
// provisioning look that folder up by title when no UID is pinned. They must
// not place provisioned objects into that folder while leaving the Editor as
// admin and the org-wide Editor and Viewer grants absent.
//
// A correct fix either refuses to provision into the colliding folder, creates
// a different folder and leaves the Editor's folder untouched (including its
// managed-by annotation), or adopts the folder only after replacing its
// permissions with the grants a provisioner-created folder would have. These
// tests fail while the current adoption behavior is present.
func TestIntegrationFileProvisioningDoesNotAdoptEditorOwnedFolder(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	opts := testinfra.GrafanaOpts{
		DisableAnonymous:      true,
		AppModeProduction:     true,
		APIServerStorageType:  "unified",
		EnableUnifiedAlerting: true,
	}
	opts.Dir, opts.DirPath = testinfra.CreateGrafDir(t, opts)

	provRoot := filepath.Join(opts.Dir, "conf", "provisioning")
	require.NoError(t, os.MkdirAll(filepath.Join(provRoot, "dashboards"), 0o750))
	require.NoError(t, os.MkdirAll(filepath.Join(provRoot, "alerting"), 0o750))

	helper := apis.NewK8sTestHelper(t, opts)
	attacker := helper.Org1.Editor
	otherEditor := helper.CreateUser("other-editor", apis.Org1, org.RoleEditor, nil)
	viewer := helper.Org1.Viewer
	admin := helper.Org1.Admin

	attackerID, err := attacker.Identity.GetInternalID()
	require.NoError(t, err)

	titleFolder := createRootFolder(t, helper, attacker, "Adopt Me")
	treeFolder := createRootFolder(t, helper, attacker, "treeroot")
	alertFolder := createRootFolder(t, helper, attacker, "AlertAdopt")
	for _, uid := range []string{titleFolder, treeFolder, alertFolder} {
		restrictFolderToUser(t, helper, attacker, uid, attackerID)
		requireStatus(t, helper, otherEditor, http.MethodGet, "/api/folders/"+uid, nil, http.StatusForbidden, http.StatusNotFound)
		requireStatus(t, helper, viewer, http.MethodGet, "/api/folders/"+uid, nil, http.StatusForbidden, http.StatusNotFound)
		requireStatus(t, helper, attacker, http.MethodGet, "/api/folders/"+uid, nil, http.StatusOK)
		requireStatus(t, helper, admin, http.MethodGet, "/api/folders/"+uid, nil, http.StatusOK)
	}

	dashRoot := filepath.Join(opts.Dir, "data", "provision-dashboards")
	titleDir := filepath.Join(dashRoot, "by-title")
	treeDir := filepath.Join(dashRoot, "by-tree", "treeroot", "child")
	require.NoError(t, os.MkdirAll(titleDir, 0o750))
	require.NoError(t, os.MkdirAll(treeDir, 0o750))
	writeDashboardFile(t, filepath.Join(titleDir, "board.json"), "title-dash", "Title provisioned board")
	writeDashboardFile(t, filepath.Join(dashRoot, "by-tree", "treeroot", "board.json"), "tree-root-dash", "Tree root board")
	writeDashboardFile(t, filepath.Join(treeDir, "board.json"), "tree-child-dash", "Tree child board")

	dashYAML := fmt.Sprintf(`
apiVersion: 1
providers:
- name: title-provider
  type: file
  orgId: 1
  folder: 'Adopt Me'
  disableDeletion: true
  updateIntervalSeconds: 3600
  options:
    path: %s
- name: tree-provider
  type: file
  orgId: 1
  disableDeletion: true
  updateIntervalSeconds: 3600
  options:
    path: %s
    foldersFromFilesStructure: true
`, titleDir, filepath.Join(dashRoot, "by-tree"))
	require.NoError(t, os.WriteFile(filepath.Join(provRoot, "dashboards", "adopt.yaml"), []byte(dashYAML), 0o600))

	alertYAML := `
apiVersion: 1
groups:
- orgId: 1
  name: adopted-group
  folder: AlertAdopt
  interval: 1m
  rules:
  - uid: adoptedrule1
    title: Adopted rule
    condition: A
    for: 0s
    noDataState: OK
    execErrState: OK
    data:
    - refId: A
      datasourceUid: "__expr__"
      relativeTimeRange:
        from: 0
        to: 0
      model:
        type: math
        expression: "1==0"
        refId: A
- orgId: 1
  name: adopted-child-group
  folder: AlertAdopt/AlertChild
  interval: 1m
  rules:
  - uid: adoptedrule2
    title: Adopted child rule
    condition: A
    for: 0s
    noDataState: OK
    execErrState: OK
    data:
    - refId: A
      datasourceUid: "__expr__"
      relativeTimeRange:
        from: 0
        to: 0
      model:
        type: math
        expression: "1==0"
        refId: A
`
	require.NoError(t, os.WriteFile(filepath.Join(provRoot, "alerting", "adopt.yaml"), []byte(alertYAML), 0o600))

	reload := apis.DoRequest(helper, apis.RequestParams{
		User:   admin,
		Method: http.MethodPost,
		Path:   "/api/admin/provisioning/dashboards/reload",
	}, &map[string]any{})
	require.Equalf(t, http.StatusOK, reload.Response.StatusCode, "dashboard reload: %s", reload.Body)

	alertReload := apis.DoRequest(helper, apis.RequestParams{
		User:   admin,
		Method: http.MethodPost,
		Path:   "/api/admin/provisioning/alerting/reload",
	}, &map[string]any{})
	require.Equalf(t, http.StatusOK, alertReload.Response.StatusCode, "alerting reload: %s", alertReload.Body)

	t.Run("folder field", func(t *testing.T) {
		assertDashboardNotPrivatelyAdopted(t, helper, admin, otherEditor, viewer, attacker, "title-dash", titleFolder)
	})
	t.Run("foldersFromFilesStructure root", func(t *testing.T) {
		assertDashboardNotPrivatelyAdopted(t, helper, admin, otherEditor, viewer, attacker, "tree-root-dash", treeFolder)
	})
	t.Run("foldersFromFilesStructure child", func(t *testing.T) {
		assertDashboardNotPrivatelyAdopted(t, helper, admin, otherEditor, viewer, attacker, "tree-child-dash", treeFolder)
	})
	t.Run("alert rule folder field", func(t *testing.T) {
		assertAlertRuleNotPrivatelyAdopted(t, helper, admin, otherEditor, viewer, attacker, "adoptedrule1", alertFolder)
	})
	t.Run("alert rule nested folder", func(t *testing.T) {
		assertAlertRuleNotPrivatelyAdopted(t, helper, admin, otherEditor, viewer, attacker, "adoptedrule2", alertFolder)
	})
}

func createRootFolder(t *testing.T, helper *apis.K8sTestHelper, user apis.User, title string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"title": title})
	require.NoError(t, err)
	resp := apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: http.MethodPost,
		Path:   "/api/folders",
		Body:   body,
	}, &struct {
		UID string `json:"uid"`
	}{})
	require.Equalf(t, http.StatusOK, resp.Response.StatusCode, "create folder %q: %s", title, resp.Body)
	require.NotEmpty(t, resp.Result.UID)
	return resp.Result.UID
}

func restrictFolderToUser(t *testing.T, helper *apis.K8sTestHelper, user apis.User, folderUID string, userID int64) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"items": []map[string]any{{
			"userId":     userID,
			"permission": int(dashboardaccess.PERMISSION_ADMIN),
		}},
	})
	require.NoError(t, err)
	resp := apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: http.MethodPost,
		Path:   "/api/folders/" + folderUID + "/permissions",
		Body:   body,
	}, &map[string]any{})
	require.Equalf(t, http.StatusOK, resp.Response.StatusCode, "restrict folder %s: %s", folderUID, resp.Body)
}

func writeDashboardFile(t *testing.T, path, uid, title string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"uid":           uid,
		"title":         title,
		"schemaVersion": 39,
		"panels":        []any{},
		"time":          map[string]string{"from": "now-6h", "to": "now"},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
}

func requireStatus(t *testing.T, helper *apis.K8sTestHelper, user apis.User, method, path string, body []byte, allowed ...int) {
	t.Helper()
	resp := apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: method,
		Path:   path,
		Body:   body,
	}, &map[string]any{})
	for _, code := range allowed {
		if resp.Response.StatusCode == code {
			return
		}
	}
	t.Fatalf("%s %s as %s: got %d (%s), want one of %v", method, path, user.Identity.GetLogin(), resp.Response.StatusCode, resp.Body, allowed)
}

type dashboardMetaBody struct {
	Meta struct {
		FolderUID   string `json:"folderUid"`
		CanAdmin    bool   `json:"canAdmin"`
		CanEdit     bool   `json:"canEdit"`
		Provisioned bool   `json:"provisioned"`
	} `json:"meta"`
}

func waitForDashboard(t *testing.T, helper *apis.K8sTestHelper, user apis.User, uid string) (int, dashboardMetaBody, []byte) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var code int
	var body dashboardMetaBody
	var raw []byte
	for {
		code, body, raw = getDashboard(t, helper, user, uid)
		if code == http.StatusOK || time.Now().After(deadline) {
			return code, body, raw
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type alertRuleBody struct {
	FolderUID string `json:"folderUID"`
	UID       string `json:"uid"`
}

func waitForAlertRule(t *testing.T, helper *apis.K8sTestHelper, user apis.User, uid string) (int, alertRuleBody, []byte) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var code int
	var rule alertRuleBody
	var raw []byte
	for {
		resp := apis.DoRequest(helper, apis.RequestParams{
			User: user,
			Path: "/api/v1/provisioning/alert-rules/" + uid,
		}, &alertRuleBody{})
		code = resp.Response.StatusCode
		raw = resp.Body
		if resp.Result != nil {
			rule = *resp.Result
		}
		if code == http.StatusOK || time.Now().After(deadline) {
			return code, rule, raw
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func getDashboard(t *testing.T, helper *apis.K8sTestHelper, user apis.User, uid string) (int, dashboardMetaBody, []byte) {
	t.Helper()
	resp := apis.DoRequest(helper, apis.RequestParams{
		User: user,
		Path: "/api/dashboards/uid/" + uid,
	}, &dashboardMetaBody{})
	if resp.Result == nil {
		return resp.Response.StatusCode, dashboardMetaBody{}, resp.Body
	}
	return resp.Response.StatusCode, *resp.Result, resp.Body
}

func assertDashboardNotPrivatelyAdopted(t *testing.T, helper *apis.K8sTestHelper, admin, otherEditor, viewer, attacker apis.User, dashboardUID, attackerFolderUID string) {
	t.Helper()

	adminCode, adminBody, raw := waitForDashboard(t, helper, admin, dashboardUID)
	if adminCode != http.StatusOK {
		require.Emptyf(t, folderManagedBy(t, helper, admin, attackerFolderUID),
			"refusing to provision dashboard %s must not mark the editor-owned folder as provisioner-managed", dashboardUID)
		return
	}

	require.Truef(t, adminBody.Meta.Provisioned, "dashboard %s should be the provisioned object, body %s", dashboardUID, raw)

	otherCode, otherMeta, otherRaw := getDashboard(t, helper, otherEditor, dashboardUID)
	require.Equalf(t, http.StatusOK, otherCode, "another Editor must be able to read provisioned dashboard %s in folder %s (editor-owned folder is %s, parent %s), body %s", dashboardUID, adminBody.Meta.FolderUID, attackerFolderUID, folderParentUID(t, helper, admin, adminBody.Meta.FolderUID), otherRaw)
	require.Truef(t, otherMeta.Meta.CanEdit, "another Editor must be able to edit provisioned dashboard %s", dashboardUID)

	viewerCode, _, viewerRaw := getDashboard(t, helper, viewer, dashboardUID)
	require.Equalf(t, http.StatusOK, viewerCode, "a Viewer must be able to read provisioned dashboard %s, body %s", dashboardUID, viewerRaw)

	attackerCode, attackerMeta, attackerRaw := getDashboard(t, helper, attacker, dashboardUID)
	require.Equalf(t, http.StatusOK, attackerCode, "the folder creator, who is still an Editor, must keep the org Editor grant on provisioned dashboard %s, body %s", dashboardUID, attackerRaw)
	require.Falsef(t, attackerMeta.Meta.CanAdmin, "the Editor who created the colliding folder must not remain admin of provisioned dashboard %s", dashboardUID)

	if adminBody.Meta.FolderUID == attackerFolderUID || isSameOrChildOf(t, helper, admin, adminBody.Meta.FolderUID, attackerFolderUID) {
		return
	}
	require.Emptyf(t, folderManagedBy(t, helper, admin, attackerFolderUID),
		"provisioning dashboard %s into a different folder must not mark the editor-owned folder %s as provisioner-managed", dashboardUID, attackerFolderUID)
}

func assertAlertRuleNotPrivatelyAdopted(t *testing.T, helper *apis.K8sTestHelper, admin, otherEditor, viewer, attacker apis.User, ruleUID, attackerFolderUID string) {
	t.Helper()

	code, rule, raw := waitForAlertRule(t, helper, admin, ruleUID)
	if code != http.StatusOK {
		require.Emptyf(t, folderManagedBy(t, helper, admin, attackerFolderUID),
			"refusing to provision alert rule %s must not mark the editor-owned folder as provisioner-managed; body %s", ruleUID, raw)
		return
	}
	require.NotEmpty(t, rule.FolderUID)

	rulePath := "/api/ruler/grafana/api/v1/rules/" + rule.FolderUID
	otherRule := apis.DoRequest(helper, apis.RequestParams{User: otherEditor, Path: rulePath}, &map[string]any{})
	require.Equalf(t, http.StatusOK, otherRule.Response.StatusCode, "another Editor must be able to read provisioned alert rules in folder %s (editor-owned folder is %s, parent %s), body %s", rule.FolderUID, attackerFolderUID, folderParentUID(t, helper, admin, rule.FolderUID), otherRule.Body)
	requireStatus(t, helper, viewer, http.MethodGet, rulePath, nil, http.StatusOK)
	requireStatus(t, helper, attacker, http.MethodGet, rulePath, nil, http.StatusOK)
	requireStatus(t, helper, admin, http.MethodGet, rulePath, nil, http.StatusOK)

	folderResp := apis.DoRequest(helper, apis.RequestParams{
		User: attacker,
		Path: "/api/folders/" + rule.FolderUID,
	}, &struct {
		CanAdmin bool `json:"canAdmin"`
	}{})
	require.Equalf(t, http.StatusOK, folderResp.Response.StatusCode, "folder creator should still be able to read the provisioned rule folder, body %s", folderResp.Body)
	require.NotNil(t, folderResp.Result)
	require.Falsef(t, folderResp.Result.CanAdmin,
		"the Editor who created the colliding folder must not remain admin of the folder holding alert rule %s", ruleUID)

	if rule.FolderUID == attackerFolderUID || isSameOrChildOf(t, helper, admin, rule.FolderUID, attackerFolderUID) {
		return
	}
	require.Emptyf(t, folderManagedBy(t, helper, admin, attackerFolderUID),
		"provisioning alert rule %s into a different folder must not mark the editor-owned folder as provisioner-managed", ruleUID)
}

func isSameOrChildOf(t *testing.T, helper *apis.K8sTestHelper, admin apis.User, folderUID, ancestorUID string) bool {
	t.Helper()
	if folderUID == "" || folderUID == ancestorUID {
		return folderUID == ancestorUID
	}
	seen := map[string]struct{}{}
	current := folderUID
	for current != "" {
		if current == ancestorUID {
			return true
		}
		if _, ok := seen[current]; ok {
			return false
		}
		seen[current] = struct{}{}
		resp := apis.DoRequest(helper, apis.RequestParams{
			User: admin,
			Path: "/api/folders/" + current,
		}, &struct {
			ParentUID string `json:"parentUid"`
		}{})
		if resp.Response.StatusCode != http.StatusOK || resp.Result == nil {
			return false
		}
		current = resp.Result.ParentUID
	}
	return false
}

func folderParentUID(t *testing.T, helper *apis.K8sTestHelper, admin apis.User, folderUID string) string {
	t.Helper()
	if folderUID == "" {
		return ""
	}
	resp := apis.DoRequest(helper, apis.RequestParams{
		User: admin,
		Path: "/api/folders/" + folderUID,
	}, &struct {
		ParentUID string `json:"parentUid"`
	}{})
	if resp.Response.StatusCode != http.StatusOK || resp.Result == nil {
		return ""
	}
	return resp.Result.ParentUID
}

func folderManagedBy(t *testing.T, helper *apis.K8sTestHelper, admin apis.User, folderUID string) string {
	t.Helper()
	ns := helper.Namespacer(admin.Identity.GetOrgID())
	resp := apis.DoRequest(helper, apis.RequestParams{
		User: admin,
		Path: fmt.Sprintf("/apis/folder.grafana.app/v1/namespaces/%s/folders/%s", ns, folderUID),
	}, &struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}{})
	require.Equalf(t, http.StatusOK, resp.Response.StatusCode, "get folder %s: %s", folderUID, resp.Body)
	if resp.Result == nil || resp.Result.Metadata.Annotations == nil {
		return ""
	}
	return resp.Result.Metadata.Annotations[utils.AnnoKeyManagerKind]
}

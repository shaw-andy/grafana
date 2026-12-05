package alerting

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// These tests pin the security property for file provisioning of alert rules
// (and the same title-adoption path in dashboard file provisioning).
//
// An Editor can create a root folder whose title matches a provisioning path,
// then drop the default Editor and Viewer grants and keep the creator admin
// grant. On the next provisioning run the provisioner looks the path up by
// title with the service identity. While the vulnerability is present it
// reuses that folder as-is, writes the rules or dashboards into it, and leaves
// the creator as the only non-admin who can read them.
//
// A fix must make these tests pass by refusing the colliding group, by
// creating a folder that is not the pre-created one or a descendant of it, or
// by reusing the folder only after resetting it to the provisioner's default
// grants (Editor edit and Viewer view) and removing the previous creator's
// admin grant. Looking the title up again and still adopting the folder does
// not satisfy the checks below: they observe the stored namespace and who can
// read it after provisioning returns.

const (
	// Obvious placeholders for the test users created in this file.
	adoptionEditorLogin = "adoption-editor"
	adoptionEditorPass  = "adoption-editor"
	adoptionViewerLogin = "adoption-viewer"
	adoptionViewerPass  = "adoption-viewer"
	adoptionAdminLogin  = "admin"
	adoptionAdminPass   = "admin"

	adoptionRootTitle  = "CapturedAlerts"
	adoptionRootUID    = "capalerts"
	adoptionNestTitle  = "CapturedAlerts/ChildAlerts"
	adoptionSafeTitle  = "SafeAlerts"
	adoptionDashTitle  = "CapturedDashboards"
	adoptionDashUID    = "capdash"
	adoptionSafeDash   = "SafeDashboards"
	adoptionReceiver   = "adoption-receiver"
	adoptionQueryMark  = "adoption-query-marker"
	adoptionDashMarker = "adoption-dashboard-marker"
)

func TestIntegrationProvisioningDoesNotAdoptEditorFolder(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	testinfra.SQLiteIntegrationTest(t)

	grafDir, cfgPath := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{
		DisableLegacyAlerting: true,
		EnableUnifiedAlerting: true,
		DisableAnonymous:      true,
		AppModeProduction:     true,
	})
	addr, env := testinfra.StartGrafanaEnv(t, grafDir, cfgPath)
	base := "http://" + addr

	editorID := createUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
		DefaultOrgRole: "Editor",
		Password:       adoptionEditorPass,
		Login:          adoptionEditorLogin,
	})
	createUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
		DefaultOrgRole: "Viewer",
		Password:       adoptionViewerPass,
		Login:          adoptionViewerLogin,
	})

	admin := adoptionClient{base: base, user: adoptionAdminLogin, pass: adoptionAdminPass}
	editor := adoptionClient{base: base, user: adoptionEditorLogin, pass: adoptionEditorPass}
	viewer := adoptionClient{base: base, user: adoptionViewerLogin, pass: adoptionViewerPass}

	rootUID := editor.createRootFolder(t, adoptionRootUID, adoptionRootTitle)
	editor.keepOnlyCreatorAdmin(t, rootUID, editorID)
	dashUID := editor.createRootFolder(t, adoptionDashUID, adoptionDashTitle)
	editor.keepOnlyCreatorAdmin(t, dashUID, editorID)
	editor.reloadPermissions(t)
	viewer.reloadPermissions(t)
	admin.reloadPermissions(t)

	createUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
		DefaultOrgRole: "Editor",
		Password:       "adoption-peer",
		Login:          "adoption-peer",
	})
	peer := adoptionClient{base: base, user: "adoption-peer", pass: "adoption-peer"}
	peer.reloadPermissions(t)

	// The planted ACL is the precondition. If the Editor could not lock the
	// folder down, a later "peer can read" result would not describe this bug.
	for _, uid := range []string{rootUID, dashUID} {
		require.Equal(t, http.StatusOK, editor.getStatus(t, "/api/folders/"+uid), "creator should still read the folder they administer")
		require.Equal(t, http.StatusForbidden, viewer.getStatus(t, "/api/folders/"+uid), "viewer must lose the default folder grant")
		require.Equal(t, http.StatusForbidden, peer.getStatus(t, "/api/folders/"+uid), "peer editor must not read the locked folder")
		require.Equal(t, http.StatusOK, admin.getStatus(t, "/api/folders/"+uid), "org admin still reaches every folder")
	}

	writeAlertProvisioning(t, grafDir)
	writeDashboardProvisioning(t, grafDir)

	_, alertReloadBody := admin.post(t, "/api/admin/provisioning/alerting/reload", nil)
	_, dashReloadBody := admin.post(t, "/api/admin/provisioning/dashboards/reload", nil)
	t.Logf("alerting reload body: %s", alertReloadBody)
	t.Logf("dashboard reload body: %s", dashReloadBody)

	editor.reloadPermissions(t)
	peer.reloadPermissions(t)
	viewer.reloadPermissions(t)
	admin.reloadPermissions(t)

	t.Run("provisioner created folder stays readable by other org roles", func(t *testing.T) {
		rule := admin.getRule(t, "cap_rule_safe")
		require.NotEmpty(t, rule.GrafanaManagedAlert.NamespaceUID)
		require.NotEqual(t, rootUID, rule.GrafanaManagedAlert.NamespaceUID)
		requireRuleVisible(t, editor, "cap_rule_safe", adoptionQueryMark+"-safe")
		requireRuleVisible(t, peer, "cap_rule_safe", adoptionQueryMark+"-safe")
		requireRuleVisible(t, viewer, "cap_rule_safe", adoptionQueryMark+"-safe")
	})

	t.Run("root folder title is not adopted as a private alert namespace", func(t *testing.T) {
		assertRuleNotPrivatelyAdopted(t, admin, editor, peer, viewer, "cap_rule_root", adoptionQueryMark+"-root", rootUID, editorID)
	})

	t.Run("nested folder under a captured root is not a private alert namespace", func(t *testing.T) {
		assertRuleNotPrivatelyAdopted(t, admin, editor, peer, viewer, "cap_rule_nest", adoptionQueryMark+"-nest", rootUID, editorID)
	})

	t.Run("dashboard file provisioning does not adopt a private folder", func(t *testing.T) {
		assertDashboardNotPrivatelyAdopted(t, admin, editor, peer, viewer, "cap_dash_captured", dashUID, editorID)
	})

	t.Run("dashboard provisioner created folder stays readable", func(t *testing.T) {
		status, body := peer.do(t, http.MethodGet, "/api/dashboards/uid/cap_dash_safe", nil)
		require.Equalf(t, http.StatusOK, status, "peer editor should read a dashboard the provisioner placed in a new folder: %s", body)
		require.Contains(t, string(body), adoptionDashMarker+"-safe")
		status, body = viewer.do(t, http.MethodGet, "/api/dashboards/uid/cap_dash_safe", nil)
		require.Equalf(t, http.StatusOK, status, "viewer should read a dashboard the provisioner placed in a new folder: %s", body)
	})
}

func assertRuleNotPrivatelyAdopted(t *testing.T, admin, editor, peer, viewer adoptionClient, ruleUID, marker, capturedRootUID string, creatorID int64) {
	t.Helper()

	status, body := admin.do(t, http.MethodGet, "/api/ruler/grafana/api/v1/rule/"+ruleUID, nil)
	if status == http.StatusNotFound || status == http.StatusForbidden {
		// Refusing the group is a fix, including when refusal happens before the
		// rule is stored. The creator must not be able to read it either.
		editorStatus, editorBody := editor.do(t, http.MethodGet, "/api/ruler/grafana/api/v1/rule/"+ruleUID, nil)
		require.NotEqualf(t, http.StatusOK, editorStatus, "provisioning did not publish %s to an admin, but the folder creator can read it: %s", ruleUID, editorBody)
		return
	}
	require.Equalf(t, http.StatusOK, status, "admin should read a provisioned rule or the reload should have refused it: %s", body)

	var rule definitions.GettableExtendedRuleNode
	require.NoError(t, json.Unmarshal(body, &rule))
	require.NotNil(t, rule.GrafanaManagedAlert)
	require.Contains(t, string(body), marker)
	namespaceUID := rule.GrafanaManagedAlert.NamespaceUID
	require.NotEmpty(t, namespaceUID)

	// Edit is attempted before the visibility assertion so a failure still
	// records whether the creator could change the provisioned rule. The ruler
	// API rejects file provenance; the Kubernetes rules API is what an Editor
	// with folder admin can call.
	editStatus, editBody := editor.tryChangeProvisionedLabel(t, ruleUID)
	t.Logf("creator kubernetes update of %s: status=%d body=%s", ruleUID, editStatus, truncateForLog(editBody))

	peerStatus, peerBody := peer.do(t, http.MethodGet, "/api/ruler/grafana/api/v1/rule/"+ruleUID, nil)
	viewerStatus, viewerBody := viewer.do(t, http.MethodGet, "/api/ruler/grafana/api/v1/rule/"+ruleUID, nil)
	editorStatus, editorBody := editor.do(t, http.MethodGet, "/api/ruler/grafana/api/v1/rule/"+ruleUID, nil)

	require.Equalf(t, http.StatusOK, peerStatus, "another Editor must be able to read provisioned rule %s (query, labels, notification settings). body=%s editorStatus=%d editorBody=%s k8sEdit=%d", ruleUID, peerBody, editorStatus, editorBody, editStatus)
	require.Contains(t, string(peerBody), marker)
	require.Equalf(t, http.StatusOK, viewerStatus, "a Viewer must be able to read provisioned rule %s after provisioning. body=%s", ruleUID, viewerBody)
	require.Contains(t, string(viewerBody), marker)
	require.Contains(t, string(editorBody), marker)

	if namespaceUID == capturedRootUID || admin.folderIsUnder(t, namespaceUID, capturedRootUID) {
		require.Falsef(t, admin.userHasFolderAdmin(t, capturedRootUID, creatorID),
			"rule %s was written into the pre-created folder tree %s and the creator still holds folder admin", ruleUID, capturedRootUID)
		require.Truef(t, admin.folderGrantsBuiltinRole(t, capturedRootUID, "Editor"),
			"reused folder %s is missing the provisioner default Editor grant", capturedRootUID)
		require.Truef(t, admin.folderGrantsBuiltinRole(t, capturedRootUID, "Viewer"),
			"reused folder %s is missing the provisioner default Viewer grant", capturedRootUID)
	}
}

func assertDashboardNotPrivatelyAdopted(t *testing.T, admin, editor, peer, viewer adoptionClient, dashUID, capturedUID string, creatorID int64) {
	t.Helper()

	status, body := admin.do(t, http.MethodGet, "/api/dashboards/uid/"+dashUID, nil)
	if status == http.StatusNotFound || status == http.StatusForbidden {
		editorStatus, editorBody := editor.do(t, http.MethodGet, "/api/dashboards/uid/"+dashUID, nil)
		require.NotEqualf(t, http.StatusOK, editorStatus, "dashboard %s was not published to an admin, but the folder creator can read it: %s", dashUID, editorBody)
		return
	}
	require.Equalf(t, http.StatusOK, status, "admin should read the provisioned dashboard or provisioning should have refused it: %s", body)
	require.Contains(t, string(body), adoptionDashMarker+"-captured")

	var payload struct {
		Meta struct {
			FolderUID string `json:"folderUid"`
		} `json:"meta"`
	}
	require.NoError(t, json.Unmarshal(body, &payload))

	peerStatus, peerBody := peer.do(t, http.MethodGet, "/api/dashboards/uid/"+dashUID, nil)
	viewerStatus, viewerBody := viewer.do(t, http.MethodGet, "/api/dashboards/uid/"+dashUID, nil)
	require.Equalf(t, http.StatusOK, peerStatus, "another Editor must be able to read a file-provisioned dashboard. body=%s", peerBody)
	require.Contains(t, string(peerBody), adoptionDashMarker+"-captured")
	require.Equalf(t, http.StatusOK, viewerStatus, "a Viewer must be able to read a file-provisioned dashboard. body=%s", viewerBody)

	folderUID := payload.Meta.FolderUID
	if folderUID == capturedUID || admin.folderIsUnder(t, folderUID, capturedUID) {
		require.Falsef(t, admin.userHasFolderAdmin(t, capturedUID, creatorID),
			"dashboard %s was written into the pre-created folder %s and the creator still holds folder admin", dashUID, capturedUID)
		require.True(t, admin.folderGrantsBuiltinRole(t, capturedUID, "Editor"))
		require.True(t, admin.folderGrantsBuiltinRole(t, capturedUID, "Viewer"))
	}
}

func requireRuleVisible(t *testing.T, c adoptionClient, ruleUID, marker string) {
	t.Helper()
	status, body := c.do(t, http.MethodGet, "/api/ruler/grafana/api/v1/rule/"+ruleUID, nil)
	require.Equalf(t, http.StatusOK, status, "expected %s to read rule %s: %s", c.user, ruleUID, body)
	require.Contains(t, string(body), marker)
}

type adoptionClient struct {
	base string
	user string
	pass string
}

func (c adoptionClient) do(t *testing.T, method, path string, body []byte) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	require.NoError(t, err)
	req.SetBasicAuth(c.user, c.pass)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, resp.Body.Close())
	}()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, respBody
}

func (c adoptionClient) getStatus(t *testing.T, path string) int {
	t.Helper()
	status, body := c.do(t, http.MethodGet, path, nil)
	if status != http.StatusOK && status != http.StatusForbidden && status != http.StatusNotFound {
		t.Logf("GET %s as %s -> %d %s", path, c.user, status, truncateForLog(body))
	}
	return status
}

func (c adoptionClient) post(t *testing.T, path string, body []byte) (int, []byte) {
	t.Helper()
	return c.do(t, http.MethodPost, path, body)
}

func (c adoptionClient) reloadPermissions(t *testing.T) {
	t.Helper()
	status, body := c.do(t, http.MethodGet, "/api/access-control/user/permissions?reloadcache=true", nil)
	require.Equalf(t, http.StatusOK, status, "reload permissions for %s: %s", c.user, body)
}

func (c adoptionClient) createRootFolder(t *testing.T, uid, title string) string {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"uid": uid, "title": title})
	require.NoError(t, err)
	status, body := c.post(t, "/api/folders", payload)
	require.Equalf(t, http.StatusOK, status, "create folder %s: %s", title, body)
	var created struct {
		UID string `json:"uid"`
	}
	require.NoError(t, json.Unmarshal(body, &created))
	require.Equal(t, uid, created.UID)
	c.reloadPermissions(t)
	return created.UID
}

func (c adoptionClient) keepOnlyCreatorAdmin(t *testing.T, folderUID string, userID int64) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"items": []map[string]any{
			{"userId": userID, "permission": 4},
		},
	})
	require.NoError(t, err)
	status, body := c.post(t, "/api/folders/"+folderUID+"/permissions", payload)
	require.Equalf(t, http.StatusOK, status, "strip default grants on %s: %s", folderUID, body)
}

func (c adoptionClient) getRule(t *testing.T, ruleUID string) definitions.GettableExtendedRuleNode {
	t.Helper()
	status, body := c.do(t, http.MethodGet, "/api/ruler/grafana/api/v1/rule/"+ruleUID, nil)
	require.Equalf(t, http.StatusOK, status, "get rule %s: %s", ruleUID, body)
	var rule definitions.GettableExtendedRuleNode
	require.NoError(t, json.Unmarshal(body, &rule))
	require.NotNil(t, rule.GrafanaManagedAlert)
	return rule
}

func (c adoptionClient) folderIsUnder(t *testing.T, folderUID, ancestorUID string) bool {
	t.Helper()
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
		status, body := c.do(t, http.MethodGet, "/api/folders/"+current, nil)
		if status != http.StatusOK {
			return false
		}
		var folder struct {
			ParentUID string `json:"parentUid"`
		}
		require.NoError(t, json.Unmarshal(body, &folder))
		current = folder.ParentUID
	}
	return false
}

type folderPermissionItem struct {
	UserID     int64  `json:"userId"`
	Role       string `json:"role"`
	Permission int    `json:"permission"`
}

func (c adoptionClient) folderPermissions(t *testing.T, folderUID string) []folderPermissionItem {
	t.Helper()
	status, body := c.do(t, http.MethodGet, "/api/folders/"+folderUID+"/permissions", nil)
	require.Equalf(t, http.StatusOK, status, "list permissions %s: %s", folderUID, body)
	var items []folderPermissionItem
	require.NoError(t, json.Unmarshal(body, &items))
	return items
}

func (c adoptionClient) userHasFolderAdmin(t *testing.T, folderUID string, userID int64) bool {
	t.Helper()
	for _, item := range c.folderPermissions(t, folderUID) {
		if item.UserID == userID && item.Permission == 4 {
			return true
		}
	}
	return false
}

func (c adoptionClient) folderGrantsBuiltinRole(t *testing.T, folderUID, role string) bool {
	t.Helper()
	for _, item := range c.folderPermissions(t, folderUID) {
		if item.Role == role && item.Permission > 0 {
			return true
		}
	}
	return false
}

func (c adoptionClient) tryChangeProvisionedLabel(t *testing.T, ruleUID string) (int, []byte) {
	t.Helper()
	path := "/apis/rules.alerting.grafana.app/v0alpha1/namespaces/default/alertrules/" + ruleUID
	status, body := c.do(t, http.MethodGet, path, nil)
	if status != http.StatusOK {
		return status, body
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return status, body
	}
	spec, _ := obj["spec"].(map[string]any)
	if spec == nil {
		return status, body
	}
	labels, _ := spec["labels"].(map[string]any)
	if labels == nil {
		labels = map[string]any{}
		spec["labels"] = labels
	}
	labels["adoption-edit"] = "changed-by-creator"
	payload, err := json.Marshal(obj)
	if err != nil {
		return status, body
	}
	return c.do(t, http.MethodPut, path, payload)
}

func writeAlertProvisioning(t *testing.T, grafDir string) {
	t.Helper()
	dir := filepath.Join(grafDir, "conf", "provisioning", "alerting")
	require.NoError(t, os.MkdirAll(dir, 0o750))
	contents := fmt.Sprintf(`
apiVersion: 1
contactPoints:
  - orgId: 1
    name: %s
    receivers:
      - uid: adoption_recv
        type: prometheus-alertmanager
        settings:
          url: http://127.0.0.1:9
groups:
  - orgId: 1
    name: safe-group
    folder: %s
    interval: 1m
    rules:
      - uid: cap_rule_safe
        title: Safe provisioned rule
        condition: A
        data:
          - refId: A
            datasourceUid: __expr__
            relativeTimeRange:
              from: 600
              to: 0
            model:
              type: math
              expression: "1 > 0"
              refId: A
              datasource:
                type: __expr__
                uid: __expr__
        noDataState: OK
        execErrState: OK
        for: 0s
        labels:
          marker: %s-safe
        annotations:
          summary: safe
        notification_settings:
          receiver: %s
  - orgId: 1
    name: captured-group
    folder: %s
    interval: 1m
    rules:
      - uid: cap_rule_root
        title: Captured root rule
        condition: A
        data:
          - refId: A
            datasourceUid: __expr__
            relativeTimeRange:
              from: 600
              to: 0
            model:
              type: math
              expression: "2 > 1"
              refId: A
              datasource:
                type: __expr__
                uid: __expr__
        noDataState: OK
        execErrState: OK
        for: 0s
        labels:
          marker: %s-root
        annotations:
          summary: captured-root
        notification_settings:
          receiver: %s
  - orgId: 1
    name: nested-group
    folder: %s
    interval: 1m
    rules:
      - uid: cap_rule_nest
        title: Captured nested rule
        condition: A
        data:
          - refId: A
            datasourceUid: __expr__
            relativeTimeRange:
              from: 600
              to: 0
            model:
              type: math
              expression: "3 > 1"
              refId: A
              datasource:
                type: __expr__
                uid: __expr__
        noDataState: OK
        execErrState: OK
        for: 0s
        labels:
          marker: %s-nest
        annotations:
          summary: captured-nest
        notification_settings:
          receiver: %s
`, adoptionReceiver, adoptionSafeTitle, adoptionQueryMark, adoptionReceiver,
		adoptionRootTitle, adoptionQueryMark, adoptionReceiver,
		adoptionNestTitle, adoptionQueryMark, adoptionReceiver)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "adoption.yaml"), []byte(contents), 0o640))
}

func writeDashboardProvisioning(t *testing.T, grafDir string) {
	t.Helper()
	safeDir := filepath.Join(grafDir, "dashboards-safe")
	capturedDir := filepath.Join(grafDir, "dashboards-captured")
	require.NoError(t, os.MkdirAll(safeDir, 0o750))
	require.NoError(t, os.MkdirAll(capturedDir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(safeDir, "safe.json"), dashboardJSON("cap_dash_safe", "Safe dashboard", adoptionDashMarker+"-safe"), 0o640))
	require.NoError(t, os.WriteFile(filepath.Join(capturedDir, "captured.json"), dashboardJSON("cap_dash_captured", "Captured dashboard", adoptionDashMarker+"-captured"), 0o640))

	cfgDir := filepath.Join(grafDir, "conf", "provisioning", "dashboards")
	require.NoError(t, os.MkdirAll(cfgDir, 0o750))
	cfg := fmt.Sprintf(`
apiVersion: 1
providers:
  - name: safe-dashboards
    orgId: 1
    folder: %s
    type: file
    allowUiUpdates: false
    options:
      path: %s
  - name: captured-dashboards
    orgId: 1
    folder: %s
    type: file
    allowUiUpdates: false
    options:
      path: %s
`, adoptionSafeDash, safeDir, adoptionDashTitle, capturedDir)
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "adoption.yaml"), []byte(cfg), 0o640))
}

func dashboardJSON(uid, title, marker string) []byte {
	payload := map[string]any{
		"uid":           uid,
		"title":         title,
		"tags":          []string{marker},
		"timezone":      "browser",
		"schemaVersion": 39,
		"panels":        []any{},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return body
}

func truncateForLog(body []byte) string {
	const max = 500
	if len(body) <= max {
		return string(body)
	}
	return string(body[:max]) + "..."
}

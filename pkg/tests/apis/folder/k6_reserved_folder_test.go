package folder

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// folderCapability is what a caller can do to one folder. Admin is permission
// management, which the built-in Editor grant on a new root folder does not
// include.
type folderCapability struct {
	get    bool
	update bool
	remove bool
	admin  bool
}

func (c folderCapability) String() string {
	return fmt.Sprintf("get=%t update=%t delete=%t admin=%t", c.get, c.update, c.remove, c.admin)
}

// exceeds reports capabilities c has that other does not. A creator admin
// grant shows up here as admin (and, through parent inheritance, as access to
// folders the peer editor still cannot administer).
func (c folderCapability) exceeds(other folderCapability) bool {
	return (c.get && !other.get) || (c.update && !other.update) || (c.remove && !other.remove) || (c.admin && !other.admin)
}

// TestIntegrationK6ReservedFolderCreatorAdmin checks that submitting the
// reserved k6 folder id does not give that caller access to the k6 project
// tree beyond what any other Editor already has.
//
// The k6 service account must still be able to create the root and the
// project folders under it. The test fails while a non-service account who
// submits the id receives a creator grant that the peer editor does not have.
func TestIntegrationK6ReservedFolderCreatorAdmin(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	if !db.IsTestDbSQLite() {
		t.Skip("test only on sqlite for now")
	}

	t.Run("default permission writer", func(t *testing.T) {
		helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
			AppModeProduction:    true,
			DisableAnonymous:     true,
			APIServerStorageType: "unified",
		})
		t.Run("legacy folder API", func(t *testing.T) {
			assertK6FolderCreateDoesNotEscalate(t, helper, helper.Org1, createK6FolderLegacy)
		})
		t.Run("kubernetes folder API", func(t *testing.T) {
			assertK6FolderCreateDoesNotEscalate(t, helper, helper.OrgB, createK6FolderKubernetes)
		})
	})

	// The App Platform permission writer is the other implementation of the
	// same root-folder creator grant. It runs when resource permission APIs
	// are enabled and the create carries the default grant annotation, which
	// the legacy folder service sets itself.
	t.Run("resource permission writer", func(t *testing.T) {
		helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
			AppModeProduction:    true,
			DisableAnonymous:     true,
			APIServerStorageType: "unified",
			EnableFeatureToggles: []string{featuremgmt.FlagKubernetesAuthzResourcePermissionApis},
		})
		t.Run("legacy folder API", func(t *testing.T) {
			assertK6FolderCreateDoesNotEscalate(t, helper, helper.Org1, createK6FolderLegacy)
		})
		t.Run("kubernetes folder API", func(t *testing.T) {
			assertK6FolderCreateDoesNotEscalate(t, helper, helper.OrgB, createK6FolderKubernetes)
		})
	})
}

type k6CreateFunc func(t *testing.T, helper *apis.K8sTestHelper, users apis.OrgUsers) (created bool, status int, body string)

func assertK6FolderCreateDoesNotEscalate(t *testing.T, helper *apis.K8sTestHelper, users apis.OrgUsers, createK6 k6CreateFunc) {
	t.Helper()

	peer := helper.CreateUser("k6-peer", orgName(users), org.RoleEditor, nil)
	creator := users.Editor

	// The ordinary root folder confirms this server writes a creator admin
	// grant at all. Without that, a later denial on the k6 id would not tell
	// us the reserved id was protected.
	plainUID := "plain-root"
	plainCreated, plainStatus, plainBody := createRootFolder(t, helper, users, creator, plainUID, "Plain root", false)
	require.True(t, plainCreated, "editor can create an ordinary root folder, status=%d body=%s", plainStatus, plainBody)
	plainPeer := capabilities(t, helper, peer, plainUID)
	plainCreator := capabilities(t, helper, creator, plainUID)
	require.True(t, plainCreator.admin, "creator admin grant on an ordinary root folder, creator=%s peer=%s", plainCreator, plainPeer)
	require.False(t, plainPeer.admin, "peer editor does not get admin on a folder they did not create, peer=%s", plainPeer)

	created, status, body := createK6(t, helper, users)
	if created {
		t.Logf("non-service account create of %s was accepted (status %d)", accesscontrol.K6FolderUID, status)
	} else {
		require.Contains(t, []int{http.StatusBadRequest, http.StatusForbidden, http.StatusConflict}, status,
			"rejected create of the reserved k6 folder id must be a client error, status=%d body=%s", status, body)
		saCreated, saStatus, saBody := createK6FolderAsServiceAccount(t, helper, users)
		require.True(t, saCreated, "k6 service account can create %s, status=%d body=%s", accesscontrol.K6FolderUID, saStatus, saBody)
	}

	saClient := serviceAccountFolderClient(t, helper, users)
	project, err := saClient.Resource.Create(context.Background(),
		folderObject("k6-project", "k6 project", accesscontrol.K6FolderUID, false), metav1.CreateOptions{})
	require.NoError(t, err, "k6 service account can create a project folder under %s", accesscontrol.K6FolderUID)
	nested, err := saClient.Resource.Create(context.Background(),
		folderObject("k6-nested", "k6 nested project", project.GetName(), false), metav1.CreateOptions{})
	require.NoError(t, err, "k6 service account can create a folder deeper in the k6 tree")

	for _, uid := range []string{accesscontrol.K6FolderUID, project.GetName(), nested.GetName()} {
		peerAccess := capabilities(t, helper, peer, uid)
		creatorAccess := capabilities(t, helper, creator, uid)
		t.Logf("folder %s creator[%s] peer[%s]", uid, creatorAccess, peerAccess)
		require.Falsef(t, creatorAccess.exceeds(peerAccess),
			"submitting the reserved k6 folder id granted the creator access a peer editor does not have on %s: creator[%s] peer[%s]",
			uid, creatorAccess, peerAccess)
	}
}

func orgName(users apis.OrgUsers) string {
	if users.OrgID == 1 {
		return apis.Org1
	}
	return apis.Org2
}

func createK6FolderLegacy(t *testing.T, helper *apis.K8sTestHelper, users apis.OrgUsers) (bool, int, string) {
	t.Helper()
	return createRootFolder(t, helper, users, users.Editor, accesscontrol.K6FolderUID, "k6", false)
}

func createK6FolderKubernetes(t *testing.T, helper *apis.K8sTestHelper, users apis.OrgUsers) (bool, int, string) {
	t.Helper()
	// Callers of the Kubernetes folder API can set the default-grant annotation
	// themselves. The legacy folder service sets the same annotation.
	return createRootFolder(t, helper, users, users.Editor, accesscontrol.K6FolderUID, "k6", true)
}

func createK6FolderAsServiceAccount(t *testing.T, helper *apis.K8sTestHelper, users apis.OrgUsers) (bool, int, string) {
	t.Helper()
	client := serviceAccountFolderClient(t, helper, users)
	obj, err := client.Resource.Create(context.Background(),
		folderObject(accesscontrol.K6FolderUID, "k6", "", true), metav1.CreateOptions{})
	if err != nil {
		return false, statusCode(err), err.Error()
	}
	return obj.GetName() == accesscontrol.K6FolderUID, http.StatusCreated, obj.GetName()
}

func createRootFolder(t *testing.T, helper *apis.K8sTestHelper, users apis.OrgUsers, user apis.User, uid, title string, grant bool) (bool, int, string) {
	t.Helper()
	payload := map[string]any{
		"apiVersion": "folder.grafana.app/v1",
		"kind":       "Folder",
		"metadata": map[string]any{
			"name": uid,
		},
		"spec": map[string]any{
			"title": title,
		},
	}
	if grant {
		payload["metadata"].(map[string]any)["annotations"] = map[string]any{
			utils.AnnoKeyGrantPermissions: utils.AnnoGrantPermissionsDefault,
		}
	}
	// The legacy HTTP folder API is what the folder service uses to mark a new
	// root folder for default permissions. Send the same uid and title there
	// when the caller is not asking for the Kubernetes annotation explicitly.
	if !grant {
		body, err := json.Marshal(map[string]string{"uid": uid, "title": title})
		require.NoError(t, err)
		rsp := apis.DoRequest(helper, apis.RequestParams{
			User:   user,
			Method: http.MethodPost,
			Path:   "/api/folders",
			Body:   body,
		}, &map[string]any{})
		return rsp.Response.StatusCode == http.StatusOK || rsp.Response.StatusCode == http.StatusCreated,
			rsp.Response.StatusCode, string(rsp.Body)
	}

	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	namespace := helper.Namespacer(users.OrgID)
	rsp := apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: http.MethodPost,
		Path:   fmt.Sprintf("/apis/folder.grafana.app/v1/namespaces/%s/folders", namespace),
		Body:   raw,
	}, &map[string]any{})
	return rsp.Response.StatusCode == http.StatusOK || rsp.Response.StatusCode == http.StatusCreated,
		rsp.Response.StatusCode, string(rsp.Body)
}

func serviceAccountFolderClient(t *testing.T, helper *apis.K8sTestHelper, users apis.OrgUsers) *apis.K8sResourceClient {
	t.Helper()
	return helper.GetResourceClient(apis.ResourceClientArgs{
		ServiceAccountToken: users.AdminServiceAccountToken,
		Namespace:           helper.Namespacer(users.OrgID),
		GVR:                 gvr,
	})
}

func folderObject(name, title, parent string, grant bool) *unstructured.Unstructured {
	annotations := map[string]any{}
	if parent != "" {
		annotations[utils.AnnoKeyFolder] = parent
	}
	if grant {
		annotations[utils.AnnoKeyGrantPermissions] = utils.AnnoGrantPermissionsDefault
	}
	metadata := map[string]any{"name": name}
	if len(annotations) > 0 {
		metadata["annotations"] = annotations
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"metadata": metadata,
		"spec":     map[string]any{"title": title},
	}}
}

// capabilities reads the legacy folder API. Its canAdmin/canEdit/canDelete
// flags are the authorization decision for that folder, including permissions
// inherited from parents.
func capabilities(t *testing.T, helper *apis.K8sTestHelper, user apis.User, uid string) folderCapability {
	t.Helper()
	var dto struct {
		CanSave   bool `json:"canSave"`
		CanEdit   bool `json:"canEdit"`
		CanAdmin  bool `json:"canAdmin"`
		CanDelete bool `json:"canDelete"`
	}
	rsp := apis.DoRequest(helper, apis.RequestParams{
		User: user,
		Path: "/api/folders/" + uid,
	}, &dto)
	if rsp.Response.StatusCode == http.StatusForbidden || rsp.Response.StatusCode == http.StatusNotFound {
		t.Logf("get folder %s as %s: status=%d body=%s", uid, user.Identity.GetLogin(), rsp.Response.StatusCode, string(rsp.Body))
		return folderCapability{}
	}
	require.Equalf(t, http.StatusOK, rsp.Response.StatusCode, "get folder %s as %s: %s", uid, user.Identity.GetLogin(), string(rsp.Body))
	return folderCapability{
		get:    true,
		update: dto.CanEdit || dto.CanSave,
		remove: dto.CanDelete,
		admin:  dto.CanAdmin,
	}
}

func statusCode(err error) int {
	if status, ok := err.(apierrors.APIStatus); ok && status.Status().Code != 0 {
		return int(status.Status().Code)
	}
	return http.StatusInternalServerError
}

package folder

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	foldersV1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// k6PrivateTitle is the title stored on the technical k6 folder. It is not a
// secret; it is a value the children response must not echo to a non-service
// account. The folder uid itself is the well-known constant accesscontrol.K6FolderUID.
const k6PrivateTitle = "k6-private-folder-title"

// TestIntegrationK6FolderHiddenFromNonServiceAccounts is the spec for the
// omitted k6 exclusion on folder children. It fails while a signed-in Viewer
// or Editor can read the k6 folder's name and title from the general folder's
// children (or from a folder list). A direct read of that folder stays denied,
// and a service account can still see it.
func TestIntegrationK6FolderHiddenFromNonServiceAccounts(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	if !db.IsTestDbSQLite() {
		t.Skip("test only on sqlite for now")
	}

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		AppModeProduction:    true,
		DisableAnonymous:     true,
		APIServerStorageType: "unified",
	})

	ns := helper.Namespacer(helper.Org1.Admin.Identity.GetOrgID())
	saToken := helper.Org1.AdminServiceAccountToken
	require.NotEmpty(t, saToken)

	saClient := helper.GetResourceClient(apis.ResourceClientArgs{
		ServiceAccountToken: saToken,
		Namespace:           ns,
		GVR:                 gvr,
	})

	visibleUID := "visible-root"
	visibleTitle := "Visible Root"
	_, err := saClient.Resource.Create(context.Background(),
		k6TestFolder(visibleUID, visibleTitle, ""), metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = saClient.Resource.Create(context.Background(),
		k6TestFolder(accesscontrol.K6FolderUID, k6PrivateTitle, ""), metav1.CreateOptions{})
	require.NoError(t, err)

	// Wait until the index the children handler reads contains the k6 folder
	// for an identity that is allowed to see it. Checking the viewer before
	// that would pass for the wrong reason.
	require.Eventually(t, func() bool {
		status, items := listChildren(t, helper, ns, saToken, foldersV1.APIVersion, folder.GeneralFolderUID)
		if status != http.StatusOK {
			return false
		}
		return folderListed(items, accesscontrol.K6FolderUID, k6PrivateTitle) &&
			folderListed(items, visibleUID, visibleTitle)
	}, 20*time.Second, 200*time.Millisecond)

	viewers := []apis.User{helper.Org1.Viewer, helper.Org1.Editor}
	for _, version := range []string{foldersV1.APIVersion, "v1beta1"} {
		for _, user := range viewers {
			t.Run(fmt.Sprintf("%s children as %s", version, user.Identity.GetLogin()), func(t *testing.T) {
				status, body := getAsUser(t, helper, user, childrenPath(ns, version, folder.GeneralFolderUID))
				require.Equal(t, http.StatusOK, status, string(body))

				items := decodeFolderItems(t, body)
				require.Truef(t, folderListed(items, visibleUID, visibleTitle),
					"children of general should still list an ordinary root folder, body=%s", string(body))
				require.Falsef(t, folderListed(items, accesscontrol.K6FolderUID, k6PrivateTitle),
					"children of general disclosed the k6 folder, body=%s", string(body))
				require.NotContains(t, string(body), k6PrivateTitle)
				require.NotContains(t, string(body), accesscontrol.K6FolderUID)
			})
		}

		t.Run(version+" children as service account", func(t *testing.T) {
			status, items := listChildren(t, helper, ns, saToken, version, folder.GeneralFolderUID)
			require.Equal(t, http.StatusOK, status)
			require.True(t, folderListed(items, accesscontrol.K6FolderUID, k6PrivateTitle),
				"a service account is allowed to see the k6 folder")
		})
	}

	for _, user := range viewers {
		t.Run("direct get denied for "+user.Identity.GetLogin(), func(t *testing.T) {
			status, body := getAsUser(t, helper, user, folderPath(ns, foldersV1.APIVersion, accesscontrol.K6FolderUID))
			require.Equalf(t, http.StatusForbidden, status, "direct read of k6 must stay denied, body=%s", string(body))
			require.NotContains(t, string(body), k6PrivateTitle)
		})

		for _, version := range []string{foldersV1.APIVersion, "v1beta1"} {
			t.Run(fmt.Sprintf("%s folder list hides k6 for %s", version, user.Identity.GetLogin()), func(t *testing.T) {
				status, body := getAsUser(t, helper, user, fmt.Sprintf("/apis/%s/%s/namespaces/%s/folders",
					foldersV1.APIGroup, version, ns))
				require.Equal(t, http.StatusOK, status, string(body))
				items := decodeFolderItems(t, body)
				require.Truef(t, folderListed(items, visibleUID, visibleTitle),
					"folder list should still include an ordinary root folder, body=%s", string(body))
				require.Falsef(t, folderListed(items, accesscontrol.K6FolderUID, k6PrivateTitle),
					"folder list disclosed the k6 folder, body=%s", string(body))
				require.NotContains(t, string(body), k6PrivateTitle)
			})
		}

		t.Run("legacy folder list hides k6 for "+user.Identity.GetLogin(), func(t *testing.T) {
			status, body := getAsUser(t, helper, user, "/api/folders")
			require.Equal(t, http.StatusOK, status, string(body))
			require.NotContains(t, string(body), accesscontrol.K6FolderUID)
			require.NotContains(t, string(body), k6PrivateTitle)
			require.Contains(t, string(body), visibleUID)
		})

		t.Run("dashboard folder search hides k6 for "+user.Identity.GetLogin(), func(t *testing.T) {
			status, body := getAsUser(t, helper, user, fmt.Sprintf(
				"/apis/dashboard.grafana.app/v0alpha1/namespaces/%s/search?limit=1000&type=folder", ns))
			require.Equal(t, http.StatusOK, status, string(body))
			require.NotContains(t, string(body), accesscontrol.K6FolderUID)
			require.NotContains(t, string(body), k6PrivateTitle)
			require.Contains(t, string(body), visibleUID)
		})
	}
}

func k6TestFolder(name, title, parentUID string) *unstructured.Unstructured {
	md := map[string]any{"name": name}
	if parentUID != "" {
		md["annotations"] = map[string]any{utils.AnnoKeyFolder: parentUID}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"metadata": md,
		"spec":     map[string]any{"title": title},
	}}
}

type disclosedFolder struct {
	Name  string
	Title string
}

func childrenPath(ns, version, uid string) string {
	return fmt.Sprintf("/apis/%s/%s/namespaces/%s/folders/%s/children",
		foldersV1.APIGroup, version, ns, uid)
}

func folderPath(ns, version, uid string) string {
	return fmt.Sprintf("/apis/%s/%s/namespaces/%s/folders/%s",
		foldersV1.APIGroup, version, ns, uid)
}

func getAsUser(t *testing.T, helper *apis.K8sTestHelper, user apis.User, path string) (int, []byte) {
	t.Helper()
	rsp := apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: http.MethodGet,
		Path:   path,
	}, &json.RawMessage{})
	require.NotNil(t, rsp.Response, "GET %s", path)
	return rsp.Response.StatusCode, rsp.Body
}

func listChildren(t *testing.T, helper *apis.K8sTestHelper, ns, token, version, uid string) (int, []disclosedFolder) {
	t.Helper()
	rsp := apis.DoRequest(helper, apis.RequestParams{
		Method:  http.MethodGet,
		Path:    childrenPath(ns, version, uid),
		Headers: map[string]string{"Authorization": "Bearer " + token},
	}, &json.RawMessage{})
	require.NotNil(t, rsp.Response)
	if rsp.Response.StatusCode != http.StatusOK {
		return rsp.Response.StatusCode, nil
	}
	return rsp.Response.StatusCode, decodeFolderItems(t, rsp.Body)
}

func decodeFolderItems(t *testing.T, body []byte) []disclosedFolder {
	t.Helper()
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Title string `json:"title"`
			} `json:"spec"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal(body, &list), "body=%s", string(body))
	out := make([]disclosedFolder, 0, len(list.Items))
	for _, item := range list.Items {
		out = append(out, disclosedFolder{Name: item.Metadata.Name, Title: item.Spec.Title})
	}
	return out
}

func folderListed(items []disclosedFolder, name, title string) bool {
	for _, item := range items {
		if item.Name == name && item.Title == title {
			return true
		}
	}
	return false
}

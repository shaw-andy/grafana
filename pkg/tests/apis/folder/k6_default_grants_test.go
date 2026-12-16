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

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationK6FolderDefaultRoleGrants checks the access that follows from
// creating the reserved k6 root through the folder API. The k6 service account
// creates a project folder under that root and a nested folder under the project.
// A signed-in Viewer must not be able to read that tree or a dashboard stored in
// it, and a signed-in Editor must not be able to change the nested folder.
// The service account that owns the tree must still be able to read it.
//
// Alert rules, silences, variables, notebooks, and annotations stored in the
// same tree are authorized by the same folder view and edit grants as dashboards
// and library panels. Those resource types are not requested individually.
func TestIntegrationK6FolderDefaultRoleGrants(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	if !db.IsTestDbSQLite() {
		t.Skip("test only on sqlite for now")
	}

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		AppModeProduction:    true,
		DisableAnonymous:     true,
		APIServerStorageType: "unified",
	})

	saToken := helper.Org1.AdminServiceAccountToken
	require.NotEmpty(t, saToken)
	viewer := helper.Org1.Viewer
	editor := helper.Org1.Editor
	admin := helper.Org1.Admin

	const (
		projectUID    = "k6proj1"
		grandchildUID = "k6proj1a"
		projectTitle  = "Project"
		nestedTitle   = "Nested project"
	)

	saDo(t, helper, saToken, http.MethodPost, "/api/folders", map[string]any{
		"uid":   accesscontrol.K6FolderUID,
		"title": "k6",
	}, http.StatusOK)
	saDo(t, helper, saToken, http.MethodPost, "/api/folders", map[string]any{
		"uid":       projectUID,
		"title":     projectTitle,
		"parentUid": accesscontrol.K6FolderUID,
	}, http.StatusOK)
	saDo(t, helper, saToken, http.MethodPost, "/api/folders", map[string]any{
		"uid":       grandchildUID,
		"title":     nestedTitle,
		"parentUid": projectUID,
	}, http.StatusOK)

	// The owning service account can still read the project tree.
	saDo(t, helper, saToken, http.MethodGet, "/api/folders/"+projectUID, nil, http.StatusOK)
	saDo(t, helper, saToken, http.MethodGet, "/api/folders/"+grandchildUID, nil, http.StatusOK)

	projectDash := createDashboardInFolder(t, helper, saToken, projectUID, "k6 project board")
	nestedDash := createDashboardInFolder(t, helper, saToken, grandchildUID, "k6 nested board")
	libUID := createLibraryElementInFolder(t, helper, saToken, projectUID, "k6 project panel")

	t.Run("viewer cannot read the k6 tree or resources stored in it", func(t *testing.T) {
		for _, path := range []string{
			"/api/folders/" + accesscontrol.K6FolderUID,
			"/api/folders/" + projectUID,
			"/api/folders/" + grandchildUID,
			"/api/dashboards/uid/" + projectDash,
			"/api/dashboards/uid/" + nestedDash,
			"/api/library-elements/" + libUID,
		} {
			t.Run(path, func(t *testing.T) {
				got := userDo(t, helper, viewer, http.MethodGet, path, nil)
				require.Equalf(t, http.StatusForbidden, got.Response.StatusCode,
					"viewer GET %s must be forbidden, body=%s", path, got.Body)
			})
		}
	})

	t.Run("editor cannot read a nested k6 project folder", func(t *testing.T) {
		got := userDo(t, helper, editor, http.MethodGet, "/api/folders/"+grandchildUID, nil)
		require.Equal(t, http.StatusForbidden, got.Response.StatusCode, "editor read: %s", got.Body)
	})

	t.Run("editor cannot change a nested k6 project folder", func(t *testing.T) {
		before := saRaw(t, helper, saToken, http.MethodGet, "/api/folders/"+grandchildUID)
		require.Equal(t, http.StatusOK, before.Response.StatusCode, "owner read: %s", before.Body)

		updated := userDo(t, helper, editor, http.MethodPut, "/api/folders/"+grandchildUID, map[string]any{
			"title":   "renamed by editor",
			"version": before.Result.Version,
		})
		require.Equal(t, http.StatusForbidden, updated.Response.StatusCode, "editor update: %s", updated.Body)

		deleted := userDo(t, helper, editor, http.MethodDelete, "/api/folders/"+grandchildUID, nil)
		require.Equal(t, http.StatusForbidden, deleted.Response.StatusCode, "editor delete: %s", deleted.Body)

		after := saRaw(t, helper, saToken, http.MethodGet, "/api/folders/"+grandchildUID)
		require.Equal(t, http.StatusOK, after.Response.StatusCode, "folder after denied writes: %s", after.Body)
		require.Equal(t, nestedTitle, after.Result.Title)
	})

	t.Run("viewer still reads an ordinary root folder", func(t *testing.T) {
		ordinary := userDo(t, helper, admin, http.MethodPost, "/api/folders", map[string]any{
			"uid":   "ordinary-root",
			"title": "Ordinary",
		})
		require.Equal(t, http.StatusOK, ordinary.Response.StatusCode, "create ordinary: %s", ordinary.Body)
		got := userDo(t, helper, viewer, http.MethodGet, "/api/folders/ordinary-root", nil)
		require.Equal(t, http.StatusOK, got.Response.StatusCode, "viewer ordinary: %s", got.Body)
	})

	t.Run("app server get of a nested k6 folder", func(t *testing.T) {
		ns := helper.Namespacer(admin.Identity.GetOrgID())
		viewerK8s := helper.GetResourceClient(apis.ResourceClientArgs{User: viewer, GVR: gvr, Namespace: ns})
		_, err := viewerK8s.Resource.Get(context.Background(), grandchildUID, metav1.GetOptions{})
		require.Truef(t, apierrors.IsForbidden(err), "viewer app-server get of nested k6 folder: %v", err)

		_, err = viewerK8s.Resource.Get(context.Background(), "ordinary-root", metav1.GetOptions{})
		require.NoError(t, err)

		saK8s := helper.GetResourceClient(apis.ResourceClientArgs{
			ServiceAccountToken: saToken,
			Namespace:           ns,
			GVR:                 gvr,
		})
		owned, err := saK8s.Resource.Get(context.Background(), projectUID, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, projectUID, owned.GetName())
	})
}

func saDo(t *testing.T, helper *apis.K8sTestHelper, token, method, path string, payload any, want int) {
	t.Helper()
	got := saRaw(t, helper, token, method, path, payload)
	require.Equalf(t, want, got.Response.StatusCode, "%s %s: %s", method, path, got.Body)
}

func saRaw(t *testing.T, helper *apis.K8sTestHelper, token, method, path string, payload ...any) apis.K8sResponse[dtos.Folder] {
	t.Helper()
	var body any
	if len(payload) > 0 {
		body = payload[0]
	}
	return doAs(t, helper, apis.RequestParams{
		Method:  method,
		Path:    path,
		Headers: map[string]string{"Authorization": "Bearer " + token},
	}, body)
}

func userDo(t *testing.T, helper *apis.K8sTestHelper, user apis.User, method, path string, payload any) apis.K8sResponse[dtos.Folder] {
	t.Helper()
	return doAs(t, helper, apis.RequestParams{User: user, Method: method, Path: path}, payload)
}

func doAs(t *testing.T, helper *apis.K8sTestHelper, params apis.RequestParams, payload any) apis.K8sResponse[dtos.Folder] {
	t.Helper()
	if payload != nil {
		body, err := json.Marshal(payload)
		require.NoError(t, err)
		params.Body = body
	}
	return apis.DoRequest(helper, params, &dtos.Folder{})
}

func createDashboardInFolder(t *testing.T, helper *apis.K8sTestHelper, token, folderUID, title string) string {
	t.Helper()
	body := fmt.Sprintf(`{"dashboard":{"title":%q},"folderUid":%q,"overwrite":false}`, title, folderUID)
	rsp := apis.DoRequest(helper, apis.RequestParams{
		Method:  http.MethodPost,
		Path:    "/api/dashboards/db",
		Headers: map[string]string{"Authorization": "Bearer " + token},
		Body:    []byte(body),
	}, &map[string]any{})
	require.Equal(t, http.StatusOK, rsp.Response.StatusCode, "create dashboard: %s", rsp.Body)
	uid, _ := (*rsp.Result)["uid"].(string)
	require.NotEmpty(t, uid)
	return uid
}

func createLibraryElementInFolder(t *testing.T, helper *apis.K8sTestHelper, token, folderUID, name string) string {
	t.Helper()
	body := fmt.Sprintf(`{"kind":1,"name":%q,"folderUid":%q,"model":{"type":"text","title":%q}}`, name, folderUID, name)
	rsp := apis.DoRequest(helper, apis.RequestParams{
		Method:  http.MethodPost,
		Path:    "/api/library-elements",
		Headers: map[string]string{"Authorization": "Bearer " + token},
		Body:    []byte(body),
	}, &map[string]any{})
	require.Equal(t, http.StatusOK, rsp.Response.StatusCode, "create library element: %s", rsp.Body)
	result, _ := (*rsp.Result)["result"].(map[string]any)
	require.NotNil(t, result)
	uid, _ := result["uid"].(string)
	require.NotEmpty(t, uid)
	return uid
}

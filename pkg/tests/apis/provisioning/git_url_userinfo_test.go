package provisioning

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"

	"github.com/grafana/grafana/pkg/tests/apis/provisioning/common"
)

// Obvious placeholders. The password is the credential embedded in the clone URL.
// The token is sent only on update, because changing a repository URL is rejected
// unless a new token is supplied; it is not the value this test looks for.
const (
	gitURLUserinfoUser   = "placeholder-user"
	gitURLUserinfoSecret = "placeholder-secret"
	gitURLUpdateToken    = "placeholder-token"
)

// gitURLUserinfoHost is on the integration-test git allowlist, so admission's
// address check does not depend on DNS. That check uses only the host. The
// credential under test is the URL userinfo, which the check does not inspect.
const gitURLUserinfoHost = "github.enterprise.example.com"

// TestIntegrationProvisioning_GitURLUserinfoNotDisclosedToViewer is the spec for
// clone URLs that carry a username and password. A Viewer can read repository
// objects and the provisioning settings summary. Neither response, on either
// served API version, may include that password. Admission may reject the URL
// instead; a rejected write must not leave the repository behind.
func TestIntegrationProvisioning_GitURLUserinfoNotDisclosedToViewer(t *testing.T) {
	helper := sharedHelper(t)

	t.Run("plain git url is accepted", func(t *testing.T) {
		err := createGitRepository(t, helper, "git-url-plain", fmt.Sprintf("https://%s/example/plain.git", gitURLUserinfoHost))
		require.NoError(t, err, "a git URL with no userinfo must be accepted, otherwise this test is not reaching admission")
	})

	t.Run("plain github url is accepted", func(t *testing.T) {
		err := createGitHubRepository(t, helper, "github-url-plain", fmt.Sprintf("https://%s/example/plain", gitURLUserinfoHost))
		require.NoError(t, err, "a github URL with no userinfo must be accepted, otherwise this test is not reaching admission")
	})

	cases := []struct {
		name   string
		kind   string
		rawURL string
	}{
		{
			name:   "git-url-userinfo-https",
			kind:   "git",
			rawURL: cloneURL("https", gitURLUserinfoHost, "/example/git-https.git"),
		},
		{
			name:   "git-url-userinfo-http",
			kind:   "git",
			rawURL: cloneURL("http", gitURLUserinfoHost, "/example/git-http.git"),
		},
		{
			name:   "github-url-userinfo",
			kind:   "github",
			rawURL: cloneURL("https", gitURLUserinfoHost, "/example/github.git"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			switch tc.kind {
			case "git":
				err = createGitRepository(t, helper, tc.name, tc.rawURL)
			case "github":
				err = createGitHubRepository(t, helper, tc.name, tc.rawURL)
			default:
				t.Fatalf("unknown kind %s", tc.kind)
			}

			if err != nil {
				assertRefusedCreateDidNotPersist(t, helper, tc.name)
				assertViewerDoesNotLearnGitURLPassword(t, helper, tc.name, false)
				return
			}
			assertViewerDoesNotLearnGitURLPassword(t, helper, tc.name, true)
		})
	}

	t.Run("update git url to embed userinfo", func(t *testing.T) {
		const name = "git-url-userinfo-update"
		err := createGitRepository(t, helper, name, fmt.Sprintf("https://%s/example/before-update.git", gitURLUserinfoHost))
		require.NoError(t, err)

		newURL := cloneURL("https", gitURLUserinfoHost, "/example/after-update.git")
		updateErr := updateGitRepositoryURL(t, helper, name, newURL)
		if updateErr != nil {
			// A refused update must not have written the credential onto the stored object.
			obj, getErr := helper.Repositories.Resource.Get(t.Context(), name, metav1.GetOptions{})
			require.NoError(t, getErr)
			raw, marshalErr := obj.MarshalJSON()
			require.NoError(t, marshalErr)
			assertBodyOmitsGitURLPassword(t, raw)
		}
		assertViewerDoesNotLearnGitURLPassword(t, helper, name, true)
	})
}

func cloneURL(scheme, host, path string) string {
	return scheme + "://" + gitURLUserinfoUser + ":" + gitURLUserinfoSecret + "@" + host + path
}

func createGitRepository(t *testing.T, helper *common.ProvisioningTestHelper, name, rawURL string) error {
	t.Helper()
	obj := helper.RenderObject(t, common.TestdataPath("git.json.tmpl"), map[string]any{
		"Name":          name,
		"URL":           rawURL,
		"Branch":        "main",
		"WorkflowsJSON": "[]",
	})
	_, err := helper.Repositories.Resource.Create(t.Context(), obj, metav1.CreateOptions{})
	return err
}

func createGitHubRepository(t *testing.T, helper *common.ProvisioningTestHelper, name, rawURL string) error {
	t.Helper()
	obj := helper.RenderObject(t, common.TestdataPath("github.json.tmpl"), map[string]any{
		"Name":          name,
		"URL":           rawURL,
		"Branch":        "main",
		"WorkflowsJSON": "[]",
	})
	_, err := helper.Repositories.Resource.Create(t.Context(), obj, metav1.CreateOptions{})
	return err
}

func updateGitRepositoryURL(t *testing.T, helper *common.ProvisioningTestHelper, name, rawURL string) error {
	t.Helper()
	return common.RetryOnConflict(t, func() error {
		obj, err := helper.Repositories.Resource.Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if err := unstructured.SetNestedField(obj.Object, rawURL, "spec", "git", "url"); err != nil {
			return err
		}
		secure := map[string]any{
			"token": map[string]any{
				"create": gitURLUpdateToken,
			},
		}
		if err := unstructured.SetNestedMap(obj.Object, secure, "secure"); err != nil {
			return err
		}
		_, err = helper.Repositories.Resource.Update(t.Context(), obj, metav1.UpdateOptions{})
		return err
	})
}

func assertRefusedCreateDidNotPersist(t *testing.T, helper *common.ProvisioningTestHelper, name string) {
	t.Helper()
	_, err := helper.Repositories.Resource.Get(t.Context(), name, metav1.GetOptions{})
	require.Error(t, err, "a refused repository create must not leave a repository behind")
	require.True(t, apierrors.IsNotFound(err), "a refused repository create must not leave a repository behind")
}

func assertViewerDoesNotLearnGitURLPassword(t *testing.T, helper *common.ProvisioningTestHelper, name string, mustBeReadable bool) {
	t.Helper()
	ns := helper.Namespace
	if ns == "" {
		ns = "default"
	}

	reads := []struct {
		label          string
		request        *rest.Request
		requireNamed   bool
		settingsList   bool
		repositoryList bool
	}{
		{
			label:        "viewer get repository v0alpha1",
			request:      helper.ViewerREST.Get().Namespace(ns).Resource("repositories").Name(name),
			requireNamed: true,
		},
		{
			label:          "viewer list repositories v0alpha1",
			request:        helper.ViewerREST.Get().Namespace(ns).Resource("repositories"),
			repositoryList: true,
		},
		{
			label:        "viewer get settings v0alpha1",
			request:      helper.ViewerREST.Get().Namespace(ns).Resource("settings"),
			settingsList: true,
		},
		{
			label: "viewer get repository v1beta1",
			request: helper.ViewerREST.Get().AbsPath(
				"/apis/provisioning.grafana.app/v1beta1/namespaces", ns, "repositories", name,
			),
			requireNamed: true,
		},
		{
			label: "viewer list repositories v1beta1",
			request: helper.ViewerREST.Get().AbsPath(
				"/apis/provisioning.grafana.app/v1beta1/namespaces", ns, "repositories",
			),
			repositoryList: true,
		},
		{
			label: "viewer get settings v1beta1",
			request: helper.ViewerREST.Get().AbsPath(
				"/apis/provisioning.grafana.app/v1beta1/namespaces", ns, "settings",
			),
			settingsList: true,
		},
		{
			label: "viewer list repositories as table",
			request: helper.ViewerREST.Get().Namespace(ns).Resource("repositories").
				SetHeader("Accept", "application/json;as=Table;v=v1;g=meta.k8s.io,application/json"),
			repositoryList: true,
		},
	}

	for _, read := range reads {
		t.Run(read.label, func(t *testing.T) {
			code, body := doREST(t, read.request)
			assertBodyOmitsGitURLPassword(t, body)

			if !mustBeReadable {
				return
			}
			require.Equal(t, http.StatusOK, code, "%s should be readable by a viewer once the repository is stored", read.label)

			if read.requireNamed {
				obj := map[string]any{}
				require.NoError(t, json.Unmarshal(body, &obj))
				meta, _ := obj["metadata"].(map[string]any)
				require.Equal(t, name, meta["name"], "viewer read must return the repository that was authorized")
			}
			if read.repositoryList {
				require.True(t, repositoryListContainsName(t, body, name), "viewer list must include the stored repository")
			}
			if read.settingsList {
				require.True(t, settingsListContainsName(body, name), "viewer settings must include the stored repository")
			}
		})
	}
}

func doREST(t *testing.T, req *rest.Request) (int, []byte) {
	t.Helper()
	var code int
	result := req.Do(t.Context()).StatusCode(&code)
	body, err := result.Raw()
	if code >= 200 && code < 300 {
		require.NoError(t, err)
	}
	return code, body
}

func assertBodyOmitsGitURLPassword(t *testing.T, body []byte) {
	t.Helper()
	require.NotContains(t, string(body), gitURLUserinfoSecret, "viewer-visible response includes the git URL password")
	require.False(t, jsonCarriesURLPassword(body), "viewer-visible response includes a URL with userinfo credentials")
}

func jsonCarriesURLPassword(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return false
	}
	var found bool
	var walk func(any)
	walk = func(v any) {
		if found {
			return
		}
		switch n := v.(type) {
		case map[string]any:
			for _, child := range n {
				walk(child)
			}
		case []any:
			for _, child := range n {
				walk(child)
			}
		case string:
			parsed, err := url.Parse(n)
			if err != nil || parsed.User == nil {
				return
			}
			if _, ok := parsed.User.Password(); ok {
				found = true
			}
		}
	}
	walk(doc)
	return found
}

func repositoryListContainsName(t *testing.T, body []byte, name string) bool {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(body, &doc))

	if kind, _ := doc["kind"].(string); kind == "Table" {
		return tableContainsName(t, doc, name)
	}

	items, _ := doc["items"].([]any)
	for _, item := range items {
		obj, _ := item.(map[string]any)
		meta, _ := obj["metadata"].(map[string]any)
		if meta["name"] == name {
			return true
		}
	}
	return false
}

func tableContainsName(t *testing.T, doc map[string]any, name string) bool {
	t.Helper()
	columns, _ := doc["columnDefinitions"].([]any)
	nameCol := -1
	for i, col := range columns {
		column, _ := col.(map[string]any)
		if column["name"] == "Name" {
			nameCol = i
			break
		}
	}
	require.GreaterOrEqual(t, nameCol, 0, "repository table should include a Name column")

	rows, _ := doc["rows"].([]any)
	for _, row := range rows {
		record, _ := row.(map[string]any)
		cells, _ := record["cells"].([]any)
		if nameCol < len(cells) && cells[nameCol] == name {
			return true
		}
	}
	return false
}

func settingsListContainsName(body []byte, name string) bool {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return false
	}
	items, _ := doc["items"].([]any)
	for _, item := range items {
		obj, _ := item.(map[string]any)
		if obj["name"] == name {
			return true
		}
	}
	return false
}

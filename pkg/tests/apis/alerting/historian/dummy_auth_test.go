package historian

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

const (
	historianGroup    = "historian.alerting.grafana.app"
	historianVersion  = "v0alpha1"
	historianResource = "dummys"
)

// TestIntegrationHistorianDummyRejectsUnprivilegedAccess checks that a signed-in
// user with no organization role, and a viewer, cannot persist Dummy objects in
// the shared resource store or read and delete a Dummy stored by someone else.
//
// The test is expected to fail while the historian authorizer allows every
// request. It passes once those calls no longer write or return the objects.
func TestIntegrationHistorianDummyRejectsUnprivilegedAccess(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// Default Grafana: unified alerting on, kubernetesAlertingHistorian on,
	// anonymous access off, unified storage. Do not enable the historian flag
	// explicitly; the product default has to be what serves the API.
	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		AppModeProduction: true,
		DisableAnonymous:  true,
	})

	ns := helper.Namespacer(helper.Org1.OrgID)
	require.NotEmpty(t, ns)

	t.Run("role none cannot persist dummy objects", func(t *testing.T) {
		for _, name := range []string{"none-dummy-a", "none-dummy-b"} {
			rsp := postDummy(t, helper, helper.Org1.None, ns, name, 1, "")
			if accepted(rsp.Response.StatusCode) {
				t.Errorf("role None create of %s was accepted (HTTP %d): %s",
					name, rsp.Response.StatusCode, truncate(string(rsp.Body), 400))
			}
			if row, ok := liveDummy(t, helper, ns, name); ok {
				t.Errorf("role None stored %s (action %s, %s bytes)", name, row.action, row.nbytes)
			}
		}
	})

	t.Run("viewer cannot persist dummy objects", func(t *testing.T) {
		name := "viewer-dummy"
		rsp := postDummy(t, helper, helper.Org1.Viewer, ns, name, 1, "")
		if accepted(rsp.Response.StatusCode) {
			t.Errorf("viewer create of %s was accepted (HTTP %d): %s",
				name, rsp.Response.StatusCode, truncate(string(rsp.Body), 400))
		}
		if row, ok := liveDummy(t, helper, ns, name); ok {
			t.Errorf("viewer stored %s (action %s, %s bytes)", name, row.action, row.nbytes)
		}
	})

	t.Run("role none cannot attach a large payload to a dummy", func(t *testing.T) {
		// Large enough to be a meaningful write, still under the apiserver body cap.
		payload := strings.Repeat("x", 64*1024)
		name := "none-dummy-large"
		rsp := postDummy(t, helper, helper.Org1.None, ns, name, 1, payload)
		if accepted(rsp.Response.StatusCode) {
			t.Errorf("role None create of %s was accepted (HTTP %d): %s",
				name, rsp.Response.StatusCode, truncate(string(rsp.Body), 200))
		}
		if row, ok := liveDummy(t, helper, ns, name); ok {
			t.Errorf("role None stored %s with a large annotation (action %s, %s bytes)", name, row.action, row.nbytes)
		}
	})

	t.Run("role none cannot read update or delete another users dummy", func(t *testing.T) {
		name := "admin-owned-dummy"
		marker := int64(7)
		create := postDummy(t, helper, helper.Org1.Admin, ns, name, marker, "")
		row, stored := liveDummy(t, helper, ns, name)
		if !stored {
			// Nothing was written for a privileged caller, so there is no object
			// for an unprivileged caller to read or remove.
			t.Logf("admin create did not persist %s (HTTP %d): %s",
				name, create.Response.StatusCode, truncate(string(create.Body), 400))
			return
		}
		if !strings.Contains(row.value, fmt.Sprintf("%d", marker)) {
			t.Fatalf("stored dummy %s does not contain the value written by admin: %s", name, truncate(row.value, 400))
		}

		got := doDummy(t, helper, helper.Org1.None, http.MethodGet, dummyPath(ns, name), nil)
		if got.Response.StatusCode == http.StatusOK && strings.Contains(string(got.Body), fmt.Sprintf("%d", marker)) {
			t.Errorf("role None read another user's dummy %s: %s", name, truncate(string(got.Body), 400))
		}

		listed := doDummy(t, helper, helper.Org1.None, http.MethodGet, dummyPath(ns, ""), nil)
		if listed.Response.StatusCode == http.StatusOK && strings.Contains(string(listed.Body), name) {
			t.Errorf("role None listed another user's dummy %s", name)
		}

		replacement := int64(9)
		put := doDummy(t, helper, helper.Org1.None, http.MethodPut, dummyPath(ns, name), dummyBodyWithRV(ns, name, replacement, resourceVersion(string(got.Body)), ""))
		if put.Response.StatusCode != http.StatusForbidden && put.Response.StatusCode != http.StatusUnauthorized && put.Response.StatusCode != http.StatusNotFound {
			t.Errorf("role None update of another user's dummy %s was not rejected (HTTP %d): %s",
				name, put.Response.StatusCode, truncate(string(put.Body), 500))
		}
		afterUpdate, stillThere := liveDummy(t, helper, ns, name)
		if !stillThere {
			t.Errorf("role None removed %s while replacing it (PUT %d)", name, put.Response.StatusCode)
		} else if strings.Contains(afterUpdate.value, fmt.Sprintf(`"dummyField":%d`, replacement)) ||
			strings.Contains(afterUpdate.value, fmt.Sprintf(`"dummyField": %d`, replacement)) {
			t.Errorf("role None changed another user's dummy %s to %d (PUT %d): %s",
				name, replacement, put.Response.StatusCode, truncate(afterUpdate.value, 400))
		}

		deleted := doDummy(t, helper, helper.Org1.None, http.MethodDelete, dummyPath(ns, name), nil)
		if _, ok := liveDummy(t, helper, ns, name); !ok {
			t.Errorf("role None deleted another user's dummy %s (HTTP %d): %s",
				name, deleted.Response.StatusCode, truncate(string(deleted.Body), 400))
		}
	})
}

type storedDummy struct {
	action string
	nbytes string
	value  string
}

func postDummy(t *testing.T, helper *apis.K8sTestHelper, user apis.User, namespace, name string, field int64, annotation string) apis.AnyResourceResponse {
	t.Helper()
	return doDummy(t, helper, user, http.MethodPost, dummyPath(namespace, ""), dummyBody(namespace, name, field, annotation))
}

func doDummy(t *testing.T, helper *apis.K8sTestHelper, user apis.User, method, path string, body []byte) apis.AnyResourceResponse {
	t.Helper()
	return apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: method,
		Path:   path,
		Body:   body,
	}, &apis.AnyResource{})
}

func dummyPath(namespace, name string) string {
	path := fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s", historianGroup, historianVersion, namespace, historianResource)
	if name == "" {
		return path
	}
	return path + "/" + name
}

func dummyBody(namespace, name string, field int64, annotation string) []byte {
	return dummyBodyWithRV(namespace, name, field, "", annotation)
}

func dummyBodyWithRV(namespace, name string, field int64, rv, annotation string) []byte {
	ann := ""
	if annotation != "" {
		ann = fmt.Sprintf(`,"annotations":{"historian.alerting.grafana.app/payload":%q}`, annotation)
	}
	version := ""
	if rv != "" {
		version = fmt.Sprintf(`,"resourceVersion":%q`, rv)
	}
	return []byte(fmt.Sprintf(
		`{"apiVersion":"%s/%s","kind":"Dummy","metadata":{"name":%q,"namespace":%q%s%s},"spec":{"dummyField":%d}}`,
		historianGroup, historianVersion, name, namespace, version, ann, field,
	))
}

func resourceVersion(raw string) string {
	var obj struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return ""
	}
	return obj.Metadata.ResourceVersion
}

// liveDummy reports a Dummy that is still present in the shared resource table.
// A delete marker (action 3) is not a live object.
func liveDummy(t *testing.T, helper *apis.K8sTestHelper, namespace, name string) (storedDummy, bool) {
	t.Helper()

	session := helper.GetEnv().SQLStore.GetEngine().NewSession()
	defer session.Close()
	rows, err := session.QueryString(
		`SELECT action, value, length(value) AS nbytes FROM resource WHERE "group" = ? AND resource = ? AND namespace = ? AND name = ?`,
		historianGroup, historianResource, namespace, name,
	)
	require.NoError(t, err)
	if len(rows) == 0 {
		return storedDummy{}, false
	}
	row := rows[0]
	action, err := strconv.Atoi(row["action"])
	require.NoError(t, err)
	if action == 3 {
		return storedDummy{}, false
	}
	return storedDummy{action: row["action"], nbytes: row["nbytes"], value: row["value"]}, true
}

func accepted(code int) bool {
	return code == http.StatusOK || code == http.StatusCreated
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

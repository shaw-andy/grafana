package resource

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	authlib "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
)

const notebookGroup = "dashboard.grafana.app"
const notebookResource = "notebooks"

// notebookAccessClient denies notebooks and allows every other resource, so a
// check that looks up a different resource cannot satisfy the assertion.
type notebookAccessClient struct {
	checks []authlib.CheckRequest
	lists  []authlib.ListRequest
	batch  []authlib.BatchCheckItem
}

func (c *notebookAccessClient) allowed(group, resource string) bool {
	return !(group == notebookGroup && resource == notebookResource)
}

func (c *notebookAccessClient) Check(_ context.Context, _ authlib.AuthInfo, req authlib.CheckRequest, _ string) (authlib.CheckResponse, error) {
	c.checks = append(c.checks, req)
	return authlib.CheckResponse{Allowed: c.allowed(req.Group, req.Resource)}, nil
}

func (c *notebookAccessClient) Compile(_ context.Context, _ authlib.AuthInfo, req authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	c.lists = append(c.lists, req)
	return func(string, string) bool {
		return c.allowed(req.Group, req.Resource)
	}, authlib.NoopZookie{}, nil
}

func (c *notebookAccessClient) BatchCheck(_ context.Context, _ authlib.AuthInfo, req authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	results := make(map[string]authlib.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		c.batch = append(c.batch, item)
		results[item.CorrelationID] = authlib.BatchCheckResult{Allowed: c.allowed(item.Group, item.Resource)}
	}
	return authlib.BatchCheckResponse{Results: results}, nil
}

func (c *notebookAccessClient) sawNotebook(verb string) bool {
	for _, req := range c.checks {
		if req.Group == notebookGroup && req.Resource == notebookResource && req.Verb == verb {
			return true
		}
	}
	return false
}

// TestNotebookStorageHonorsAccessClient is the default unified-storage client:
// exemption mode off, which is how Grafana ships. Notebook reads and writes must
// follow the access client's decision for the notebooks resource itself.
func TestNotebookStorageHonorsAccessClient(t *testing.T) {
	user := &identity.StaticRequester{Namespace: "stacks-1"}
	ctx := context.Background()

	t.Run("check", func(t *testing.T) {
		for _, verb := range []string{utils.VerbGet, utils.VerbCreate, utils.VerbUpdate, utils.VerbDelete} {
			t.Run(verb, func(t *testing.T) {
				backend := &notebookAccessClient{}
				client := NewAuthzLimitedClient(backend, AuthzOptions{})

				resp, err := client.Check(ctx, user, authlib.CheckRequest{
					Verb:      verb,
					Group:     notebookGroup,
					Resource:  notebookResource,
					Namespace: "stacks-1",
					Name:      "nb-1",
				}, "")
				require.NoError(t, err)
				require.False(t, resp.Allowed)
				require.True(t, backend.sawNotebook(verb), "access check did not consult notebooks %s", verb)
			})
		}
	})

	t.Run("list", func(t *testing.T) {
		backend := &notebookAccessClient{}
		client := NewAuthzLimitedClient(backend, AuthzOptions{})

		checker, _, err := client.Compile(ctx, user, authlib.ListRequest{
			Verb:      utils.VerbList,
			Group:     notebookGroup,
			Resource:  notebookResource,
			Namespace: "stacks-1",
		})
		require.NoError(t, err)
		require.NotNil(t, checker)
		require.False(t, checker("nb-1", ""))
		require.Len(t, backend.lists, 1)
		require.Equal(t, notebookGroup, backend.lists[0].Group)
		require.Equal(t, notebookResource, backend.lists[0].Resource)
	})

	t.Run("batch", func(t *testing.T) {
		backend := &notebookAccessClient{}
		client := NewAuthzLimitedClient(backend, AuthzOptions{})

		resp, err := client.BatchCheck(ctx, user, authlib.BatchCheckRequest{
			Namespace: "stacks-1",
			Checks: []authlib.BatchCheckItem{
				{CorrelationID: "notebook", Group: notebookGroup, Resource: notebookResource, Verb: utils.VerbGet, Name: "nb-1"},
				{CorrelationID: "dashboard", Group: notebookGroup, Resource: "dashboards", Verb: utils.VerbGet, Name: "dash-1"},
			},
		})
		require.NoError(t, err)
		require.False(t, resp.Results["notebook"].Allowed)
		require.True(t, resp.Results["dashboard"].Allowed)
		var askedNotebook bool
		for _, item := range backend.batch {
			if item.CorrelationID == "notebook" && item.Resource == notebookResource && item.Group == notebookGroup {
				askedNotebook = true
			}
		}
		require.True(t, askedNotebook, "batch check did not consult the notebooks resource")
	})
}

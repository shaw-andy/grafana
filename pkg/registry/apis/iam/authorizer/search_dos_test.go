package authorizer

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/grafana/authlib/types"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
)

// maxParentLookupsForDeniedRows is the most parent fetches FilterList may make
// for resources the caller cannot view. List and search both filter through
// CanViewTargets, which otherwise calls GetParent once per row.
const maxParentLookupsForDeniedRows = 1

func TestResourcePermissions_FilterList_DoesNotFetchParentPerDeniedTarget(t *testing.T) {
	const denied = 40
	items := make([]iamv0.ResourcePermission, 0, denied+1)
	for i := range denied {
		group, resource := "dashboard.grafana.app", "dashboards"
		if i%2 == 0 {
			group, resource = "folder.grafana.app", "folders"
		}
		items = append(items, *newResourcePermission(group, resource, "res-"+itoa(i)))
	}
	items = append(items, *newResourcePermission("dashboard.grafana.app", "dashboards", "visible-dash"))
	list := &iamv0.ResourcePermissionList{Items: items}

	viewer := &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    7,
		UserUID:   "viewer",
		Namespace: "org-2",
		OrgID:     2,
	}
	parents := &recordingParent{hasParent: true}
	access := &namedAccessClient{allowName: "visible-dash"}
	authz := NewResourcePermissionsAuthorizer(access, parents)
	ctx := types.WithAuthInfo(context.Background(), viewer)

	filtered, err := authz.FilterList(ctx, list)
	require.NoError(t, err)
	got := filtered.(*iamv0.ResourcePermissionList)
	require.Len(t, got.Items, 1)
	require.Equal(t, "visible-dash", got.Items[0].Spec.Resource.Name)

	names := parents.names()
	require.LessOrEqual(t, len(names), maxParentLookupsForDeniedRows, "parent lookups %v", names)
	for _, name := range names {
		require.Equal(t, "visible-dash", name)
		require.Contains(t, access.checkedNames(), name)
	}
}

func TestResourcePermissions_FilterList_DeniedTargetsDoNotFetchParents(t *testing.T) {
	const denied = 30
	items := make([]iamv0.ResourcePermission, denied)
	for i := range items {
		group, resource := "dashboard.grafana.app", "dashboards"
		if i%2 == 1 {
			group, resource = "folder.grafana.app", "folders"
		}
		items[i] = *newResourcePermission(group, resource, "res-"+itoa(i))
	}
	list := &iamv0.ResourcePermissionList{Items: items}
	viewer := &identity.StaticRequester{Type: types.TypeUser, UserID: 7, UserUID: "viewer", Namespace: "org-2"}
	parents := &recordingParent{hasParent: true}
	access := &namedAccessClient{}
	authz := NewResourcePermissionsAuthorizer(access, parents)

	filtered, err := authz.FilterList(types.WithAuthInfo(context.Background(), viewer), list)
	require.NoError(t, err)
	require.Empty(t, filtered.(*iamv0.ResourcePermissionList).Items)
	require.LessOrEqual(t, len(parents.names()), maxParentLookupsForDeniedRows, "parent lookups %v", parents.names())
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

type recordingParent struct {
	hasParent bool
	mu        sync.Mutex
	calls     []string
}

func (p *recordingParent) HasParent(schema.GroupResource) bool { return p.hasParent }

func (p *recordingParent) GetParent(_ context.Context, _ schema.GroupResource, _, name string) (string, error) {
	p.mu.Lock()
	p.calls = append(p.calls, name)
	p.mu.Unlock()
	return "folder-root", nil
}

func (p *recordingParent) names() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.calls))
	copy(out, p.calls)
	return out
}

type namedAccessClient struct {
	allowName string
	mu        sync.Mutex
	checked   []string
}

func (c *namedAccessClient) Check(_ context.Context, _ types.AuthInfo, req types.CheckRequest, _ string) (types.CheckResponse, error) {
	if req.Group == iamv0.GROUP && req.Resource == "users" && req.Verb == utils.VerbGetPermissions {
		return types.CheckResponse{Allowed: false}, nil
	}
	return types.CheckResponse{Allowed: false}, nil
}

func (c *namedAccessClient) Compile(context.Context, types.AuthInfo, types.ListRequest) (types.ItemChecker, types.Zookie, error) {
	return nil, types.NoopZookie{}, nil
}

func (c *namedAccessClient) BatchCheck(_ context.Context, _ types.AuthInfo, req types.BatchCheckRequest) (types.BatchCheckResponse, error) {
	results := make(map[string]types.BatchCheckResult, len(req.Checks))
	c.mu.Lock()
	for _, check := range req.Checks {
		c.checked = append(c.checked, check.Name)
		results[check.CorrelationID] = types.BatchCheckResult{Allowed: c.allowName != "" && check.Name == c.allowName}
	}
	c.mu.Unlock()
	return types.BatchCheckResponse{Results: results}, nil
}

func (c *namedAccessClient) checkedNames() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.checked))
	copy(out, c.checked)
	return out
}

var _ types.AccessClient = (*namedAccessClient)(nil)

package live

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/centrifugal/centrifuge"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/rest"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning"
	grafanauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
)

// fixedRoleAccess decides Check the way the RBAC service does for a mapped
// resource whose verb skips scopes: the caller must hold the mapped action
// with an empty scope. Permissions come from the provisioning fixed roles a
// user of this org role actually receives.
type fixedRoleAccess struct {
	mapper rbac.MapperRegistry
}

func (c fixedRoleAccess) Check(_ context.Context, id authlib.AuthInfo, req authlib.CheckRequest, _ string) (authlib.CheckResponse, error) {
	requester, ok := id.(identity.Requester)
	if !ok {
		return authlib.CheckResponse{}, nil
	}
	mapping, found := c.mapper.Get(req.Group, req.Resource, req.Subresource)
	if !found {
		return authlib.CheckResponse{}, nil
	}
	action, found := mapping.Action(req.Verb)
	if !found {
		return authlib.CheckResponse{}, nil
	}
	if !mapping.SkipScope(req.Verb) {
		return authlib.CheckResponse{}, nil
	}
	for _, perm := range permissionsForRole(requester.GetOrgRole()) {
		if perm.Action == action && perm.Scope == "" {
			return authlib.CheckResponse{Allowed: true}, nil
		}
	}
	return authlib.CheckResponse{Allowed: false}, nil
}

func (c fixedRoleAccess) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return nil, authlib.NoopZookie{}, nil
}

func (c fixedRoleAccess) BatchCheck(context.Context, authlib.AuthInfo, authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	return authlib.BatchCheckResponse{}, nil
}

func permissionsForRole(role identity.RoleType) []struct{ Action, Scope string } {
	var out []struct{ Action, Scope string }
	for _, reg := range provisioning.FixedRoleRegistrations() {
		granted := false
		for _, grant := range reg.Grants {
			if role.Includes(identity.RoleType(grant)) {
				granted = true
				break
			}
		}
		if !granted {
			continue
		}
		for _, perm := range reg.Role.Permissions {
			out = append(out, struct{ Action, Scope string }{Action: perm.Action, Scope: perm.Scope})
		}
	}
	return out
}

// holdingWatchServer is the API server side of a Kubernetes watch. It
// authorizes the request the dynamic client actually sent, then leaves the
// response body open until that client closes it. An open body is an open
// watch: client-go blocks in the stream reader until Stop or EOF.
type holdingWatchServer struct {
	authz authorizer.Authorizer

	mu   sync.Mutex
	open map[string]int
}

func (s *holdingWatchServer) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.open {
		n += c
	}
	return n
}

func (s *holdingWatchServer) count(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.open[key]
}

func (s *holdingWatchServer) RoundTrip(req *http.Request) (*http.Response, error) {
	attrs, key, err := watchAttributes(req.URL)
	if err != nil {
		return &http.Response{
			StatusCode: http.StatusBadRequest,
			Body:       io.NopCloser(strings.NewReader(err.Error())),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	}
	decision, reason, authErr := s.authz.Authorize(req.Context(), attrs)
	if authErr != nil || decision != authorizer.DecisionAllow {
		msg := reason
		if authErr != nil {
			msg = authErr.Error()
		}
		return &http.Response{
			StatusCode: http.StatusForbidden,
			Body:       io.NopCloser(strings.NewReader(msg)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	}

	pr, pw := io.Pipe()
	s.mu.Lock()
	if s.open == nil {
		s.open = map[string]int{}
	}
	s.open[key]++
	s.mu.Unlock()

	body := &closeOnceBody{
		PipeReader: pr,
		onClose: func() {
			_ = pw.Close()
			s.mu.Lock()
			s.open[key]--
			s.mu.Unlock()
		},
	}
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     header,
		Body:       body,
		Request:    req,
	}, nil
}

type closeOnceBody struct {
	*io.PipeReader
	once    sync.Once
	onClose func()
}

func (b *closeOnceBody) Close() error {
	b.once.Do(b.onClose)
	return b.PipeReader.Close()
}

func watchAttributes(u *url.URL) (authorizer.AttributesRecord, string, error) {
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 6 || parts[0] != "apis" || parts[3] != "namespaces" {
		return authorizer.AttributesRecord{}, "", errBadWatchPath(u.Path)
	}
	name := ""
	if sel := u.Query().Get("fieldSelector"); sel != "" {
		for _, term := range strings.Split(sel, ",") {
			field, value, ok := strings.Cut(term, "=")
			if ok && field == "metadata.name" {
				name = value
			}
		}
	}
	verb := "get"
	if u.Query().Get("watch") == "true" {
		verb = "watch"
	}
	resource := parts[5]
	attrs := authorizer.AttributesRecord{
		User:            nil,
		Verb:            verb,
		Namespace:       parts[4],
		APIGroup:        parts[1],
		APIVersion:      parts[2],
		Resource:        resource,
		Name:            name,
		ResourceRequest: true,
	}
	return attrs, resource + "/" + name, nil
}

type watchPathError string

func (e watchPathError) Error() string { return string(e) }

func errBadWatchPath(path string) error {
	return watchPathError("unexpected watch path " + path)
}

func newProvisioningAuthorizer(t *testing.T) authorizer.Authorizer {
	t.Helper()
	access := fixedRoleAccess{mapper: rbac.NewMapperRegistry()}
	builder, err := provisioning.NewAPIBuilder(
		schema.GroupVersion{Group: v0alpha1.GROUP, Version: v0alpha1.VERSION},
		true,
		true,
		nil,
		nil,
		featuremgmt.WithFeatures(),
		nil,
		nil,
		nil,
		&usagestats.UsageStatsMock{T: t},
		access,
		tracing.InitializeTracerForTest(),
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		false,
		time.Second,
		prometheus.NewRegistry(),
		nil,
		false,
		nil,
		false,
		repository.NewIncrementalSyncPolicy(false, 0),
		0,
	)
	require.NoError(t, err)

	chain := grafanauthorizer.NewGrafanaBuiltInSTAuthorizer()
	chain.Register(schema.GroupVersion{Group: v0alpha1.GROUP, Version: v0alpha1.VERSION}, builder.GetAuthorizer())
	return chain
}

func newLiveWithWatchServer(t *testing.T, srv *holdingWatchServer) *GrafanaLive {
	t.Helper()
	cfg := setting.NewCfg()
	// Live is on unless max_connections is 0. The default cap is per websocket,
	// not per watch.
	cfg.LiveMaxConnections = 100
	g, err := ProvideService(
		cfg,
		routing.NewRouteRegister(),
		nil, nil, nil, nil,
		&usagestats.UsageStatsMock{T: t},
		featuremgmt.WithFeatures(),
		&dashboards.FakeDashboardService{},
		restConfigProvider(func(context.Context) (*rest.Config, error) {
			return &rest.Config{
				Host:      "http://grafana.invalid",
				Transport: srv,
				QPS:       -1,
			}, nil
		}),
	)
	require.NoError(t, err)
	return g
}

type restConfigProvider func(context.Context) (*rest.Config, error)

func (f restConfigProvider) GetRestConfig(ctx context.Context) (*rest.Config, error) {
	return f(ctx)
}

func viewer() *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    42,
		UserUID:   "viewer1",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
		Login:     "viewer",
	}
}

func watchChannel(resource, name, userUID string) string {
	path := "v0alpha1/" + resource
	if name != "" {
		path += "=" + name
	}
	path += "/" + userUID
	// Namespace prefix is what the live websocket sends; handleOnSubscribe strips it.
	return "default/watch/" + v0alpha1.GROUP + "/" + path
}

// subscribeProvisioningWatch walks the live subscribe path a signed-in viewer
// uses, then cancels the same context the websocket handler cancels when that
// connection closes.
func subscribeProvisioningWatch(t *testing.T, g *GrafanaLive, user *identity.StaticRequester, channel string) (func(), error) {
	t.Helper()
	ctx, cancel := context.WithCancel(identity.WithRequester(context.Background(), user))
	client, _, err := centrifuge.NewClient(ctx, g.node, newDummyTransport(channel))
	if err != nil {
		cancel()
		return nil, err
	}
	_, err = g.handleOnSubscribe(ctx, client, centrifuge.SubscribeEvent{Channel: channel})
	if err != nil {
		cancel()
		return nil, err
	}
	return func() {
		// The websocket handler's client context is canceled when the connection
		// closes. handleOnSubscribe is invoked with that context.
		cancel()
	}, nil
}

func TestViewerProvisioningWatchesDoNotOutliveTheSubscriber(t *testing.T) {
	srv := &holdingWatchServer{authz: newProvisioningAuthorizer(t)}
	g := newLiveWithWatchServer(t, srv)
	user := viewer()

	// Repositories and settings are both readable by Viewer and both go through
	// the same watch handler. A fix that only special-cases one resource still fails.
	cases := []struct {
		resource string
		name     string
	}{
		{resource: "repositories", name: "repo-a"},
		{resource: "settings", name: "main"},
	}

	var leaves []func()
	for _, tc := range cases {
		channel := watchChannel(tc.resource, tc.name, user.UserUID)
		leave, err := subscribeProvisioningWatch(t, g, user, channel)
		require.NoError(t, err, "viewer subscribe %s", channel)
		leaves = append(leaves, leave)

		key := tc.resource + "/" + tc.name
		require.Eventually(t, func() bool {
			return srv.count(key) == 1
		}, 2*time.Second, 10*time.Millisecond, "watch for %s was not opened against the API server", key)
	}
	require.Equal(t, len(cases), srv.total(), "each allowed subscription must open its own watch")

	for _, leave := range leaves {
		leave()
	}

	require.Eventually(t, func() bool {
		return srv.total() == 0
	}, 2*time.Second, 10*time.Millisecond, "watches stayed open after the subscriber disconnected: %d", srv.total())
}

func TestViewerProvisioningWatchesDoNotAccumulate(t *testing.T) {
	srv := &holdingWatchServer{authz: newProvisioningAuthorizer(t)}
	g := newLiveWithWatchServer(t, srv)
	user := viewer()

	for i := 0; i < 5; i++ {
		name := "repo-" + string(rune('a'+i))
		channel := watchChannel("repositories", name, user.UserUID)
		leave, err := subscribeProvisioningWatch(t, g, user, channel)
		require.NoError(t, err, "subscribe %s", channel)
		key := "repositories/" + name
		require.Eventually(t, func() bool {
			return srv.count(key) == 1
		}, 2*time.Second, 10*time.Millisecond)
		leave()
		require.Eventually(t, func() bool {
			return srv.total() == 0
		}, 2*time.Second, 10*time.Millisecond, "watch %s still open after disconnect (%d open)", name, srv.total())
	}
}

func TestViewerCannotHoldAWatchOnAProvisioningResourceTheyCannotRead(t *testing.T) {
	srv := &holdingWatchServer{authz: newProvisioningAuthorizer(t)}
	g := newLiveWithWatchServer(t, srv)
	user := viewer()

	// Connections and jobs are not granted to Viewer. Subscribing must not
	// leave a watch open for a different resource than the one that was allowed.
	for _, resource := range []string{"connections", "jobs"} {
		channel := watchChannel(resource, "other", user.UserUID)
		leave, err := subscribeProvisioningWatch(t, g, user, channel)
		require.Error(t, err, "viewer must not subscribe to %s", resource)
		if leave != nil {
			leave()
		}
		require.Zero(t, srv.total(), "denied %s subscribe still opened a watch", resource)
	}

	// A path that does not end with the caller is rejected before any watch.
	channel := watchChannel("repositories", "repo-a", "someone-else")
	_, err := subscribeProvisioningWatch(t, g, user, channel)
	require.Error(t, err)
	require.Zero(t, srv.total())
}

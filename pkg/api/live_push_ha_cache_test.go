package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/seeding"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/live"
	"github.com/grafana/grafana/pkg/services/live/pushhttp"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const livePushStreamID = "telegraf"

// permissionsForBuiltInRole is the permission set DeclareFixedRoles seeds for a
// built-in org role from the HTTP API registrations, including parent expansion.
func permissionsForBuiltInRole(role org.RoleType) []accesscontrol.Permission {
	desired := map[accesscontrol.SeedPermission]struct{}{}
	logger := log.NewNopLogger()
	for _, reg := range FixedRoleRegistrations(false, false) {
		seeding.AppendDesiredPermissions(desired, logger, &reg.Role, reg.Grants, reg.Exclude)
	}
	perms := make([]accesscontrol.Permission, 0)
	roleName := string(role)
	for sp := range desired {
		if sp.BuiltInRole == roleName {
			perms = append(perms, accesscontrol.Permission{Action: sp.Action, Scope: sp.Scope})
		}
	}
	return perms
}

func hasAction(perms []accesscontrol.Permission, action string) bool {
	for _, perm := range perms {
		if perm.Action == action {
			return true
		}
	}
	return false
}

func signedInWithRole(cfg *setting.Cfg, role org.RoleType, perms []accesscontrol.Permission) *user.SignedInUser {
	const orgID int64 = 1
	return &user.SignedInUser{
		UserID:    2,
		OrgID:     orgID,
		OrgRole:   role,
		Namespace: request.GetNamespaceMapper(cfg)(orgID),
		Permissions: map[int64]map[string][]string{
			orgID: accesscontrol.GroupScopesByActionContext(context.Background(), perms),
		},
	}
}

type livePushHAEnv struct {
	mini   *miniredis.Miniredis
	client *redis.Client
	live   *live.GrafanaLive
	server *webtest.Server
	ns     string
	prefix string
}

func setupLivePushHA(t *testing.T) *livePushHAEnv {
	t.Helper()

	mini := miniredis.RunT(t)
	cfg := setting.NewCfg()
	cfg.AppURL = "http://localhost:3000/"
	// Attack precondition: an operator turns on the redis HA engine.
	cfg.LiveHAEngine = "redis"
	cfg.LiveHAEngineAddress = mini.Addr()
	cfg.LiveHAPrefix = "boundcheck"

	gLive, err := live.ProvideService(cfg,
		routing.NewRouteRegister(),
		nil, nil, nil, nil,
		&usagestats.UsageStatsMock{T: t},
		featuremgmt.WithFeatures(),
		&dashboards.FakeDashboardService{}, nil)
	require.NoError(t, err)

	gateway := pushhttp.ProvideService(cfg, gLive)
	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.Live = gLive
		hs.LivePushGateway = gateway
		hs.AccessControl = acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	})

	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	return &livePushHAEnv{
		mini:   mini,
		client: client,
		live:   gLive,
		server: server,
		ns:     request.GetNamespaceMapper(cfg)(1),
		prefix: "boundcheck.gf_live.managed_stream.",
	}
}

func (e *livePushHAEnv) post(t *testing.T, usr *user.SignedInUser, body string) int {
	t.Helper()
	req := e.server.NewRequest(http.MethodPost, "/api/live/push/"+livePushStreamID, strings.NewReader(body))
	req = webtest.RequestWithSignedInUser(req, usr)
	res, err := e.server.Send(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	return res.StatusCode
}

func influxLines(names []string) string {
	var b strings.Builder
	for _, name := range names {
		fmt.Fprintf(&b, "%s value=1\n", name)
	}
	return b.String()
}

func distinctNames(prefix string, n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return names
}

// retainedChannels lists process-local managed-stream channels other than the
// sample channels GetManagedChannels always appends.
func (e *livePushHAEnv) retainedChannels(t *testing.T) []string {
	t.Helper()
	channels, err := e.live.ManagedStreamRunner.GetManagedChannels(e.ns)
	require.NoError(t, err)
	out := make([]string, 0, len(channels))
	for _, ch := range channels {
		if strings.HasPrefix(ch.Channel, "plugin/testdata/") {
			continue
		}
		out = append(out, ch.Channel)
	}
	return out
}

func (e *livePushHAEnv) frameCacheKeys(t *testing.T) []string {
	t.Helper()
	keys, err := e.client.Keys(context.Background(), e.prefix+"*").Result()
	require.NoError(t, err)
	return keys
}

func TestLivePush_DefaultEditorCanGrowRedisFrameCache(t *testing.T) {
	editorPerms := permissionsForBuiltInRole(org.RoleEditor)
	viewerPerms := permissionsForBuiltInRole(org.RoleViewer)
	require.True(t, hasAction(editorPerms, accesscontrol.ActionLivePush), "default Editor role is granted live:push")
	require.False(t, hasAction(viewerPerms, accesscontrol.ActionLivePush), "default Viewer role is not granted live:push")

	env := setupLivePushHA(t)
	editor := signedInWithRole(env.live.Cfg, org.RoleEditor, editorPerms)
	viewer := signedInWithRole(env.live.Cfg, org.RoleViewer, viewerPerms)

	// A viewer must not be able to plant frames, including as a side effect of a refusal.
	viewerCode := env.post(t, viewer, "cpu value=1\n")
	require.Equal(t, http.StatusForbidden, viewerCode)
	require.Empty(t, env.retainedChannels(t))
	require.Empty(t, env.frameCacheKeys(t))

	// A single measurement is a normal push and is kept.
	code := env.post(t, editor, "cpu value=1\n")
	require.Equal(t, http.StatusOK, code)
	require.Len(t, env.retainedChannels(t), 1)
	require.NotEmpty(t, env.frameCacheKeys(t))

	// Two further requests, each well under the push body cap, introduce a new
	// measurement name on every line. Retaining one process-local frame and one
	// Redis key per name is the unbounded growth.
	const perRequest = 100
	first := distinctNames("wavea", perRequest)
	second := distinctNames("waveb", perRequest)
	env.post(t, editor, influxLines(first))
	env.post(t, editor, influxLines(second))

	require.Less(t, len(env.retainedChannels(t)), perRequest*2,
		"process-local frame cache retained a channel for every distinct measurement an Editor pushed")
	require.Less(t, len(env.frameCacheKeys(t)), perRequest*2,
		"redis frame cache stored a key for every distinct measurement an Editor pushed")
}

func TestLivePush_LocalFrameOutlivesRedisKey(t *testing.T) {
	editorPerms := permissionsForBuiltInRole(org.RoleEditor)
	env := setupLivePushHA(t)
	editor := signedInWithRole(env.live.Cfg, org.RoleEditor, editorPerms)

	code := env.post(t, editor, "cpu value=1\n")
	require.Equal(t, http.StatusOK, code)

	keys := env.frameCacheKeys(t)
	require.NotEmpty(t, keys, "HA redis frame cache did not write a key; the redis engine was not selected")

	var maxTTL time.Duration
	for _, key := range keys {
		ttl, err := env.client.TTL(context.Background(), key).Result()
		require.NoError(t, err)
		require.Greater(t, ttl, time.Duration(0), "frame cache key %s does not expire", key)
		if ttl > maxTTL {
			maxTTL = ttl
		}
	}

	// Advance the cache's own expiry. The process-local map must not still
	// serve the channel once every redis entry for it is gone.
	env.mini.FastForward(maxTTL + time.Second)
	for _, key := range keys {
		n, err := env.client.Exists(context.Background(), key).Result()
		require.NoError(t, err)
		require.Zero(t, n, "redis key %s still exists after its TTL", key)
	}

	require.Empty(t, env.retainedChannels(t), "process-local frame cache kept the channel after the redis key expired")
}

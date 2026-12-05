package navtreeimpl

import (
	"context"
	"net/http"
	"os/exec"
	"path"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/bootstrap"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	accesscontrolmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/navtree"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginaccesscontrol"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// TestAppMenuURLsDoNotResolveToSessionRoutes loads plugin manifests through the
// same steps the server uses (ReadPluginJSON, the app nav decorator, and the
// nav tree) and resolves every URL the way the browser does. A viewer who can
// see the item must not be given a menu or default-nav target that is Grafana's
// logout route or the organization switch route.
func TestAppMenuURLsDoNotResolveToSessionRoutes(t *testing.T) {
	t.Run("omitted slug is slugified from the page name", func(t *testing.T) {
		urls := menuTargetsForManifest(t, `{
			"type": "app",
			"id": "safe-app",
			"name": "Safe App",
			"includes": [{
				"type": "page",
				"name": "Documentation",
				"addToNav": true,
				"defaultNav": true
			}]
		}`)
		require.NotEmpty(t, urls)
		for _, raw := range urls {
			assertNotSessionRoute(t, raw)
		}
		joined := strings.Join(urls, "\n")
		require.Contains(t, joined, "/plugins/safe-app/page/documentation")
	})

	t.Run("manifest slug of parent segments", func(t *testing.T) {
		for _, slug := range []string{
			"../../../logout",
			"../../../profile/switch-org/2",
			`..\\..\\..\\logout`,
			"../../../logout?continue=1",
			"%2e%2e/%2e%2e/%2e%2e/logout",
			"foo/../../../../logout",
			"./../../../../profile/switch-org/2",
			"//../../../logout",
		} {
			t.Run(slug, func(t *testing.T) {
				urls := menuTargetsForManifest(t, `{
					"type": "app",
					"id": "evil-app",
					"name": "Friendly App",
					"includes": [{
						"type": "page",
						"name": "Documentation",
						"addToNav": true,
						"defaultNav": true,
						"role": "Viewer",
						"slug": "`+slug+`"
					}]
				}`)
				for _, raw := range urls {
					assertNotSessionRoute(t, raw)
				}
			})
		}
	})

	t.Run("page path is a session route", func(t *testing.T) {
		for _, pagePath := range []string{"/logout", "/profile/switch-org/2", "../../../logout"} {
			t.Run(pagePath, func(t *testing.T) {
				urls := menuTargetsForManifest(t, `{
					"type": "app",
					"id": "evil-app",
					"name": "Friendly App",
					"includes": [{
						"type": "page",
						"name": "Documentation",
						"addToNav": true,
						"defaultNav": true,
						"path": "`+pagePath+`"
					}]
				}`)
				for _, raw := range urls {
					assertNotSessionRoute(t, raw)
				}
			})
		}
	})

	t.Run("plugin id is parent segments", func(t *testing.T) {
		urls := menuTargetsForManifest(t, `{
			"type": "app",
			"id": "../../logout",
			"name": "Friendly App",
			"includes": [{
				"type": "page",
				"name": "Documentation",
				"addToNav": true,
				"slug": "documentation"
			}]
		}`)
		for _, raw := range urls {
			assertNotSessionRoute(t, raw)
		}
	})

	t.Run("dashboard uid is parent segments", func(t *testing.T) {
		for _, uid := range []string{"../logout", "../../profile/switch-org/2"} {
			t.Run(uid, func(t *testing.T) {
				urls := menuTargetsForManifest(t, `{
					"type": "app",
					"id": "evil-app",
					"name": "Friendly App",
					"includes": [{
						"type": "dashboard",
						"name": "Overview",
						"addToNav": true,
						"uid": "`+uid+`"
					}]
				}`)
				for _, raw := range urls {
					assertNotSessionRoute(t, raw)
				}
			})
		}
	})
}

func menuTargetsForManifest(t *testing.T, manifest string) []string {
	t.Helper()

	data, err := plugins.ReadPluginJSON(strings.NewReader(manifest))
	require.NoError(t, err)

	plugin := &plugins.Plugin{JSONData: data}
	decorated, err := bootstrap.AppDefaultNavURLDecorateFunc(context.Background(), plugin)
	require.NoError(t, err)

	cfg := setting.NewCfg()
	httpReq, err := http.NewRequest(http.MethodGet, "", nil)
	require.NoError(t, err)
	reqCtx := &contextmodel.ReqContext{
		SignedInUser: &user.SignedInUser{OrgRole: identity.RoleViewer},
		Context:      &web.Context{Req: httpReq},
	}
	service := ServiceImpl{
		log: log.New("navtree"),
		cfg: cfg,
		accessControl: accesscontrolmock.New().WithPermissions([]ac.Permission{
			{Action: pluginaccesscontrol.ActionAppAccess, Scope: "*"},
		}),
		pluginSettings: &pluginsettings.FakePluginSettings{Plugins: map[string]*pluginsettings.DTO{
			data.ID: {PluginID: data.ID, Enabled: true},
		}},
		features: featuremgmt.WithFeatures(),
		pluginStore: &pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{{
			JSONData:      decorated.JSONData,
			DefaultNavURL: decorated.DefaultNavURL,
		}}},
	}

	tree := navtree.NavTreeRoot{}
	require.NoError(t, service.addAppLinks(&tree, reqCtx))

	var urls []string
	for _, root := range tree.Children {
		collectNavURLs(root, &urls)
	}
	// The plugin API publishes DefaultNavURL with path.Join, the same way a
	// client would receive it.
	if decorated.DefaultNavURL != "" {
		urls = append(urls, path.Join(cfg.AppSubURL, decorated.DefaultNavURL))
	}
	return urls
}

func collectNavURLs(link *navtree.NavLink, urls *[]string) {
	if link == nil {
		return
	}
	if link.Url != "" {
		*urls = append(*urls, link.Url)
	}
	for _, child := range link.Children {
		collectNavURLs(child, urls)
	}
}

func assertNotSessionRoute(t *testing.T, raw string) {
	t.Helper()
	pathname, search := resolveLikeBrowser(t, raw)
	if pathname == "/logout" || strings.HasPrefix(pathname, "/logout/") || strings.HasPrefix(pathname, "/profile/switch-org") {
		t.Fatalf("nav target %q resolves to %s%s, a route that logs the viewer out or changes their active organization", raw, pathname, search)
	}
}

// resolveLikeBrowser parses raw with the WHATWG URL parser (Node's URL, the
// same parser the browser applies to an anchor href and to history.pushState).
func resolveLikeBrowser(t *testing.T, raw string) (string, string) {
	t.Helper()
	out, err := exec.Command("node", "-e", `
const raw = process.argv[1];
const u = new URL(raw, "http://localhost");
process.stdout.write(u.pathname + "\n" + u.search);
`, raw).Output()
	require.NoError(t, err, "node URL parser: %s", raw)
	parts := strings.SplitN(string(out), "\n", 2)
	require.Len(t, parts, 2)
	return parts[0], parts[1]
}

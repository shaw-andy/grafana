package bootstrap

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/plugins"
)

func TestPluginJSONVersionIsSafeToPlaceInCatalogPath(t *testing.T) {
	t.Run("ordinary versions are kept", func(t *testing.T) {
		for _, version := range []string{"1.2.3", "1.0.0-beta.1", "2.0.0+build.5"} {
			t.Run(version, func(t *testing.T) {
				got, err := versionAfterPluginLoad(version)
				require.NoError(t, err)
				require.Equal(t, version, got)
			})
		}
	})

	t.Run("a version that can leave the catalog path is rejected or neutralized", func(t *testing.T) {
		versions := []string{
			strings.Repeat("../", 20) + "logout",
			strings.Repeat("../", 20) + "logout?",
			strings.Repeat("../", 20) + "profile/switch-org/2",
			strings.Repeat("%2e%2e/", 20) + "logout",
			`..\..\..\logout`,
			"1.2.3#/logout",
			"%2e%2e%2f%2e%2e%2flogout",
		}
		for _, version := range versions {
			t.Run(version, func(t *testing.T) {
				got, err := versionAfterPluginLoad(version)
				if err != nil {
					return
				}
				require.Truef(t, versionIsSingleURLPathSegment(got), "plugin.json version %q survived load as %q", version, got)
			})
		}
	})
}

// versionAfterPluginLoad is the version ReadPluginJSON keeps and the bootstrap
// decorate step then publishes on the plugin. That value is copied into the
// plugin list the catalog uses.
func versionAfterPluginLoad(version string) (string, error) {
	raw := `{"id":"evil-plugin","name":"Evil","type":"datasource","info":{"version":` + strconv.Quote(version) + `}}`
	data, err := plugins.ReadPluginJSON(strings.NewReader(raw))
	if err != nil {
		return "", err
	}
	decorated, err := TemplateDecorateFunc(context.Background(), &plugins.Plugin{JSONData: data})
	if err != nil {
		return "", err
	}
	return decorated.Info.Version, nil
}

// versionIsSingleURLPathSegment reports whether placing the version into a URL
// path without further encoding can add segments, a query, or a fragment.
func versionIsSingleURLPathSegment(version string) bool {
	if version == "" {
		return true
	}
	decoded := version
	for range 8 {
		next, err := url.PathUnescape(decoded)
		if err != nil {
			return false
		}
		if next == decoded {
			break
		}
		decoded = next
	}
	if decoded == "." || decoded == ".." {
		return false
	}
	return !strings.ContainsAny(decoded, "/\\?#\r\n\t")
}

package correlations

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/correlations"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationCorrelationDeleteAuthorizesStoredSource checks that a caller
// who may write one datasource cannot delete or edit a correlation stored on
// another datasource, and cannot remove a same-id correlation in another
// organization. It runs with the Kubernetes correlations API and the
// skip-legacy switch, which are the configurations that serve this HTTP API
// through the internal client.
func TestIntegrationCorrelationDeleteAuthorizesStoredSource(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	for _, flag := range []string{
		featuremgmt.FlagKubernetesCorrelations,
		featuremgmt.FlagGrafanaCorrelationsSkipLegacy,
	} {
		t.Run(flag, func(t *testing.T) {
			ctx := newFlaggedCorrelationEnv(t, flag)
			admin := ctx.createUser(user.CreateUserCommand{
				DefaultOrgRole: string(org.RoleAdmin),
				Password:       user.Password("placeholder"),
				Login:          "corr-admin",
			})
			orgID := admin.User.OrgID

			writable := ctx.createDs(&datasources.AddDataSourceCommand{
				Name:  "writable",
				UID:   "writable-ds",
				Type:  "loki",
				OrgID: orgID,
			})
			protected := ctx.createDs(&datasources.AddDataSourceCommand{
				Name:  "protected",
				UID:   "protected-ds",
				Type:  "loki",
				OrgID: orgID,
			})

			caller := ctx.createScopedDatasourceWriter(writable.UID)

			t.Run("refuses delete of another datasource correlation", func(t *testing.T) {
				protectedCorrelation := ctx.createQueryCorrelation(protected.UID, writable.UID, orgID, "protected-link", "kept", false)
				res := ctx.Delete(DeleteParams{
					url:  correlationURL(writable.UID, protectedCorrelation.UID),
					user: caller,
				})
				body := readBody(t, res)
				stored, found := ctx.findCorrelation(t, orgID, protectedCorrelation.UID, protected.UID)
				require.True(t, found, "correlation was removed; delete response %d %s", res.StatusCode, body)
				require.Equal(t, "protected-link", stored.Label)
				require.Equal(t, "kept", stored.Description)
				require.Equal(t, protected.UID, stored.SourceUID)
				require.GreaterOrEqual(t, res.StatusCode, 400, "delete response: %s", body)
			})

			t.Run("refuses delete addressed at the real source", func(t *testing.T) {
				protectedCorrelation := ctx.createQueryCorrelation(protected.UID, writable.UID, orgID, "direct-link", "kept", false)
				res := ctx.Delete(DeleteParams{
					url:  correlationURL(protected.UID, protectedCorrelation.UID),
					user: caller,
				})
				body := readBody(t, res)
				_, found := ctx.findCorrelation(t, orgID, protectedCorrelation.UID, protected.UID)
				require.True(t, found, "correlation was removed; delete response %d %s", res.StatusCode, body)
				require.GreaterOrEqual(t, res.StatusCode, 400, "delete response: %s", body)
			})

			t.Run("refuses update of another datasource correlation", func(t *testing.T) {
				protectedCorrelation := ctx.createQueryCorrelation(protected.UID, writable.UID, orgID, "update-link", "kept", false)
				res := ctx.Patch(PatchParams{
					url:  correlationURL(writable.UID, protectedCorrelation.UID),
					body: `{"label":"tampered","description":"tampered"}`,
					user: caller,
				})
				body := readBody(t, res)
				stored, found := ctx.findCorrelation(t, orgID, protectedCorrelation.UID, protected.UID)
				require.True(t, found, "correlation was removed; update response %d %s", res.StatusCode, body)
				require.Equal(t, "update-link", stored.Label)
				require.Equal(t, "kept", stored.Description)
				require.Equal(t, protected.UID, stored.SourceUID)
			})

			t.Run("keeps a provisioned correlation", func(t *testing.T) {
				provisioned := ctx.createQueryCorrelation(protected.UID, writable.UID, orgID, "provisioned-link", "kept", true)
				res := ctx.Delete(DeleteParams{
					url:  correlationURL(writable.UID, provisioned.UID),
					user: caller,
				})
				body := readBody(t, res)
				stored, found := ctx.findCorrelation(t, orgID, provisioned.UID, protected.UID)
				require.True(t, found, "provisioned correlation was removed; delete response %d %s", res.StatusCode, body)
				require.True(t, stored.Provisioned)
				require.Equal(t, "provisioned-link", stored.Label)
				require.GreaterOrEqual(t, res.StatusCode, 400, "delete response: %s", body)
			})

			t.Run("delete of an authorized correlation stays in that organization", func(t *testing.T) {
				own := ctx.createQueryCorrelation(writable.UID, protected.UID, orgID, "own-link", "kept", false)
				otherOrgID := ctx.createOrg("other-org")
				ctx.insertCorrelation(t, correlations.Correlation{
					UID:         own.UID,
					SourceUID:   own.SourceUID,
					OrgID:       otherOrgID,
					Label:       "other-org-link",
					Description: "kept",
					Type:        correlations.CorrelationType("query"),
					Config: correlations.CorrelationConfig{
						Field:  "trace",
						Target: map[string]any{},
					},
				})

				res := ctx.Delete(DeleteParams{
					url:  correlationURL(writable.UID, own.UID),
					user: caller,
				})
				body := readBody(t, res)
				require.Less(t, res.StatusCode, 300, "authorized delete response: %s", body)
				require.GreaterOrEqual(t, res.StatusCode, 200, "authorized delete response: %s", body)
				_, found := ctx.findCorrelation(t, orgID, own.UID, writable.UID)
				require.False(t, found, "authorized correlation was not deleted")

				other, otherFound := ctx.findCorrelation(t, otherOrgID, own.UID, writable.UID)
				require.True(t, otherFound, "correlation in another organization was removed")
				require.Equal(t, "other-org-link", other.Label)
				require.Equal(t, otherOrgID, other.OrgID)
			})
		})
	}
}

func (c TestContext) createQueryCorrelation(sourceUID, targetUID string, orgID int64, label, description string, provisioned bool) correlations.Correlation {
	c.t.Helper()
	return c.createCorrelation(correlations.CreateCorrelationCommand{
		SourceUID:   sourceUID,
		TargetUID:   &targetUID,
		OrgId:       orgID,
		Label:       label,
		Description: description,
		Provisioned: provisioned,
		Type:        correlations.CorrelationType("query"),
		Config: correlations.CorrelationConfig{
			Field:  "message",
			Target: map[string]any{},
		},
	})
}

func newFlaggedCorrelationEnv(t *testing.T, flag string) TestContext {
	t.Helper()
	dir, path := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{
		DisableAnonymous:     true,
		EnableFeatureToggles: []string{flag},
		UnifiedStorageConfig: map[string]setting.UnifiedStorageConfig{
			"correlation.correlations.grafana.app": {
				DualWriterMode: grafanarest.Mode0,
			},
		},
	})
	_, env := testinfra.StartGrafanaEnv(t, dir, path)
	return TestContext{env: *env, t: t}
}

func (c TestContext) createScopedDatasourceWriter(datasourceUID string) User {
	c.t.Helper()
	const login = "scoped-writer"
	const password = "placeholder"
	userID := tests.CreateUser(c.t, c.env.SQLStore, c.env.Cfg, user.CreateUserCommand{
		DefaultOrgRole: string(org.RoleNone),
		Password:       user.Password(password),
		Login:          login,
		OrgID:          1,
	})

	permissionsStore := resourcepermissions.NewStore(c.env.Cfg, c.env.SQLStore, featuremgmt.WithFeatures())
	_, err := permissionsStore.SetUserResourcePermission(context.Background(), 1, accesscontrol.User{ID: userID}, resourcepermissions.SetResourcePermissionCommand{
		Actions:           []string{datasources.ActionWrite},
		Resource:          "datasources",
		ResourceAttribute: "uid",
		ResourceID:        datasourceUID,
	}, nil)
	require.NoError(c.t, err)

	cacheURL := fmt.Sprintf("http://%s:%s@%s/api/access-control/user/permissions?reloadcache=true",
		login, password, c.env.Server.HTTPServer.Listener.Addr())
	cacheResp, err := http.Get(cacheURL) // nolint:gosec
	require.NoError(c.t, err)
	require.NoError(c.t, cacheResp.Body.Close())

	return User{
		User:     user.User{ID: userID, Login: login, OrgID: 1},
		password: user.Password(password),
	}
}

func (c TestContext) findCorrelation(t *testing.T, orgID int64, uid, sourceUID string) (correlations.Correlation, bool) {
	t.Helper()
	var stored correlations.Correlation
	var found bool
	err := c.env.SQLStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		found, err = sess.Omit("source_type", "target_type").
			Where("org_id = ? AND uid = ? AND source_uid = ?", orgID, uid, sourceUID).
			Get(&stored)
		return err
	})
	require.NoError(t, err)
	return stored, found
}

func (c TestContext) insertCorrelation(t *testing.T, correlation correlations.Correlation) {
	t.Helper()
	err := c.env.SQLStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Omit("source_type", "target_type").Insert(&correlation)
		return err
	})
	require.NoError(t, err)
}

func correlationURL(sourceUID, correlationUID string) string {
	return fmt.Sprintf("/api/datasources/uid/%s/correlations/%s", sourceUID, correlationUID)
}

func readBody(t *testing.T, res *http.Response) string {
	t.Helper()
	defer func() {
		require.NoError(t, res.Body.Close())
	}()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return strings.TrimSpace(string(body))
}

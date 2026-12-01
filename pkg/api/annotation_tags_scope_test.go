package api

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// TestGetAnnotationTagsExcludesAnnotationsTheCallerCannotRead covers the legacy
// GET /api/annotations/tags route. It authorizes annotations:read with no
// scope, then counts every tag in the organization. A Viewer, who holds
// annotations:read only for organization annotations, must not learn tag names
// or counts from a dashboard that caller cannot read.
func TestGetAnnotationTagsExcludesAnnotationsTheCallerCannotRead(t *testing.T) {
	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 4096
	xormStore := annotationsimpl.NewXormStore(cfg, log.New("annotation.test"), sqlStore, tagimpl.ProvideService(sqlStore), prometheus.NewRegistry())
	repo := annotationsimpl.NewRepositoryImpl(nil, featuremgmt.WithFeatures(), xormStore, xormStore)

	const (
		orgOnlyTag     = "org-only-tag"
		visibleOnlyTag = "visible-dash-tag"
		privateOnlyTag = "private-dash-tag"
		sharedTag      = "shared-tag"
		visibleDash    = "visible-dash"
		privateDash    = "private-dash"
	)
	save := func(dashboardUID string, tags ...string) {
		t.Helper()
		item := &annotations.Item{
			OrgID: 1,
			Text:  "annotation",
			Epoch: time.Now().UnixMilli(),
			Tags:  tags,
		}
		if dashboardUID != "" {
			item.DashboardUID = dashboardUID
		}
		require.NoError(t, repo.Save(t.Context(), item))
	}
	save("", orgOnlyTag, sharedTag)
	save(visibleDash, visibleOnlyTag, sharedTag)
	save(privateDash, privateOnlyTag, sharedTag)
	save(privateDash, privateOnlyTag)

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.annotationsRepo = repo
		hs.Features = featuremgmt.WithFeatures()
		hs.AccessControl = acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	})

	orgScope := accesscontrol.ScopeAnnotationsTypeOrganization
	visibleScope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(visibleDash)
	privateScope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(privateDash)
	generalFolder := folder.ScopeFoldersProvider.GetResourceScopeUID(accesscontrol.GeneralFolderUID)

	viewer := []accesscontrol.Permission{
		{Action: accesscontrol.ActionAnnotationsRead, Scope: orgScope},
		{Action: folder.ActionFoldersRead, Scope: generalFolder},
	}
	visibleReader := append(append([]accesscontrol.Permission{}, viewer...), accesscontrol.Permission{
		Action: accesscontrol.ActionAnnotationsRead, Scope: visibleScope,
	})
	privateReader := []accesscontrol.Permission{{
		Action: accesscontrol.ActionAnnotationsRead, Scope: privateScope,
	}}

	assertLegacyTags(t, server, viewer, "/api/annotations/tags?limit=100", map[string]int64{
		orgOnlyTag: 1,
		sharedTag:  1,
	})
	assertLegacyTags(t, server, visibleReader, "/api/annotations/tags?limit=100", map[string]int64{
		orgOnlyTag:     1,
		visibleOnlyTag: 1,
		sharedTag:      2,
	})
	assertLegacyTags(t, server, privateReader, "/api/annotations/tags?limit=100", map[string]int64{
		privateOnlyTag: 2,
		sharedTag:      1,
	})
	assertLegacyTags(t, server, viewer, "/api/annotations/tags?limit=100&tag=private-dash", map[string]int64{})
	assertLegacyTags(t, server, visibleReader, "/api/annotations/tags?limit=100&tag="+visibleOnlyTag, map[string]int64{
		visibleOnlyTag: 1,
	})

	req := webtest.RequestWithSignedInUser(server.NewRequest(http.MethodGet, "/api/annotations/tags?limit=100", nil), authedUserWithPermissions(1, 1, nil))
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	assert.Equal(t, http.StatusForbidden, res.StatusCode)
	assert.NotContains(t, string(body), privateOnlyTag)
}

func assertLegacyTags(t *testing.T, server *webtest.Server, permissions []accesscontrol.Permission, path string, want map[string]int64) {
	t.Helper()
	req := webtest.RequestWithSignedInUser(server.NewRequest(http.MethodGet, path, nil), authedUserWithPermissions(1, 1, permissions))
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	require.Equal(t, http.StatusOK, res.StatusCode, "body: %s", body)

	var parsed annotations.GetAnnotationTagsResponse
	require.NoError(t, json.Unmarshal(body, &parsed), "body: %s", body)
	got := make(map[string]int64, len(parsed.Result.Tags))
	for _, tag := range parsed.Result.Tags {
		got[tag.Tag] = tag.Count
	}
	assert.Equal(t, want, got, "path %s body %s", path, body)
}

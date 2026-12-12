package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// oversizedAnnotationBytes is a single annotation field large enough that storing
// it and returning it on a later annotation read exhausts memory for the database
// and for signed-in readers. It stays under the JSON bind ceiling so the request
// reaches annotation save. The tests do not require a particular limit, only that
// a body of this size is refused and never stored or returned.
const oversizedAnnotationBytes = 2 << 20

const annotationReadRange = "/api/annotations?from=1&to=2000000000000"

func TestAnnotationPayloadIsRejectedAndNotReturned(t *testing.T) {
	sqlStore := db.InitTestDB(t)

	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 500

	const (
		dashUID = "dash-payload"
		dashID  = int64(7)
	)
	dashSvc := &dashboards.FakeDashboardService{}
	dashSvc.On("GetDashboard", mock.Anything, mock.Anything).Return(&dashboards.Dashboard{
		ID:    dashID,
		UID:   dashUID,
		OrgID: 1,
	}, nil)
	dashSvc.On("SearchDashboards", mock.Anything, mock.Anything).Return(model.HitList{
		{ID: dashID, UID: dashUID},
	}, nil)

	repo := annotationsimpl.ProvideService(
		sqlStore,
		cfg,
		featuremgmt.WithFeatures(),
		tagimpl.ProvideService(sqlStore),
		tracing.InitializeTracerForTest(),
		nil,
		dashSvc,
		prometheus.NewRegistry(),
	)

	folderSvc := &foldertest.FakeService{}
	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	ac.RegisterScopeAttributeResolver(AnnotationTypeScopeResolver(repo, featuremgmt.WithFeatures(), dashSvc, folderSvc))
	ac.RegisterScopeAttributeResolver(dashboards.NewDashboardUIDScopeResolver(dashSvc, folderSvc))

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.annotationsRepo = repo
		hs.DashboardService = dashSvc
		hs.folderService = folderSvc
		hs.Features = featuremgmt.WithFeatures()
		hs.AccessControl = ac
	})

	dashScope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(dashUID)
	editor := authedUserWithPermissions(1, 1, []accesscontrol.Permission{
		{Action: accesscontrol.ActionAnnotationsCreate, Scope: accesscontrol.ScopeAnnotationsTypeOrganization},
		{Action: accesscontrol.ActionAnnotationsCreate, Scope: dashScope},
		{Action: accesscontrol.ActionAnnotationsWrite, Scope: accesscontrol.ScopeAnnotationsTypeOrganization},
		{Action: accesscontrol.ActionAnnotationsWrite, Scope: dashScope},
		{Action: accesscontrol.ActionAnnotationsRead, Scope: accesscontrol.ScopeAnnotationsTypeOrganization},
		{Action: accesscontrol.ActionAnnotationsRead, Scope: dashScope},
	})
	// A second signed-in user who can read annotations, including organization
	// annotations and the dashboard the editor annotates, but cannot create them.
	viewer := authedUserWithPermissions(2, 1, []accesscontrol.Permission{
		{Action: accesscontrol.ActionAnnotationsRead, Scope: accesscontrol.ScopeAnnotationsTypeOrganization},
		{Action: accesscontrol.ActionAnnotationsRead, Scope: dashScope},
	})

	t.Run("ordinary annotation is stored and returned to another user", func(t *testing.T) {
		res := sendJSON(t, server, editor, http.MethodPost, "/api/annotations", map[string]any{
			"text": "deployment finished",
			"time": int64(1_700_000_000_000),
			"tags": []string{"release"},
		})
		require.Equal(t, http.StatusOK, res.StatusCode)
		require.NoError(t, res.Body.Close())

		body := readAnnotationList(t, server, viewer, annotationReadRange)
		require.Contains(t, body, "deployment finished")
	})

	t.Run("organization annotation text", func(t *testing.T) {
		marker := "OVERSIZED-ORG-TEXT"
		res := sendJSON(t, server, editor, http.MethodPost, "/api/annotations", map[string]any{
			"text": oversizedAnnotation(marker),
			"time": int64(1_700_000_000_000),
		})
		assertOversizedRejected(t, res, sqlStore, server, viewer, annotationReadRange, marker)
	})

	t.Run("organization annotation data", func(t *testing.T) {
		marker := "OVERSIZED-ORG-DATA"
		res := sendJSON(t, server, editor, http.MethodPost, "/api/annotations", map[string]any{
			"text": "short note",
			"time": int64(1_700_000_000_000),
			"data": map[string]any{"blob": oversizedAnnotation(marker)},
		})
		assertOversizedRejected(t, res, sqlStore, server, viewer, annotationReadRange, marker)
	})

	t.Run("dashboard annotation text returned by a dashboard query", func(t *testing.T) {
		marker := "OVERSIZED-DASH-TEXT"
		res := sendJSON(t, server, editor, http.MethodPost, "/api/annotations", map[string]any{
			"dashboardUID": dashUID,
			"panelId":      int64(1),
			"text":         oversizedAnnotation(marker),
			"time":         int64(1_700_000_000_000),
		})
		assertOversizedRejected(t, res, sqlStore, server, viewer, annotationReadRange+"&dashboardUID="+dashUID, marker)
	})

	t.Run("dashboard annotation data", func(t *testing.T) {
		marker := "OVERSIZED-DASH-DATA"
		res := sendJSON(t, server, editor, http.MethodPost, "/api/annotations", map[string]any{
			"dashboardUID": dashUID,
			"text":         "short note",
			"time":         int64(1_700_000_000_000),
			"data":         map[string]any{"blob": oversizedAnnotation(marker)},
		})
		assertOversizedRejected(t, res, sqlStore, server, viewer, annotationReadRange+"&dashboardUID="+dashUID, marker)
	})

	t.Run("graphite annotation", func(t *testing.T) {
		marker := "OVERSIZED-GRAPHITE"
		res := sendJSON(t, server, editor, http.MethodPost, "/api/annotations/graphite", map[string]any{
			"what": "deploy",
			"data": oversizedAnnotation(marker),
			"tags": []string{"release"},
			"when": int64(1_700_000_000),
		})
		assertOversizedRejected(t, res, sqlStore, server, viewer, annotationReadRange, marker)
	})

	orgID := createSmallAnnotation(t, server, editor, map[string]any{
		"text": "org note",
		"time": int64(1_700_000_000_000),
	})

	t.Run("update text", func(t *testing.T) {
		marker := "OVERSIZED-UPDATE-TEXT"
		res := sendJSON(t, server, editor, http.MethodPut, "/api/annotations/"+orgID, map[string]any{
			"text": oversizedAnnotation(marker),
			"time": int64(1_700_000_000_000),
		})
		assertOversizedRejected(t, res, sqlStore, server, viewer, annotationReadRange, marker)
		body := readAnnotationList(t, server, viewer, annotationReadRange)
		require.Contains(t, body, "org note")
	})

	t.Run("update data", func(t *testing.T) {
		marker := "OVERSIZED-UPDATE-DATA"
		res := sendJSON(t, server, editor, http.MethodPut, "/api/annotations/"+orgID, map[string]any{
			"text": "org note",
			"time": int64(1_700_000_000_000),
			"data": map[string]any{"blob": oversizedAnnotation(marker)},
		})
		assertOversizedRejected(t, res, sqlStore, server, viewer, annotationReadRange, marker)
	})

	t.Run("patch text", func(t *testing.T) {
		marker := "OVERSIZED-PATCH-TEXT"
		res := sendJSON(t, server, editor, http.MethodPatch, "/api/annotations/"+orgID, map[string]any{
			"text": oversizedAnnotation(marker),
		})
		assertOversizedRejected(t, res, sqlStore, server, viewer, annotationReadRange, marker)
		body := readAnnotationList(t, server, viewer, annotationReadRange)
		require.Contains(t, body, "org note")
	})

	t.Run("patch data", func(t *testing.T) {
		marker := "OVERSIZED-PATCH-DATA"
		res := sendJSON(t, server, editor, http.MethodPatch, "/api/annotations/"+orgID, map[string]any{
			"data": map[string]any{"blob": oversizedAnnotation(marker)},
		})
		assertOversizedRejected(t, res, sqlStore, server, viewer, annotationReadRange, marker)
	})
}

func oversizedAnnotation(marker string) string {
	return marker + strings.Repeat("x", oversizedAnnotationBytes)
}

func sendJSON(t *testing.T, server *webtest.Server, usr *user.SignedInUser, method, path string, body any) *http.Response {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req := webtest.RequestWithSignedInUser(server.NewRequest(method, path, bytes.NewReader(payload)), usr)
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	return res
}

func assertOversizedRejected(t *testing.T, res *http.Response, sqlStore db.DB, server *webtest.Server, viewer *user.SignedInUser, path, marker string) {
	t.Helper()
	status := res.StatusCode
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()

	body := readAnnotationList(t, server, viewer, path)
	returned := strings.Contains(body, marker)
	stored := annotationRowsContain(t, sqlStore, marker)
	if status >= 400 && status < 500 && !returned && !stored {
		return
	}
	t.Fatalf("oversized annotation was not refused: status=%d returned_to_reader=%v stored=%v", status, returned, stored)
}

func readAnnotationList(t *testing.T, server *webtest.Server, usr *user.SignedInUser, path string) string {
	t.Helper()
	req := webtest.RequestWithSignedInUser(server.NewRequest(http.MethodGet, path, nil), usr)
	res, err := server.Send(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode, "annotation read failed: %s", truncateForLog(body))
	return string(body)
}

func annotationRowsContain(t *testing.T, sqlStore db.DB, marker string) bool {
	t.Helper()
	type row struct {
		Text string `xorm:"text"`
		Data []byte `xorm:"data"`
	}
	var rows []row
	err := sqlStore.WithDbSession(t.Context(), func(sess *db.Session) error {
		return sess.SQL("SELECT text, data FROM annotation").Find(&rows)
	})
	require.NoError(t, err)
	needle := []byte(marker)
	for _, row := range rows {
		if strings.Contains(row.Text, marker) || bytes.Contains(row.Data, needle) {
			return true
		}
	}
	return false
}

func createSmallAnnotation(t *testing.T, server *webtest.Server, editor *user.SignedInUser, body map[string]any) string {
	t.Helper()
	res := sendJSON(t, server, editor, http.MethodPost, "/api/annotations", body)
	defer func() { _ = res.Body.Close() }()
	payload, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode, "creating a small annotation failed: %s", truncateForLog(payload))

	var created struct {
		ID any `json:"id"`
	}
	require.NoError(t, json.Unmarshal(payload, &created))
	switch id := created.ID.(type) {
	case float64:
		return strings.TrimRight(strings.TrimRight(jsonNumber(id), "0"), ".")
	default:
		b, err := json.Marshal(created.ID)
		require.NoError(t, err)
		return strings.Trim(string(b), `"`)
	}
}

func jsonNumber(id float64) string {
	b, _ := json.Marshal(id)
	return string(b)
}

func truncateForLog(b []byte) string {
	if len(b) > 300 {
		return string(b[:300])
	}
	return string(b)
}

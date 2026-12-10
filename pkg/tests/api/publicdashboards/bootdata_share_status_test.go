package publicdashboards

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/tests"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util"
)

// Placeholders configured on the direct-access datasource. Boot data and the
// public dashboard page must not contain them once sharing is no longer allowed.
const (
	directAccessUser       = "placeholder-basic-user"
	directAccessSecret     = "placeholder-basic-auth-secret"
	directAccessURLHost    = "datasource.example.test"
	directAccessJSONMarker = "datasource-json-marker"
)

type publishedShare struct {
	accessToken  string
	dashboardUID string
	publicUID    string
	dsName       string
}

// TestIntegrationPublicDashboardBootDataShareGate checks that an anonymous
// caller who still has a public-dashboard access token cannot read datasource
// settings, including a decrypted direct-access basic-auth secret, after an
// administrator disables the share or switches it to email while email sharing
// is off. The public view and query APIs already reject those tokens. The
// boot-data route and the public dashboard page must apply the same gate.
//
// These assertions fail while that gate is missing.
func TestIntegrationPublicDashboardBootDataShareGate(t *testing.T) {
	dir, path := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{
		AppModeProduction: false,
		// Match the shipped default: anonymous access is off, and public
		// dashboards stay enabled. Email sharing is not turned on.
		DisableAnonymous: true,
	})

	grafanaListedAddr, env := testinfra.StartGrafanaEnv(t, dir, path)
	adminUsername := fmt.Sprintf("testadmin-%d", time.Now().UnixNano())
	tests.CreateUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
		DefaultOrgRole: string(org.RoleAdmin),
		Login:          adminUsername,
		Password:       "admin",
		IsAdmin:        true,
	})
	adminClient := createHTTPClient(grafanaListedAddr, adminUsername, "admin")
	anonymous := createUnauthenticatedClient(grafanaListedAddr)

	t.Run("disabled share", func(t *testing.T) {
		share := publishDirectAccessDashboard(t, adminClient, "disabled-share-dashboard")
		assertShareStillServesDirectAccess(t, anonymous, share)

		updatePublicShare(t, adminClient, share, map[string]any{
			"isEnabled":            false,
			"annotationsEnabled":   false,
			"timeSelectionEnabled": false,
			"share":                "public",
		})

		assertViewAndQueryReject(t, anonymous, share.accessToken)
		assertBootDataAndPageOmitDirectAccess(t, anonymous, share)
	})

	t.Run("email share while email sharing is off", func(t *testing.T) {
		share := publishDirectAccessDashboard(t, adminClient, "email-share-dashboard")
		assertShareStillServesDirectAccess(t, anonymous, share)

		updatePublicShare(t, adminClient, share, map[string]any{
			"isEnabled":            true,
			"annotationsEnabled":   false,
			"timeSelectionEnabled": false,
			"share":                "email",
		})

		assertViewAndQueryReject(t, anonymous, share.accessToken)
		assertBootDataAndPageOmitDirectAccess(t, anonymous, share)
	})
}

func publishDirectAccessDashboard(t *testing.T, admin *httpClient, title string) publishedShare {
	t.Helper()

	dsUID := fmt.Sprintf("ds%s", util.GenerateShortUID())
	dsName := "revoked-share-direct-" + title
	dsBody, err := json.Marshal(map[string]any{
		"name":          dsName,
		"type":          datasources.DS_TESTDATA,
		"uid":           dsUID,
		"access":        string(datasources.DS_ACCESS_DIRECT),
		"url":           "http://" + directAccessURLHost + ":9090",
		"basicAuth":     true,
		"basicAuthUser": directAccessUser,
		"jsonData": map[string]any{
			"publicDashProbe": directAccessJSONMarker,
		},
		"secureJsonData": map[string]string{
			"basicAuthPassword": directAccessSecret,
		},
	})
	require.NoError(t, err)

	var createdDS map[string]any
	dsResp := doRequest(t, admin, http.MethodPost, "/api/datasources", dsBody, &createdDS)
	require.Equal(t, http.StatusOK, dsResp.StatusCode, "creating the direct-access datasource failed")

	dashBody, err := json.Marshal(map[string]any{
		"dashboard": map[string]any{
			"title": title,
			"panels": []map[string]any{
				{
					"id":    1,
					"type":  "stat",
					"title": "Probe",
					"datasource": map[string]any{
						"type": datasources.DS_TESTDATA,
						"uid":  dsUID,
					},
					"targets": []map[string]any{
						{
							"refId": "A",
							"datasource": map[string]any{
								"type": datasources.DS_TESTDATA,
								"uid":  dsUID,
							},
						},
					},
				},
			},
		},
		"overwrite": false,
	})
	require.NoError(t, err)

	var createdDash map[string]any
	dashResp := doRequest(t, admin, http.MethodPost, "/api/dashboards/db", dashBody, &createdDash)
	require.Equal(t, http.StatusOK, dashResp.StatusCode, "creating the dashboard failed")
	dashboardUID, _ := createdDash["uid"].(string)
	require.NotEmpty(t, dashboardUID)

	pdBody, err := json.Marshal(map[string]any{
		"isEnabled":            true,
		"annotationsEnabled":   false,
		"timeSelectionEnabled": false,
		"share":                "public",
	})
	require.NoError(t, err)

	var createdPD map[string]any
	pdResp := doRequest(t, admin, http.MethodPost, "/api/dashboards/uid/"+dashboardUID+"/public-dashboards", pdBody, &createdPD)
	require.Equal(t, http.StatusOK, pdResp.StatusCode, "creating the public dashboard failed")
	require.Equal(t, true, createdPD["isEnabled"])
	accessToken, _ := createdPD["accessToken"].(string)
	require.NotEmpty(t, accessToken)
	publicUID, _ := createdPD["uid"].(string)
	require.NotEmpty(t, publicUID)

	return publishedShare{
		accessToken:  accessToken,
		dashboardUID: dashboardUID,
		publicUID:    publicUID,
		dsName:       dsName,
	}
}

func updatePublicShare(t *testing.T, admin *httpClient, share publishedShare, payload map[string]any) {
	t.Helper()
	body, err := json.Marshal(payload)
	require.NoError(t, err)
	var updated map[string]any
	resp := doRequest(t, admin, http.MethodPatch, "/api/dashboards/uid/"+share.dashboardUID+"/public-dashboards/"+share.publicUID, body, &updated)
	require.Equal(t, http.StatusOK, resp.StatusCode, "updating the public dashboard failed")
	require.Equal(t, payload["isEnabled"], updated["isEnabled"])
	require.Equal(t, payload["share"], updated["share"])
}

func assertShareStillServesDirectAccess(t *testing.T, anonymous *httpClient, share publishedShare) {
	t.Helper()

	viewResp := doRequest(t, anonymous, http.MethodGet, "/api/public/dashboards/"+share.accessToken, nil, nil)
	require.Equal(t, http.StatusOK, viewResp.StatusCode, "enabled public view should succeed before the share is revoked, got %d", viewResp.StatusCode)

	boot := doRequest(t, anonymous, http.MethodGet, "/bootdata/"+share.accessToken, nil, nil)
	require.Equal(t, http.StatusOK, boot.StatusCode, "enabled boot data should succeed before the share is revoked, got %d", boot.StatusCode)
	require.Contains(t, disclosureKinds(boot.Body, share), "basic-auth",
		"enabled boot data did not include the decrypted direct-access basic-auth secret; the revocation assertions would not exercise that disclosure path")

	page := doRequest(t, anonymous, http.MethodGet, "/public-dashboards/"+share.accessToken, nil, nil)
	require.Contains(t, disclosureKinds(page.Body, share), "basic-auth",
		"enabled public dashboard page did not include the decrypted direct-access basic-auth secret (status %d)", page.StatusCode)
}

func assertViewAndQueryReject(t *testing.T, anonymous *httpClient, accessToken string) {
	t.Helper()

	viewResp := doRequest(t, anonymous, http.MethodGet, "/api/public/dashboards/"+accessToken, nil, nil)
	require.NotEqualf(t, http.StatusOK, viewResp.StatusCode, "public view API still accepted a token whose share is not allowed, status %d", viewResp.StatusCode)

	queryBody, err := json.Marshal(map[string]any{
		"intervalMs":    1000,
		"maxDataPoints": 100,
		"timeRange": map[string]any{
			"from": "now-1h",
			"to":   "now",
		},
	})
	require.NoError(t, err)
	queryResp := doRequest(t, anonymous, http.MethodPost, "/api/public/dashboards/"+accessToken+"/panels/1/query", queryBody, nil)
	require.NotEqualf(t, http.StatusOK, queryResp.StatusCode, "public query API still accepted a token whose share is not allowed, status %d", queryResp.StatusCode)
}

func assertBootDataAndPageOmitDirectAccess(t *testing.T, anonymous *httpClient, share publishedShare) {
	t.Helper()

	boot := doRequest(t, anonymous, http.MethodGet, "/bootdata/"+share.accessToken, nil, nil)
	bootKinds := disclosureKinds(boot.Body, share)
	if len(bootKinds) > 0 {
		t.Errorf("GET /bootdata returned direct-access datasource settings after the share was no longer allowed (status %d, disclosed %v)", boot.StatusCode, bootKinds)
	}

	page := doRequest(t, anonymous, http.MethodGet, "/public-dashboards/"+share.accessToken, nil, nil)
	pageKinds := disclosureKinds(page.Body, share)
	if len(pageKinds) > 0 {
		t.Errorf("GET /public-dashboards returned direct-access datasource settings after the share was no longer allowed (status %d, disclosed %v)", page.StatusCode, pageKinds)
	}
}

// disclosureKinds reports which direct-access fields are present. It never
// returns the field values.
func disclosureKinds(body []byte, share publishedShare) []string {
	secretHeader := util.GetBasicAuthHeader(directAccessUser, directAccessSecret)
	checks := []struct {
		kind   string
		marker []byte
	}{
		{kind: "name", marker: []byte(share.dsName)},
		{kind: "url", marker: []byte(directAccessURLHost)},
		{kind: "jsonData", marker: []byte(directAccessJSONMarker)},
		{kind: "basic-auth", marker: []byte(secretHeader)},
		{kind: "secret", marker: []byte(directAccessSecret)},
	}
	var kinds []string
	for _, check := range checks {
		if bytes.Contains(body, check.marker) {
			kinds = append(kinds, check.kind)
		}
	}
	return kinds
}

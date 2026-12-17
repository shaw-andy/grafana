package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
)

func TestGetDashboardSnapshotOmitsSessionDataLinks(t *testing.T) {
	const stored = `{
		"title": "shared",
		"uid": "dash-1",
		"panels": [
			{
				"id": 1,
				"type": "stat",
				"title": "Top",
				"links": [],
				"fieldConfig": {
					"defaults": {"links": [{"title": "Details", "url": "/logout"}]},
					"overrides": [{
						"matcher": {"id": "byName", "options": "Value"},
						"properties": [{"id": "links", "value": [{"title": "Switch organization", "url": "/profile/switch-org/2"}]}]
					}]
				}
			},
			{
				"id": 3,
				"type": "row",
				"title": "Collapsed",
				"collapsed": true,
				"panels": [{
					"id": 4,
					"type": "stat",
					"title": "Inside collapsed row",
					"links": [{"title": "Header", "url": "/logout"}],
					"fieldConfig": {
						"defaults": {"links": [{"title": "Details", "url": "/logout"}]},
						"overrides": []
					}
				}]
			}
		],
		"elements": {
			"panel-1": {
				"kind": "Panel",
				"spec": {
					"id": 1,
					"title": "Top",
					"links": [{"title": "Header", "url": "/logout"}],
					"vizConfig": {
						"kind": "VizConfig",
						"group": "stat",
						"version": "",
						"spec": {
							"options": {},
							"fieldConfig": {
								"defaults": {"links": [{"title": "Details", "url": "/logout"}]},
								"overrides": [{
									"matcher": {"id": "byName", "options": "Value"},
									"properties": [{"id": "links", "value": [{"title": "Switch organization", "url": "/profile/switch-org/2"}]}]
								}]
							}
						}
					}
				}
			}
		}
	}`

	anonymousUserScenario(t, "anonymous snapshot read must not offer a session data link", "GET",
		"/api/snapshots/public-key", "/api/snapshots/:key", func(sc *scenarioContext) {
			dashboard, err := simplejson.NewJson([]byte(stored))
			require.NoError(sc.t, err)

			svc := dashboardsnapshots.NewMockService(t)
			svc.On("GetDashboardSnapshot", mock.Anything, mock.AnythingOfType("*dashboardsnapshots.GetDashboardSnapshotQuery")).
				Return(&dashboardsnapshots.DashboardSnapshot{
					Key:       "public-key",
					DeleteKey: "delete-key",
					Dashboard: dashboard,
					Expires:   time.Now().Add(time.Hour),
				}, nil)

			hs := buildHttpServer(svc, true)
			sc.handlerFunc = hs.GetDashboardSnapshot
			sc.fakeReqWithParams("GET", sc.url, map[string]string{"key": "public-key"}).exec()

			require.Equal(sc.t, http.StatusOK, sc.resp.Code)

			var body any
			require.NoError(sc.t, json.Unmarshal(sc.resp.Body.Bytes(), &body))
			require.Empty(sc.t, sessionLinkURLs(body))
		})
}

func sessionLinkURLs(body any) []string {
	var urls []string
	collectLinkURLs(body, &urls)
	var session []string
	for _, raw := range urls {
		if isSessionActionURL(raw) {
			session = append(session, raw)
		}
	}
	return session
}

func collectLinkURLs(value any, urls *[]string) {
	switch node := value.(type) {
	case map[string]any:
		if links, ok := node["links"].([]any); ok {
			for _, item := range links {
				if link, ok := item.(map[string]any); ok {
					if raw, ok := link["url"].(string); ok {
						*urls = append(*urls, raw)
					}
				}
			}
		}
		if id, _ := node["id"].(string); id == "links" {
			if values, ok := node["value"].([]any); ok {
				for _, item := range values {
					if link, ok := item.(map[string]any); ok {
						if raw, ok := link["url"].(string); ok {
							*urls = append(*urls, raw)
						}
					}
				}
			}
		}
		for _, child := range node {
			collectLinkURLs(child, urls)
		}
	case []any:
		for _, child := range node {
			collectLinkURLs(child, urls)
		}
	}
}

func isSessionActionURL(raw string) bool {
	path := raw
	if strings.Contains(raw, "://") {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host != "" {
			return false
		}
		path = parsed.RequestURI()
	}
	if cut := strings.IndexAny(path, "?#"); cut >= 0 {
		path = path[:cut]
	}
	path = strings.TrimSuffix(path, "/")
	return path == "/logout" || strings.HasPrefix(path, "/profile/switch-org/")
}

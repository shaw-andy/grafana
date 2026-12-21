package testdatasource

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend/log"
	"github.com/stretchr/testify/require"
)

func TestJSONHandlerDoesNotEchoHeaderValues(t *testing.T) {
	handler := createJSONHandler(log.New())

	req := httptest.NewRequest(http.MethodPost, "/test/json?a=b", strings.NewReader(`{"foo":"bar"}`))
	req.Header.Set("X-Grafana-Id", "placeholder-id-token")
	req.Header.Set("Authorization", "Bearer placeholder-access-token")
	req.Header.Set("X-Id-Token", "placeholder-oauth-id-token")
	req.Header.Set("Cookie", "placeholder=cookie-value")
	req.Header.Set("X-Custom-Header", "custom-value")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	body := rec.Body.String()
	for _, value := range []string{"placeholder-id-token", "placeholder-access-token", "placeholder-oauth-id-token", "cookie-value", "custom-value"} {
		require.NotContains(t, body, value)
	}

	var resp struct {
		Message string `json:"message"`
		Request struct {
			Method  string         `json:"method"`
			Headers []string       `json:"headers"`
			Body    map[string]any `json:"body"`
		} `json:"request"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Equal(t, "Hello world from test datasource!", resp.Message)
	require.Equal(t, http.MethodPost, resp.Request.Method)
	require.Equal(t, "bar", resp.Request.Body["foo"])
	require.Equal(t, []string{"Authorization", "Cookie", "X-Custom-Header", "X-Grafana-Id", "X-Id-Token"}, resp.Request.Headers)
}

package appplugin

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/endpoints/request"

	apppluginV0 "github.com/grafana/grafana/pkg/apis/appplugin/v0alpha1"
)

func TestResourceRequest(t *testing.T) {
	tests := []struct {
		name        string
		inputURL    string
		expectPath  string
		expectQuery string
		expectErr   bool
	}{
		{
			name:       "empty subpath",
			inputURL:   "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources",
			expectPath: "",
		},
		{
			name:       "trailing slash only",
			inputURL:   "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources/",
			expectPath: "",
		},
		{
			name:       "single segment subpath",
			inputURL:   "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources/health",
			expectPath: "health",
		},
		{
			name:       "multi segment subpath",
			inputURL:   "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources/api/v1/items",
			expectPath: "api/v1/items",
		},
		{
			name:       "subpath contains 'resources' literal",
			inputURL:   "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources/api/resources/list",
			expectPath: "api/resources/list",
		},
		{
			name:       "subpath ends with 'resources'",
			inputURL:   "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources/resources",
			expectPath: "resources",
		},
		{
			name:       "subpath is exactly 'app/instance/resources' again",
			inputURL:   "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources/app/instance/resources/foo",
			expectPath: "app/instance/resources/foo",
		},
		{
			name:        "subpath with query string",
			inputURL:    "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources/search?q=hello&limit=10",
			expectPath:  "search",
			expectQuery: "q=hello&limit=10",
		},
		{
			name:        "empty subpath with query string",
			inputURL:    "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources?foo=bar",
			expectPath:  "",
			expectQuery: "foo=bar",
		},
		{
			name:        "subpath containing 'resources' with query string",
			inputURL:    "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources/api/resources?type=alert",
			expectPath:  "api/resources",
			expectQuery: "type=alert",
		},
		{
			name:       "multiple leading slashes after slug are trimmed",
			inputURL:   "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources///foo/bar",
			expectPath: "foo/bar",
		},
		{
			name:      "missing slug returns error",
			inputURL:  "/apis/plugin-id/v0alpha1/namespaces/default/app/instance/health",
			expectErr: true,
		},
		{
			name:      "path with 'resources' but missing 'app/instance' prefix returns error",
			inputURL:  "/apis/plugin-id/v0alpha1/namespaces/default/app/resources/foo",
			expectErr: true,
		},
		{
			name:      "empty path returns error",
			inputURL:  "/",
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tt.inputURL, nil)
			require.NoError(t, err)

			got, err := resourceRequest(req)
			if tt.expectErr {
				require.Error(t, err)
				require.Nil(t, got)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, got)
			require.Equal(t, tt.expectPath, got.URL.Path)
			require.Equal(t, tt.expectQuery, got.URL.RawQuery)

			// the original request must not be mutated
			require.Equal(t, tt.inputURL, req.URL.RequestURI())
		})
	}
}

func TestResourceRequest_PreservesMethodAndHeaders(t *testing.T) {
	req, err := http.NewRequest(
		http.MethodPost,
		"/apis/plugin-id/v0alpha1/namespaces/default/app/instance/resources/api/resources/create",
		nil,
	)
	require.NoError(t, err)
	req.Header.Set("X-Test-Header", "value")

	got, err := resourceRequest(req)
	require.NoError(t, err)
	require.Equal(t, http.MethodPost, got.Method)
	require.Equal(t, "value", got.Header.Get("X-Test-Header"))
	require.Equal(t, "api/resources/create", got.URL.Path)
}

func TestSubResourceREST_LimitsRequestBody(t *testing.T) {
	serve := func(t *testing.T, body io.Reader) (*recordingResourceClient, *recordingResponder, *httptest.ResponseRecorder) {
		t.Helper()
		client := &recordingResourceClient{}
		r := &subResourceREST{
			pluginID: "example-app",
			client:   client,
			contextProvider: func(ctx context.Context) (context.Context, backend.PluginContext, error) {
				return ctx, backend.PluginContext{PluginID: "example-app"}, nil
			},
		}
		responder := &recordingResponder{}
		handler, err := r.Connect(request.WithNamespace(context.Background(), "default"), apppluginV0.INSTANCE_NAME, nil, responder)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "/apis/example-app/v0alpha1/namespaces/default/app/instance/resources/submit", body)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return client, responder, rec
	}

	t.Run("body within the limit is passed to the plugin", func(t *testing.T) {
		client, responder, rec := serve(t, strings.NewReader("ok"))
		require.NoError(t, responder.err)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, [][]byte{[]byte("ok")}, client.bodies)
	})

	t.Run("oversized body is rejected without being buffered", func(t *testing.T) {
		body := &countingReader{remaining: maxResourceBodySize + 1<<20}
		client, responder, _ := serve(t, body)
		require.True(t, k8serrors.IsRequestEntityTooLargeError(responder.err), "got %v", responder.err)
		require.LessOrEqual(t, body.read, int64(maxResourceBodySize+1))
		require.Empty(t, client.bodies)
	})
}

type recordingResourceClient struct {
	bodies [][]byte
}

func (c *recordingResourceClient) CallResource(_ context.Context, req *backend.CallResourceRequest, sender backend.CallResourceResponseSender) error {
	c.bodies = append(c.bodies, req.Body)
	return sender.Send(&backend.CallResourceResponse{Status: http.StatusOK})
}

type recordingResponder struct {
	err error
}

func (r *recordingResponder) Object(int, runtime.Object) {}

func (r *recordingResponder) Error(err error) { r.err = err }

// countingReader produces a stream of the given length and records how much was consumed.
type countingReader struct {
	remaining int64
	read      int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > c.remaining {
		n = c.remaining
	}
	c.remaining -= n
	c.read += n
	return int(n), nil
}

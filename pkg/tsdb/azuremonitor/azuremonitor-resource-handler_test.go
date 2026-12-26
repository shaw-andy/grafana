package azuremonitor

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/grafana/grafana-plugin-sdk-go/backend/log"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/loganalytics"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/metrics"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/resourcegraph"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/utils"

	"github.com/stretchr/testify/require"
)

func Test_parseResourcePath(t *testing.T) {
	tests := []struct {
		name           string
		original       string
		expectedTarget string
		Err            require.ErrorAssertionFunc
	}{
		{
			"Path with a subscription",
			"/azuremonitor/subscriptions/44693801",
			"/subscriptions/44693801",
			require.NoError,
		},
		{
			"Malformed path",
			"/subscriptions?44693801",
			"",
			require.Error,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target, err := getTarget(tt.original)
			if target != tt.expectedTarget {
				t.Errorf("Unexpected target %s expecting %s", target, tt.expectedTarget)
			}
			tt.Err(t, err)
		})
	}
}

func Test_proxyRequest(t *testing.T) {
	tests := []struct {
		name string
	}{
		{"forwards headers and body"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Add("foo", "bar")
				_, err := w.Write([]byte("result"))
				if err != nil {
					t.Fatal(err)
				}
			}))
			req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
			if err != nil {
				t.Error(err)
			}
			rw := httptest.NewRecorder()
			proxy := httpServiceProxy{}
			res, err := proxy.Do(rw, req, srv.Client())
			if err != nil {
				t.Error(err)
			}
			if res.Header().Get("foo") != "bar" {
				t.Errorf("Unexpected headers: %v", res.Header())
			}
			result := rw.Result()
			body, err := io.ReadAll(result.Body)
			if err != nil {
				t.Error(err)
			}
			err = result.Body.Close()
			if err != nil {
				t.Error(err)
			}
			if string(body) != "result" {
				t.Errorf("Unexpected body: %v", string(body))
			}
		})
	}
}

type fakeProxy struct {
	requestedURL string
}

func (s *fakeProxy) Do(rw http.ResponseWriter, req *http.Request, cli *http.Client) (http.ResponseWriter, error) {
	s.requestedURL = req.URL.String()
	return nil, nil
}

func Test_handleResourceReq(t *testing.T) {
	proxy := &fakeProxy{}
	s := Service{
		im: &fakeInstance{
			services: map[string]types.DatasourceService{
				azureMonitor: {
					URL:        "https://management.azure.com",
					HTTPClient: &http.Client{},
					Logger:     log.DefaultLogger,
				},
			},
		},
		executors: map[string]azDatasourceExecutor{
			azureMonitor: &metrics.AzureMonitorDatasource{
				Proxy: proxy,
			},
		},
		logger: log.DefaultLogger,
	}
	rw := httptest.NewRecorder()
	req, err := http.NewRequest(http.MethodGet, "http://foo/azuremonitor/subscriptions/44693801", nil)
	if err != nil {
		t.Fatalf("Unexpected error %v", err)
	}
	s.handleResourceReq(azureMonitor)(rw, req)
	expectedURL := "https://management.azure.com/subscriptions/44693801"
	if proxy.requestedURL != expectedURL {
		t.Errorf("Unexpected result URL. Got %s, expecting %s", proxy.requestedURL, expectedURL)
	}
}

func TestResourceRequestsCapUpstreamBodySize(t *testing.T) {
	const upstreamBodySize = 2 * utils.MaxResponseBodyBytes
	proxy := &httpServiceProxy{logger: log.DefaultLogger}
	logsUsagePayload := `{"table":"Heartbeat","resource":"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws","from":"1700000000000","to":"1700003600000"}`

	cases := []struct {
		name     string
		route    string
		method   string
		path     string
		body     string
		encoding string
		fill     byte
		executor azDatasourceExecutor
	}{
		{
			name:     "azure monitor proxy",
			route:    azureMonitor,
			path:     "/azuremonitor/subscriptions/00000000-0000-0000-0000-000000000000",
			executor: &metrics.AzureMonitorDatasource{Proxy: proxy, Logger: log.DefaultLogger},
		},
		{
			name:     "resource graph proxy",
			route:    azureResourceGraph,
			path:     "/resourcegraph/providers/Microsoft.ResourceGraph/resources",
			executor: &resourcegraph.AzureResourceGraphDatasource{Proxy: proxy, Logger: log.DefaultLogger},
		},
		{
			name:     "log analytics proxy",
			route:    azureLogAnalytics,
			path:     "/loganalytics/v1/workspaces/workspace/query",
			executor: &loganalytics.AzureLogAnalyticsDatasource{Proxy: proxy, Logger: log.DefaultLogger},
		},
		{
			name:     "log analytics usage",
			route:    azureLogAnalytics,
			method:   http.MethodPost,
			path:     "/loganalytics/usage/basiclogs",
			body:     logsUsagePayload,
			fill:     ' ',
			executor: &loganalytics.AzureLogAnalyticsDatasource{Proxy: proxy, Logger: log.DefaultLogger},
		},
		{
			name:     "log analytics metadata gzip",
			route:    azureLogAnalytics,
			path:     "/loganalytics/v1/workspaces/workspace/metadata",
			encoding: "gzip",
			executor: &loganalytics.AzureLogAnalyticsDatasource{Proxy: proxy, Logger: log.DefaultLogger},
		},
		{
			name:     "log analytics metadata deflate",
			route:    azureLogAnalytics,
			path:     "/loganalytics/v1/workspaces/workspace/metadata",
			encoding: "deflate",
			executor: &loganalytics.AzureLogAnalyticsDatasource{Proxy: proxy, Logger: log.DefaultLogger},
		},
		{
			name:     "log analytics metadata brotli",
			route:    azureLogAnalytics,
			path:     "/loganalytics/v1/workspaces/workspace/metadata",
			encoding: "br",
			executor: &loganalytics.AzureLogAnalyticsDatasource{Proxy: proxy, Logger: log.DefaultLogger},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var produced *atomic.Int64
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body, n := streamBody(t, tc.encoding, tc.fill, upstreamBodySize)
				produced = n
				return newUpstreamResponse(r, tc.encoding, body, -1), nil
			})}

			rw := httptest.NewRecorder()
			newResourceTestService(tc.route, client, tc.executor).newResourceMux().ServeHTTP(rw, newResourceTestRequest(t, tc.method, tc.path, tc.body))

			require.NotNil(t, produced, "upstream was not called")
			require.Less(t, produced.Load(), upstreamBodySize)
			require.Less(t, int64(rw.Body.Len()), utils.MaxResponseBodyBytes)
		})
	}

	t.Run("declared content length over the limit is rejected before reading", func(t *testing.T) {
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := &countingBody{}
				client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					return newUpstreamResponse(r, tc.encoding, body, utils.MaxResponseBodyBytes+1), nil
				})}

				rw := httptest.NewRecorder()
				newResourceTestService(tc.route, client, tc.executor).newResourceMux().ServeHTTP(rw, newResourceTestRequest(t, tc.method, tc.path, tc.body))

				require.Zero(t, body.read.Load())
				if tc.method != http.MethodPost {
					require.Equal(t, http.StatusBadGateway, rw.Code)
				}
			})
		}
	})
}

func newResourceTestService(route string, client *http.Client, executor azDatasourceExecutor) *Service {
	return &Service{
		im: &fakeInstance{
			services: map[string]types.DatasourceService{
				route: {URL: "https://upstream.example", HTTPClient: client, Logger: log.DefaultLogger},
			},
		},
		executors: map[string]azDatasourceExecutor{route: executor},
		logger:    log.DefaultLogger,
	}
}

func newResourceTestRequest(t *testing.T, method, path, body string) *http.Request {
	t.Helper()
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequest(method, "http://grafana.example"+path, strings.NewReader(body))
	require.NoError(t, err)
	return req
}

func newUpstreamResponse(req *http.Request, encoding string, body io.ReadCloser, contentLength int64) *http.Response {
	header := make(http.Header)
	if encoding != "" {
		header.Set("Content-Encoding", encoding)
	}
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          body,
		ContentLength: contentLength,
		Request:       req,
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type countingBody struct {
	read atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	b.read.Add(int64(len(p)))
	return len(p), nil
}

func (b *countingBody) Close() error { return nil }

// streamBody streams size copies of fill, compressed with encoding, and reports
// how many uncompressed bytes have been produced. Closing the body stops the stream.
func streamBody(t *testing.T, encoding string, fill byte, size int64) (io.ReadCloser, *atomic.Int64) {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pr.Close() })
	produced := &atomic.Int64{}
	go func() {
		wc, err := newCompressor(encoding, pw)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		buf := bytes.Repeat([]byte{fill}, 32*1024)
		for produced.Load() < size {
			n := min(int64(len(buf)), size-produced.Load())
			if _, err := wc.Write(buf[:n]); err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			produced.Add(n)
		}
		_ = pw.CloseWithError(wc.Close())
	}()
	return pr, produced
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func newCompressor(encoding string, w io.Writer) (io.WriteCloser, error) {
	switch encoding {
	case "":
		return nopWriteCloser{w}, nil
	case "gzip":
		return gzip.NewWriter(w), nil
	case "deflate":
		return flate.NewWriter(w, flate.BestSpeed)
	case "br":
		return brotli.NewWriterLevel(w, brotli.BestSpeed), nil
	default:
		return nil, fmt.Errorf("unsupported encoding %s", encoding)
	}
}

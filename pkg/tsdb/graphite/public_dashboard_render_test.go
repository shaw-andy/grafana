package graphite

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
)

func TestGraphiteRenderForwardsMaxDataPointsAndIgnoresInterval(t *testing.T) {
	t.Setenv("GF_PLUGIN_RENDER_RESPONSE_MAX_BYTES", "")

	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		gotBody = body
		w.Header().Set("Content-Type", "application/json")
		_, err = w.Write([]byte(`[{"target":"apps.grafana.cpu","datapoints":[[1,1661990400]]}]`))
		require.NoError(t, err)
	}))
	t.Cleanup(server.Close)

	svc := ProvideService(httpclient.NewProvider(), noop.NewTracerProvider().Tracer("graphite-render-limit"))
	require.Equal(t, defaultRenderResponseMaxBytes, svc.caps.renderResponse())

	resp, err := svc.QueryData(context.Background(), &backend.QueryDataRequest{
		PluginContext: backend.PluginContext{
			DataSourceInstanceSettings: &backend.DataSourceInstanceSettings{URL: server.URL},
		},
		Queries: []backend.DataQuery{{
			RefID:         "A",
			MaxDataPoints: 50_000_000,
			Interval:      time.Hour,
			TimeRange: backend.TimeRange{
				From: time.Unix(1661990400, 0).UTC(),
				To:   time.Unix(1662033600, 0).UTC(),
			},
			JSON: []byte(`{"target":"apps.grafana.cpu"}`),
		}},
	})
	require.NoError(t, err)
	require.Empty(t, resp.Responses["A"].Error)

	form := string(gotBody)
	require.Contains(t, form, "maxDataPoints=50000000")
	require.NotContains(t, form, "interval=")

	// The render body is read fully into memory. A body under the cap is parsed;
	// a body over the cap is refused before it is decoded.
	under := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader([]byte(`[{"target":"apps.grafana.cpu","datapoints":[[1,1661990400]]}]`))),
	}
	series, err := svc.parseResponse(under)
	require.NoError(t, err)
	require.Len(t, series, 1)
	require.Len(t, series[0].DataPoints, 1)

	limited := &Service{logger: backend.Logger, caps: caps{renderResponseMaxBytes: 32}}
	over := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), 33))),
	}
	_, err = limited.parseResponse(over)
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeded")
}

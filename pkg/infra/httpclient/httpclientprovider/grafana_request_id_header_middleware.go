package httpclientprovider

import (
	"net/http"

	sdkhttpclient "github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/clientmiddleware"
	"github.com/grafana/grafana/pkg/setting"
)

const GrafanaRequestIDHeaderMiddlewareName = "grafana-request-id-header-middleware"

func GrafanaRequestIDHeaderMiddleware(cfg *setting.Cfg, logger log.Logger) sdkhttpclient.Middleware {
	return sdkhttpclient.NamedMiddlewareFunc(GrafanaRequestIDHeaderMiddlewareName, func(opts sdkhttpclient.Options, next http.RoundTripper) http.RoundTripper {
		return sdkhttpclient.RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			// Signed headers set earlier (by plugin code, custom headers or a previous hop of a
			// redirect) were not generated for this destination, so never pass them on.
			if !clientmiddleware.IsRequestURLInAllowList(req.URL, cfg) {
				req.Header.Del(clientmiddleware.GrafanaRequestID)
				req.Header.Del(clientmiddleware.GrafanaSignedRequestID)
				logger.Debug("Data source URL not among the allow-listed URLs", "url", req.URL.String())
				return next.RoundTrip(req)
			}

			// The client address is taken from the incoming Grafana request, not from headers
			// on the outgoing request, which may be set by data source configuration.
			var incoming *http.Request
			if reqCtx := contexthandler.FromContext(req.Context()); reqCtx != nil && reqCtx.Context != nil {
				incoming = reqCtx.Req
			}

			clientmiddleware.DeleteIPRangeACHeaders(req.Header)
			for k, v := range clientmiddleware.GetGrafanaRequestIDHeaders(incoming, cfg, logger) {
				req.Header.Set(k, v)
			}

			return next.RoundTrip(req)
		})
	})
}

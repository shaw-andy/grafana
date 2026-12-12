package api

import (
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/grafana/grafana/pkg/infra/log"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/proxyutil"
	"github.com/grafana/grafana/pkg/web"
)

// ssoTokenAllowedPaths are the GCOM paths that should receive the hg-auth token.
var ssoTokenAllowedPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/?plugins$`),
	regexp.MustCompile(`^/?plugins/[^/]+$`),
	regexp.MustCompile(`^/?plugins/[^/]+/entitlement$`),
	regexp.MustCompile(`^/?plugins/[^/]+/versions$`),
	regexp.MustCompile(`^/?plugins/[^/]+/versions/[^/]+$`),
	regexp.MustCompile(`^/?plugins/[^/]+/versions/[^/]+/logos/[^/]+$`),
	regexp.MustCompile(`^/?plugins/[^/]+/versions/[^/]+/images/.+$`),
	regexp.MustCompile(`^/?plugins/[^/]+/versions/[^/]+/insights$`),
	regexp.MustCompile(`^/?dashboards$`),
	regexp.MustCompile(`^/?dashboards/[^/]+$`),
}

func ssoTokenAllowedPath(proxyPath string) bool {
	if proxyPathHasDotSegment(proxyPath) {
		return false
	}
	for _, re := range ssoTokenAllowedPaths {
		if re.MatchString(proxyPath) {
			return true
		}
	}
	return false
}

// maxProxyPathUnescapes bounds how many layers of percent-encoding are inspected;
// paths encoded more deeply than this are treated as containing a dot segment.
const maxProxyPathUnescapes = 3

// proxyPathHasDotSegment reports whether proxyPath contains a "." or ".." segment,
// including percent-encoded and backslash-separated forms. Upstream gateways may
// resolve such segments, so a path that passes the allowlist could reach a
// different GCOM endpoint.
func proxyPathHasDotSegment(proxyPath string) bool {
	p := proxyPath
	for range maxProxyPathUnescapes {
		for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
			if seg == "." || seg == ".." {
				return true
			}
		}
		unescaped, err := url.PathUnescape(p)
		if err != nil || unescaped == p {
			return false
		}
		p = unescaped
	}
	return true
}

var grafanaComProxyTransport = &http.Transport{
	Proxy: http.ProxyFromEnvironment,
	DialContext: (&net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext,
	TLSHandshakeTimeout: 10 * time.Second,
}

func ReverseProxyGnetReq(logger log.Logger, proxyPath, version, grafanaComAPIUrl, grafanaComAPIToken string) *httputil.ReverseProxy {
	url, _ := url.Parse(grafanaComAPIUrl)

	director := func(req *http.Request) {
		req.URL.Scheme = url.Scheme
		req.URL.Host = url.Host
		req.Host = url.Host

		req.URL.Path = util.JoinURLFragments(url.Path, proxyPath)

		// clear cookie headers
		req.Header.Del("Cookie")
		req.Header.Del("Set-Cookie")
		req.Header.Del("Authorization")

		// send the current Grafana version for each request proxied to GCOM
		req.Header.Add("grafana-version", version)

		if grafanaComAPIToken != "" && req.Method == http.MethodGet && ssoTokenAllowedPath(proxyPath) {
			req.Header.Set("Authorization", "Bearer "+grafanaComAPIToken)
		}
	}

	return proxyutil.NewReverseProxy(logger, director)
}

func (hs *HTTPServer) ProxyGnetRequest(c *contextmodel.ReqContext) {
	proxyPath := web.Params(c.Req)["*"]
	if proxyPathHasDotSegment(proxyPath) {
		c.JsonApiErr(http.StatusBadRequest, "Invalid proxy path", nil)
		return
	}
	proxy := ReverseProxyGnetReq(c.Logger, proxyPath, hs.Cfg.BuildVersion, hs.Cfg.GrafanaComAPIURL, hs.Cfg.GrafanaComProxyAPIToken)
	proxy.Transport = grafanaComProxyTransport
	proxy.ServeHTTP(c.Resp, c.Req)
}

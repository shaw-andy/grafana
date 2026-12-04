package repository

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"syscall"
	"time"
)

// NewRestrictedTransport returns a clone of http.DefaultTransport that refuses to connect to
// loopback, private, link-local and unspecified addresses unless the allowlist permits them.
//
// The address is checked when the socket connects, after the host name has been resolved,
// so a name that resolved to a public address when the repository was validated cannot be
// steered onto a blocked address when the request is sent.
func NewRestrictedTransport(allowlist Allowlist) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()

	// The proxy configured in the environment is chosen by the operator, not by the
	// repository, so connections to it are not restricted.
	var proxies sync.Map
	transport.Proxy = func(req *http.Request) (*url.URL, error) {
		proxyURL, err := http.ProxyFromEnvironment(req)
		if proxyURL != nil {
			proxies.Store(proxyAddr(proxyURL), struct{}{})
		}
		return proxyURL, err
	}

	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if _, ok := proxies.Load(addr); ok {
			return dialer.DialContext(ctx, network, addr)
		}

		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if allowlist.AllowsHost(host) {
			return dialer.DialContext(ctx, network, addr)
		}

		restricted := *dialer
		restricted.Control = func(_, address string, _ syscall.RawConn) error {
			ipHost, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(ipHost)
			if ip == nil {
				return fmt.Errorf("URL host %q connects to unrecognized address %q", host, address)
			}
			return validateHostIP(host, ip, allowlist)
		}
		return restricted.DialContext(ctx, network, addr)
	}

	return transport
}

// NewRestrictedHTTPClient returns an HTTP client that uses NewRestrictedTransport.
func NewRestrictedHTTPClient(allowlist Allowlist) *http.Client {
	return &http.Client{Transport: NewRestrictedTransport(allowlist)}
}

// proxyAddr mirrors how http.Transport derives the address it dials for a proxy URL.
func proxyAddr(proxyURL *url.URL) string {
	port := proxyURL.Port()
	if port == "" {
		switch proxyURL.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(proxyURL.Hostname(), port)
}

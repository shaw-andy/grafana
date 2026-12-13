package repository

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var outboundAllowlist atomic.Pointer[Allowlist]

// SetOutboundAllowlist configures which otherwise blocked hosts and addresses
// the repository HTTP clients may connect to. It must match the allowlist used
// by repository admission.
func SetOutboundAllowlist(allowlist Allowlist) {
	outboundAllowlist.Store(&allowlist)
}

func currentOutboundAllowlist() Allowlist {
	if a := outboundAllowlist.Load(); a != nil {
		return *a
	}
	return Allowlist{}
}

// NewOutboundHTTPClient returns an HTTP client for talking to repository hosts.
//
// Admission only validates the saved URL, so the client re-applies the same
// address policy to every connection it opens: the check runs on the IP that is
// actually dialed, which covers redirects and DNS answers that change after
// admission. Redirects to a different host are refused because credential
// transports wrapped around this client would otherwise attach the repository
// token to a host that was never admitted.
func NewOutboundHTTPClient() *http.Client {
	return &http.Client{
		Transport:     NewOutboundTransport(),
		CheckRedirect: checkOutboundRedirect,
	}
}

// NewOutboundTransport returns a transport that refuses to connect to
// loopback, private, link-local and unspecified addresses unless the outbound
// allowlist permits them. Proxies configured through the environment are
// operator-controlled and remain reachable.
func NewOutboundTransport() *http.Transport {
	var proxyAddrs sync.Map
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = func(req *http.Request) (*url.URL, error) {
		proxyURL, err := http.ProxyFromEnvironment(req)
		if proxyURL != nil {
			proxyAddrs.Store(proxyDialAddr(proxyURL), struct{}{})
		}
		return proxyURL, err
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		_, isProxy := proxyAddrs.Load(address)
		return outboundDialContext(ctx, network, address, isProxy)
	}
	return transport
}

func proxyDialAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func outboundDialContext(ctx context.Context, network, address string, isProxy bool) (net.Conn, error) {
	allowlist := currentOutboundAllowlist()
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}

	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if !isProxy && !allowlist.AllowsHost(host) {
		dialer.Control = func(_, dialAddress string, _ syscall.RawConn) error {
			ipHost, _, err := net.SplitHostPort(dialAddress)
			if err != nil {
				return err
			}
			ip := net.ParseIP(ipHost)
			if ip == nil {
				return fmt.Errorf("refusing to connect to unresolved address %q", dialAddress)
			}
			return validateHostIP(host, ip, allowlist)
		}
	}
	return dialer.DialContext(ctx, network, address)
}

func checkOutboundRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL.Host != via[0].URL.Host {
		return fmt.Errorf("refusing redirect from %q to a different host %q", via[0].URL.Host, req.URL.Host)
	}
	return nil
}

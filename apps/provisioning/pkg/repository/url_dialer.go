package repository

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"syscall"
	"time"
)

// NewGuardedHTTPClient returns an HTTP client for talking to remote repositories that refuses
// to connect to loopback, private, link-local, or unspecified addresses unless the allowlist
// permits them. The check runs on the exact address each socket connects to, so a DNS answer
// that changes after admission, or a redirect to another host, cannot reach a blocked address.
func NewGuardedHTTPClient(allowlist Allowlist) *http.Client {
	return &http.Client{Transport: NewGuardedTransport(allowlist)}
}

// NewGuardedTransport returns a clone of http.DefaultTransport whose dialer enforces the same
// address rules as URLValidator.
func NewGuardedTransport(allowlist Allowlist) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = guardedDialContext(allowlist)
	return transport
}

func guardedDialContext(allowlist Allowlist) func(ctx context.Context, network, addr string) (net.Conn, error) {
	plain := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	guarded := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			return checkDialAddress(address, allowlist)
		},
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("split dial address %q: %w", addr, err)
		}
		if allowlist.AllowsHost(host) {
			return plain.DialContext(ctx, network, addr)
		}
		return guarded.DialContext(ctx, network, addr)
	}
}

func checkDialAddress(address string, allowlist Allowlist) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("split dial address %q: %w", address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("dial address %q is not an IP address", address)
	}
	if isBlockedIP(ip) && !allowlist.AllowsIP(ip) {
		return fmt.Errorf("connection to blocked IP %s refused", ip.String())
	}
	return nil
}

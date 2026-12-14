package grpctransport

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// CheckPlaintextAllowed returns an error when a secrets manager gRPC client would send
// decrypted values and access tokens without TLS to a target that may leave the host.
// Plaintext is only accepted for unix sockets, "localhost" and loopback IP literals.
func CheckPlaintextAllowed(target string, useTLS bool) error {
	if useTLS {
		return nil
	}
	if IsLoopbackTarget(target) {
		return nil
	}
	return fmt.Errorf("grpc_server_use_tls must be enabled when grpc_server_address %q is not a loopback address", target)
}

// IsLoopbackTarget reports whether a gRPC dial target can only reach the local host.
// Hostnames other than "localhost" are treated as remote, since their resolution is not known here.
func IsLoopbackTarget(target string) bool {
	endpoint := strings.TrimSpace(target)
	if endpoint == "" {
		return false
	}

	if u, err := url.Parse(endpoint); err == nil {
		switch strings.ToLower(u.Scheme) {
		case "unix", "unix-abstract":
			return true
		case "dns", "passthrough":
			if u.Opaque != "" {
				endpoint = u.Opaque
			} else {
				endpoint = strings.TrimPrefix(u.Path, "/")
			}
		default:
			if strings.Contains(endpoint, "://") {
				return false
			}
		}
	}

	host := endpoint
	if h, _, err := net.SplitHostPort(endpoint); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

package github

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrUntrustedHost is returned when a repository URL does not point at the GitHub
// server that issues credentials for it.
var ErrUntrustedHost = errors.New("repository URL host does not match the GitHub server")

// ValidateServerHost checks that repoURL is hosted on the GitHub server whose credentials
// will be sent to it: github.com when serverURL is empty (or github.com), otherwise the
// host of serverURL. Credentials minted by a GitHub App or OAuth connection must never be
// attached to a client for any other host, because the clients send them to repoURL.
func ValidateServerHost(repoURL, serverURL string) error {
	u, err := url.Parse(repoURL)
	if err != nil {
		return fmt.Errorf("%w: invalid repository URL: %w", ErrUntrustedHost, err)
	}
	if u.User != nil {
		return fmt.Errorf("%w: repository URL must not contain user information", ErrUntrustedHost)
	}
	host := strings.ToLower(u.Hostname())

	server, err := parseServerURL(serverURL)
	if err != nil {
		return err
	}

	if server == nil {
		if u.Scheme != "https" || !isGitHubDotCom(host) || effectivePort(u) != "443" {
			return fmt.Errorf("%w: repository URL must be an https://github.com URL", ErrUntrustedHost)
		}
		return nil
	}

	serverHost := strings.ToLower(server.Hostname())
	// GitHub Enterprise Cloud with data residency serves its REST API from
	// api.<tenant>.ghe.com while repositories live on <tenant>.ghe.com.
	if strings.HasSuffix(serverHost, ".ghe.com") {
		serverHost = strings.TrimPrefix(serverHost, "api.")
	}
	if !strings.EqualFold(u.Scheme, server.Scheme) || host != serverHost || effectivePort(u) != effectivePort(server) {
		return fmt.Errorf("%w: repository URL must be on %s://%s", ErrUntrustedHost, server.Scheme, server.Host)
	}
	return nil
}

// parseServerURL returns nil when serverURL designates github.com.
func parseServerURL(serverURL string) (*url.URL, error) {
	if serverURL == "" {
		return nil, nil
	}
	s, err := url.Parse(serverURL)
	if err != nil || s.Host == "" {
		return nil, fmt.Errorf("%w: invalid GitHub server URL", ErrUntrustedHost)
	}
	if isGitHubDotCom(strings.ToLower(s.Hostname())) {
		return nil, nil
	}
	return s, nil
}

func isGitHubDotCom(host string) bool {
	return host == "github.com" || host == "www.github.com"
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

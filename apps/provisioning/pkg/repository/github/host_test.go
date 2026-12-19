package github

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateServerHost(t *testing.T) {
	tests := []struct {
		name      string
		repoURL   string
		serverURL string
		allowed   bool
	}{
		{name: "github.com", repoURL: "https://github.com/owner/repo", allowed: true},
		{name: "github.com with .git suffix", repoURL: "https://github.com/owner/repo.git", allowed: true},
		{name: "www.github.com", repoURL: "https://www.github.com/owner/repo", allowed: true},
		{name: "github.com upper case", repoURL: "https://GitHub.com/owner/repo", allowed: true},
		{name: "github.com explicit port 443", repoURL: "https://github.com:443/owner/repo", allowed: true},
		{name: "github.com server URL is treated as default", repoURL: "https://github.com/owner/repo", serverURL: "https://github.com", allowed: true},
		{name: "other host", repoURL: "https://203.0.113.10/owner/repo"},
		{name: "github.com prefix of other host", repoURL: "https://github.com.example.com/owner/repo"},
		{name: "github.com subdomain", repoURL: "https://api.github.com/owner/repo"},
		{name: "github.com as user info", repoURL: "https://github.com@example.com/owner/repo"},
		{name: "user info on github.com", repoURL: "https://user@github.com/owner/repo"},
		{name: "http github.com", repoURL: "http://github.com/owner/repo"},
		{name: "github.com other port", repoURL: "https://github.com:8443/owner/repo"},
		{name: "unparseable URL", repoURL: "https://github.com/%zz"},
		{name: "GHES server", repoURL: "https://ghes.example.com/owner/repo", serverURL: "https://ghes.example.com", allowed: true},
		{name: "GHES server with path", repoURL: "https://ghes.example.com/owner/repo", serverURL: "https://ghes.example.com/api/v3", allowed: true},
		{name: "GHES server explicit default port", repoURL: "https://ghes.example.com:443/owner/repo", serverURL: "https://ghes.example.com", allowed: true},
		{name: "GHES server other host", repoURL: "https://attacker.example.com/owner/repo", serverURL: "https://ghes.example.com"},
		{name: "GHES server github.com repo", repoURL: "https://github.com/owner/repo", serverURL: "https://ghes.example.com"},
		{name: "GHES server scheme downgrade", repoURL: "http://ghes.example.com/owner/repo", serverURL: "https://ghes.example.com"},
		{name: "GHES server other port", repoURL: "https://ghes.example.com:8443/owner/repo", serverURL: "https://ghes.example.com"},
		{name: "GHEC data residency", repoURL: "https://acme.ghe.com/owner/repo", serverURL: "https://acme.ghe.com", allowed: true},
		{name: "GHEC data residency API server URL", repoURL: "https://acme.ghe.com/owner/repo", serverURL: "https://api.acme.ghe.com", allowed: true},
		{name: "GHEC data residency other tenant", repoURL: "https://other.ghe.com/owner/repo", serverURL: "https://acme.ghe.com"},
		{name: "invalid server URL", repoURL: "https://ghes.example.com/owner/repo", serverURL: "not a url"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateServerHost(tt.repoURL, tt.serverURL)
			if tt.allowed {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrUntrustedHost)
			}
		})
	}
}

package social

import (
	"net/url"
	"strings"
)

// IsIdentityProviderURL reports whether rawURL is an https URL whose host is
// exactly the host of idpURL. The sign-out URL receives the user's ID token as
// id_token_hint, so it must only ever point at the identity provider itself.
func IsIdentityProviderURL(rawURL, idpURL string) bool {
	if rawURL == "" || idpURL == "" {
		return false
	}

	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
		return false
	}

	idp, err := url.Parse(idpURL)
	if err != nil || idp.Hostname() == "" {
		return false
	}

	return strings.EqualFold(u.Host, idp.Host)
}

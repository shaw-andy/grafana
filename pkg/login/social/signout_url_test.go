package social

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsIdentityProviderURL(t *testing.T) {
	const idpURL = "https://idp.example/oauth2/authorize"

	tests := []struct {
		desc   string
		rawURL string
		idpURL string
		want   bool
	}{
		{desc: "same host over https", rawURL: "https://idp.example/logout?post_logout_redirect_uri=x", idpURL: idpURL, want: true},
		{desc: "host compared case-insensitively", rawURL: "https://IDP.example/logout", idpURL: idpURL, want: true},
		{desc: "empty url", rawURL: "", idpURL: idpURL},
		{desc: "empty identity provider url", rawURL: "https://idp.example/logout", idpURL: ""},
		{desc: "foreign host", rawURL: "https://attacker.example/logout", idpURL: idpURL},
		{desc: "lookalike suffix host", rawURL: "https://idp.example.attacker.example/logout", idpURL: idpURL},
		{desc: "lookalike prefix host", rawURL: "https://evilidp.example/logout", idpURL: idpURL},
		{desc: "userinfo host confusion", rawURL: "https://idp.example@attacker.example/logout", idpURL: idpURL},
		{desc: "userinfo on identity provider host", rawURL: "https://user@idp.example/logout", idpURL: idpURL},
		{desc: "backslash host confusion", rawURL: "https://attacker.example\\@idp.example/logout", idpURL: idpURL},
		{desc: "encoded dot host", rawURL: "https://idp.example%2eattacker.example/logout", idpURL: idpURL},
		{desc: "plain http", rawURL: "http://idp.example/logout", idpURL: idpURL},
		{desc: "scheme-relative url", rawURL: "//idp.example/logout", idpURL: idpURL},
		{desc: "opaque url", rawURL: "https:idp.example/logout", idpURL: idpURL},
		{desc: "different port", rawURL: "https://idp.example:8443/logout", idpURL: idpURL},
		{desc: "identity provider in query only", rawURL: "https://attacker.example/logout?u=https://idp.example", idpURL: idpURL},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			assert.Equal(t, tt.want, IsIdentityProviderURL(tt.rawURL, tt.idpURL))
		})
	}
}

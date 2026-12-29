package ssosettings

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStripURLUserinfo(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		want  string
		strip bool
	}{
		{name: "user and password", in: "https://sso-user:placeholder@idp.example/token", want: "https://idp.example/token", strip: true},
		{name: "user only", in: "https://placeholder@idp.example", want: "https://idp.example", strip: true},
		{name: "query and fragment kept", in: "https://u:placeholder@idp.example:8443/a?b=c#d", want: "https://idp.example:8443/a?b=c#d", strip: true},
		{name: "at sign inside the password", in: "https://u:place@holder@idp.example/x", want: "https://idp.example/x", strip: true},
		{name: "malformed escape is still stripped", in: "https://u:place%zzholder@idp.example/%zz", want: "https://idp.example/%zz", strip: true},
		{name: "scheme-relative", in: "//u:placeholder@idp.example/x", want: "//idp.example/x", strip: true},
		{name: "leading whitespace", in: "  ldaps://u:placeholder@ldap.example", want: "  ldaps://ldap.example", strip: true},
		{name: "space separated hosts", in: "ldap://u:placeholder@a.example ldap://u:placeholder@b.example", want: "ldap://a.example ldap://b.example", strip: true},
		{name: "uppercase scheme", in: "HTTPS://u:placeholder@idp.example/x", want: "HTTPS://idp.example/x", strip: true},
		{name: "backslashes", in: `https:\\u:placeholder@idp.example\x`, want: `https:\\idp.example\x`, strip: true},
		{name: "single slash", in: "https:/u:placeholder@idp.example/x", want: "https:/idp.example/x", strip: true},
		{name: "extra slashes", in: "https:///u:placeholder@idp.example/x", want: "https:///idp.example/x", strip: true},
		{name: "no slashes", in: "https:u:placeholder@idp.example/x", want: "https:idp.example/x", strip: true},
		{name: "no userinfo", in: "https://idp.example/token", want: "https://idp.example/token"},
		{name: "at sign in the path", in: "https://idp.example/users/@me", want: "https://idp.example/users/@me"},
		{name: "at sign in the query", in: "https://idp.example/x?email=a@b.example", want: "https://idp.example/x?email=a@b.example"},
		{name: "not a URL", in: "admin@example.com", want: "admin@example.com"},
		{name: "plain host", in: "ldap.example.com", want: "ldap.example.com"},
		{name: "empty", in: "", want: ""},
		{name: "empty authority", in: "file:///etc/x@y", want: "file:///etc/x@y"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, stripped := StripURLUserinfo(tc.in)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.strip, stripped)
		})
	}
}

func TestRestoreURLUserinfo(t *testing.T) {
	const stored = "https://sso-user:placeholder@idp.example/token"

	got, restored := RestoreURLUserinfo("https://idp.example/token", stored)
	assert.True(t, restored)
	assert.Equal(t, stored, got)

	got, restored = RestoreURLUserinfo("https://idp.example/other", stored)
	assert.False(t, restored)
	assert.Equal(t, "https://idp.example/other", got)

	got, restored = RestoreURLUserinfo("https://idp.example/token", "https://idp.example/token")
	assert.False(t, restored)
	assert.Equal(t, "https://idp.example/token", got)
}

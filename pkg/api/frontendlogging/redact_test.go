package frontendlogging

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

const credentialPlaceholder = "CREDENTIAL_PLACEHOLDER"

func TestRedactURLCredentials(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "no query", input: "https://grafana.example/d/uid", expected: "https://grafana.example/d/uid"},
		{name: "non-sensitive params kept", input: "/d/uid?orgId=1&var-a=b", expected: "/d/uid?orgId=1&var-a=b"},
		{name: "auth_token first", input: "/d/uid?auth_token=" + credentialPlaceholder + "&orgId=1", expected: "/d/uid?auth_token=REDACTED&orgId=1"},
		{name: "auth_token last", input: "https://grafana.example/d/uid?orgId=1&auth_token=" + credentialPlaceholder, expected: "https://grafana.example/d/uid?orgId=1&auth_token=REDACTED"},
		{name: "percent-encoded name", input: "/d/uid?auth%5Ftoken=" + credentialPlaceholder, expected: "/d/uid?auth%5Ftoken=REDACTED"},
		{name: "mixed case name", input: "/d/uid?Auth_Token=" + credentialPlaceholder, expected: "/d/uid?Auth_Token=REDACTED"},
		{name: "fragment", input: "/login#access_token=" + credentialPlaceholder + "&state=x", expected: "/login#access_token=REDACTED&state=x"},
		{name: "embedded in text", input: "failed to load https://grafana.example/?auth_token=" + credentialPlaceholder + " after retry", expected: "failed to load https://grafana.example/?auth_token=REDACTED after retry"},
		{name: "value with semicolon and quote", input: "/d/uid?auth_token=" + credentialPlaceholder + ";x'y&orgId=1", expected: "/d/uid?auth_token=REDACTED&orgId=1"},
		{name: "repeated", input: "/a?auth_token=" + credentialPlaceholder + "&auth_token=" + credentialPlaceholder, expected: "/a?auth_token=REDACTED&auth_token=REDACTED"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, RedactURLCredentials(tc.input))
		})
	}
}

func TestRedactCtx(t *testing.T) {
	ctx := RedactCtx(CtxVector{"page_url", "/d/uid?auth_token=" + credentialPlaceholder, "count", 3})
	assert.Equal(t, CtxVector{"page_url", "/d/uid?auth_token=REDACTED", "count", 3}, ctx)
}

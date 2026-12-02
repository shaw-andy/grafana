package api

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSanitizeRenderPath(t *testing.T) {
	allowed := []struct {
		in   string
		want string
	}{
		{in: "d/abc123/my-dash", want: "d/abc123/my-dash"},
		{in: "d/abc123", want: "d/abc123"},
		{in: "d-solo/abc123/my-dash", want: "d-solo/abc123/my-dash"},
		{in: "dashboard-solo/script/my-dash.js", want: "dashboard-solo/script/my-dash.js"},
		{in: "dashboard-solo/snapshot/key", want: "dashboard-solo/snapshot/key"},
		{in: "d/abc/tableau-de-bord-é", want: "d/abc/tableau-de-bord-%C3%A9"},
		{in: "d/abc/%2e%2e", want: "d/abc/%252e%252e"},
		{in: "d/abc/a?b#c", want: "d/abc/a%3Fb%23c"},
		{in: "d/abc/.\t.", want: "d/abc/.%09."},
	}
	for _, tc := range allowed {
		t.Run("allows "+tc.in, func(t *testing.T) {
			got, err := sanitizeRenderPath(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	rejected := []string{
		"",
		"d",
		"d/",
		"profile/switch-org/2",
		"logout",
		"api/user/using/2",
		"user/email/update",
		"D/abc",
		"d/../profile/switch-org/2",
		"d/abc/../../profile/switch-org/2",
		"d/./abc",
		"d//abc",
		"/d/abc",
		`d/abc\..\..\profile`,
		"d-solo/..",
	}
	for _, in := range rejected {
		t.Run("rejects "+in, func(t *testing.T) {
			_, err := sanitizeRenderPath(in)
			require.ErrorIs(t, err, errInvalidRenderPath)
		})
	}
}

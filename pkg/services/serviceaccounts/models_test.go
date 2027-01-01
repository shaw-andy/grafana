package serviceaccounts

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsExternalServiceAccount(t *testing.T) {
	tests := []struct {
		name  string
		login string
		want  bool
	}{
		{
			name:  "external service account",
			login: "sa-1-extsvc-test",
			want:  true,
		},
		{
			name:  "not external service account (too short)",
			login: "sa-1-test",
			want:  false,
		},
		{
			name:  "not external service account (wrong sa prefix)",
			login: "saN-1-extsvc-test",
			want:  false,
		},
		{
			name:  "not external service account (wrong extsvc prefix)",
			login: "sa-1-extsvcN-test",
			want:  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsExternalServiceAccount(tt.login)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestIsGeneratedLogin(t *testing.T) {
	tests := []struct {
		name  string
		login string
		want  bool
	}{
		{name: "external service account", login: "sa-1-extsvc-sample-datasource", want: true},
		{name: "service account", login: "sa-12-my-account", want: true},
		{name: "api key migration", login: "sa-autogen-1-key", want: true},
		{name: "mixed case and surrounding space", login: "  SA-1-EXTSVC-Sample  ", want: true},
		{name: "unicode case fold of the prefix", login: "\u017fa-1-extsvc-sample", want: true},
		{name: "no org id", login: "sa-admin", want: false},
		{name: "no name", login: "sa-1", want: false},
		{name: "autogen without org id", login: "sa-autogen-key", want: false},
		{name: "other prefix", login: "user-sa-1-x", want: false},
		{name: "regular login", login: "viewer", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, IsGeneratedLogin(tt.login))
		})
	}

	t.Run("generated logins are recognized", func(t *testing.T) {
		for _, name := range []string{"extsvc-sample-datasource", "My Account", "-leading-dash"} {
			require.True(t, IsGeneratedLogin(GenerateLogin(ServiceAccountPrefix, 3, name)), name)
		}
		require.True(t, IsGeneratedLogin(GenerateLogin("sa-autogen", 3, "key")))
	})
}

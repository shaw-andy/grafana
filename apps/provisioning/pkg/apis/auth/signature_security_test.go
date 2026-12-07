package auth

import (
	"context"
	"strings"
	"testing"

	authlib "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

func TestGetUserSignatureDoesNotUseUntrustedProfile(t *testing.T) {
	t.Run("unverified email is not the commit email", func(t *testing.T) {
		sig, ok := GetUserSignature(identity.WithRequester(context.Background(), &identity.StaticRequester{
			Type:          authlib.TypeUser,
			UserID:        42,
			UserUID:       "user-42",
			Name:          "Attacker",
			Login:         "attacker",
			Email:         "victim@example.com",
			EmailVerified: false,
		}))
		if !ok {
			return
		}
		requireSafeProfileSignature(t, sig, "victim@example.com")
	})

	t.Run("line breaks and angle brackets are not copied", func(t *testing.T) {
		sig, ok := GetUserSignature(identity.WithRequester(context.Background(), &identity.StaticRequester{
			Type:          authlib.TypeUser,
			UserID:        42,
			UserUID:       "user-42",
			Name:          "Attacker\ncommitter Forged Person <forged@example.com> 1000 +0000\n",
			Login:         "attacker",
			Email:         "victim@example.com>\r\ncommitter Forged Person <forged@example.com> 1000 +0000\r\nignored <",
			EmailVerified: false,
		}))
		if !ok {
			return
		}
		requireSafeProfileSignature(t, sig, "victim@example.com", "forged@example.com")
	})

	t.Run("verified email still cannot inject a commit header", func(t *testing.T) {
		sig, ok := GetUserSignature(identity.WithRequester(context.Background(), &identity.StaticRequester{
			Type:          authlib.TypeUser,
			UserID:        42,
			UserUID:       "user-42",
			Name:          "Ada\r\ncommitter Forged Person <forged@example.com> 1000 +0000\r\n",
			Login:         "ada",
			Email:         "ada@example.com",
			EmailVerified: true,
		}))
		if !ok {
			return
		}
		requireSafeProfileSignature(t, sig, "forged@example.com")
	})
}

func requireSafeProfileSignature(t *testing.T, sig repository.CommitSignature, forbiddenEmails ...string) {
	t.Helper()
	for _, value := range []string{sig.Name, sig.Email} {
		require.NotContains(t, value, "\n")
		require.NotContains(t, value, "\r")
		require.NotContains(t, value, "<")
		require.NotContains(t, value, ">")
		require.NotContains(t, value, "Forged Person")
	}
	lowerEmail := strings.ToLower(sig.Email)
	lowerName := strings.ToLower(sig.Name)
	for _, forbidden := range forbiddenEmails {
		require.NotEqual(t, forbidden, lowerEmail)
		require.NotContains(t, lowerName, forbidden)
	}
}

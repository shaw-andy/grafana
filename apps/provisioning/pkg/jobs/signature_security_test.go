package jobs

import (
	"context"
	"strings"
	"testing"

	authlib "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

func TestAdmissionMutatorDoesNotAttributeUntrustedProfile(t *testing.T) {
	t.Run("unverified email is not stored on the job", func(t *testing.T) {
		got := mutateAuthor(t, &identity.StaticRequester{
			Type:          authlib.TypeUser,
			UserID:        42,
			UserUID:       "user-42",
			Name:          "Attacker",
			Login:         "attacker",
			Email:         "victim@example.com",
			EmailVerified: false,
		})
		requireSafeAuthorAnnotations(t, got, "victim@example.com")
	})

	t.Run("line breaks and angle brackets are not stored on the job", func(t *testing.T) {
		got := mutateAuthor(t, &identity.StaticRequester{
			Type:          authlib.TypeUser,
			UserID:        42,
			UserUID:       "user-42",
			Name:          "Attacker\ncommitter Forged Person <forged@example.com> 1000 +0000\n",
			Login:         "attacker",
			Email:         "victim@example.com>\r\ncommitter Forged Person <forged@example.com> 1000 +0000\r\nignored <",
			EmailVerified: false,
		})
		requireSafeAuthorAnnotations(t, got, "victim@example.com", "forged@example.com")
	})
}

func mutateAuthor(t *testing.T, requester identity.Requester) map[string]string {
	t.Helper()
	ctx := identity.WithRequester(context.Background(), requester)
	job := &provisioning.Job{ObjectMeta: metav1.ObjectMeta{}}
	attrs := admission.NewAttributesRecord(
		job, nil,
		schema.GroupVersionKind{},
		"default", "test-job",
		provisioning.JobResourceInfo.GroupVersionResource(),
		"", admission.Create, nil, false, nil,
	)
	mutator := NewAdmissionMutator(func(context.Context) bool { return true })
	require.NoError(t, mutator.Mutate(ctx, attrs, nil))
	return job.Annotations
}

func requireSafeAuthorAnnotations(t *testing.T, annotations map[string]string, forbiddenEmails ...string) {
	t.Helper()
	name := annotations[AnnoAuthor]
	email := annotations[AnnoAuthorEmail]
	for _, value := range []string{name, email} {
		require.NotContains(t, value, "\n")
		require.NotContains(t, value, "\r")
		require.NotContains(t, value, "<")
		require.NotContains(t, value, ">")
		require.NotContains(t, value, "Forged Person")
	}
	lowerEmail := strings.ToLower(email)
	for _, forbidden := range forbiddenEmails {
		require.NotEqual(t, forbidden, lowerEmail)
		require.NotContains(t, strings.ToLower(name), forbidden)
	}
}

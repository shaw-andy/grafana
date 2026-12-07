package jobs

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	appjobs "github.com/grafana/grafana/apps/provisioning/pkg/jobs"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
)

func TestWithJobAuthorSignatureStripsCommitHeaders(t *testing.T) {
	job := &provisioning.Job{
		ObjectMeta: metav1.ObjectMeta{
			Annotations: map[string]string{
				appjobs.AnnoAuthor:      "Attacker\ncommitter Forged Person <forged@example.com> 1000 +0000\n",
				appjobs.AnnoAuthorEmail: "victim@example.com>\r\ncommitter Forged Person <forged@example.com> 1000 +0000\r\nignored <",
			},
		},
	}

	ctx := withJobAuthorSignature(context.Background(), job)
	sig := repository.GetAuthorSignature(ctx)
	if sig == nil {
		return
	}
	for _, value := range []string{sig.Name, sig.Email} {
		require.NotContains(t, value, "\n")
		require.NotContains(t, value, "\r")
		require.NotContains(t, value, "<")
		require.NotContains(t, value, ">")
		require.NotContains(t, value, "forged@example.com")
		require.NotContains(t, value, "Forged Person")
	}
	require.NotEqual(t, "victim@example.com", strings.ToLower(sig.Email))
}

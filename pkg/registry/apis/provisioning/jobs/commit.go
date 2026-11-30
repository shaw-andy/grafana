package jobs

import (
	"strings"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	appjobs "github.com/grafana/grafana/apps/provisioning/pkg/jobs"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
)

// CommitMessage returns the commit message for a job, ending with the
// Grafana-saved-by trailer recorded for the job's creator at admission.
func CommitMessage(job provisioning.Job, defaultMessage string) string {
	message := repository.StripSavedByTrailers(job.Spec.Message)
	if strings.TrimSpace(message) == "" {
		message = defaultMessage
	}

	return repository.WithSavedByTrailer(message, job.Annotations[appjobs.AnnoSavedBy])
}

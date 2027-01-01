package jobs

import (
	"context"
	"fmt"

	"k8s.io/apiserver/pkg/admission"

	"github.com/grafana/authlib/types"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

const (
	// LabelJobClaim marks a job as claimed by a worker. Its value is the claim
	// time in milliseconds since the epoch.
	LabelJobClaim = "provisioning.grafana.app/claim"
	// LabelJobClaimOwner is a token unique to a single claim, identifying which
	// worker owns it.
	LabelJobClaimOwner = "provisioning.grafana.app/claim-owner"
)

// claimLabels are owned by the job workers. Workers treat a claimed job as
// running and skip it, so only the provisioning service may set them.
var claimLabels = []string{LabelJobClaim, LabelJobClaimOwner}

// UserAttributionEnabledFunc reports whether user attribution is enabled for the
// request in ctx. It is injected so this package need not depend on the feature
// flag implementation, which lives in the main Grafana module.
type UserAttributionEnabledFunc func(ctx context.Context) bool

// AdmissionMutator attributes a Job to the acting user at creation time.
//
// It is the single entry point that enforces the user-attribution feature flag:
// the author annotations are only ever written here, from the request identity,
// and are cleared on every create so a client cannot spoof them. When
// attribution is disabled or the request is not made by a user (for example a
// background sync or webhook job run under the provisioning identity), the job
// keeps the default commit author.
type AdmissionMutator struct {
	userAttributionEnabled UserAttributionEnabledFunc
}

// NewAdmissionMutator creates a new job admission mutator. userAttributionEnabled
// gates whether the acting user is recorded on the job.
func NewAdmissionMutator(userAttributionEnabled UserAttributionEnabledFunc) *AdmissionMutator {
	return &AdmissionMutator{userAttributionEnabled: userAttributionEnabled}
}

// Mutate stamps the author annotations on Job creation from the requesting user,
// and keeps callers other than the provisioning service from changing the
// worker claim labels.
func (m *AdmissionMutator) Mutate(ctx context.Context, a admission.Attributes, o admission.ObjectInterfaces) error {
	op := a.GetOperation()
	if op != admission.Create && op != admission.Update {
		return nil
	}

	job, ok := a.GetObject().(*provisioning.Job)
	if !ok {
		return fmt.Errorf("expected job, got %T", a.GetObject())
	}

	requester, err := identity.GetRequester(ctx)
	isUser := err == nil && requester.IsIdentityType(types.TypeUser)

	info, hasInfo := types.AuthInfoFrom(ctx)
	isProvisioningService := hasInfo && identity.IsProvisioningServiceIdentity(info)

	if isUser || !isProvisioningService {
		var old *provisioning.Job
		if op == admission.Update {
			old, _ = a.GetOldObject().(*provisioning.Job)
		}
		resetClaimLabels(job, old)
	}

	if op != admission.Create {
		return nil
	}

	if job.Annotations == nil {
		job.Annotations = map[string]string{}
	}
	// Never let a caller set the email annotation
	delete(job.Annotations, AnnoAuthorEmail)

	enabled := m.userAttributionEnabled != nil && m.userAttributionEnabled(ctx)

	if enabled && isUser {
		job.Annotations[AnnoAuthor] = requester.GetName()
		job.Annotations[AnnoAuthorEmail] = requester.GetEmail()
		job.Annotations[AnnoAuthorID] = requester.GetUID()
		job.Annotations[AnnoAuthorOrigin] = "Grafana"
		return nil
	}

	if enabled && isProvisioningService {
		if job.Annotations[AnnoAuthorOrigin] == "" {
			job.Annotations[AnnoAuthorOrigin] = "Grafana"
		}
		return nil
	}

	delete(job.Annotations, AnnoAuthor)
	delete(job.Annotations, AnnoAuthorID)
	delete(job.Annotations, AnnoAuthorOrigin)

	return nil
}

// resetClaimLabels sets the claim labels on job back to those of old, or
// removes them when there is no previous version.
func resetClaimLabels(job, old *provisioning.Job) {
	var previous map[string]string
	if old != nil {
		previous = old.Labels
	}
	for _, key := range claimLabels {
		if value, ok := previous[key]; ok {
			if job.Labels == nil {
				job.Labels = map[string]string{}
			}
			job.Labels[key] = value
		} else {
			delete(job.Labels, key)
		}
	}
}

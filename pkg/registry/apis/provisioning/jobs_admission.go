package provisioning

import (
	"context"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apiserver/pkg/admission"

	authlib "github.com/grafana/authlib/types"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

// jobAuthorizationValidator authorizes the spec of every Job that is created,
// or whose spec is changed, by anyone other than the provisioning service.
//
// Jobs run later as the provisioning identity, and the jobs resource itself is
// only gated by jobs:create/jobs:write (granted to Editor). Without this, a
// Job written directly to the jobs resource, or edited after it was queued,
// would skip the per-action checks the jobs subresource performs.
type jobAuthorizationValidator struct {
	connector *jobsConnector
}

func newJobAuthorizationValidator(connector *jobsConnector) *jobAuthorizationValidator {
	return &jobAuthorizationValidator{connector: connector}
}

func (v *jobAuthorizationValidator) Validate(ctx context.Context, a admission.Attributes, _ admission.ObjectInterfaces) error {
	op := a.GetOperation()
	if op != admission.Create && op != admission.Update {
		return nil
	}

	job, ok := a.GetObject().(*provisioning.Job)
	if !ok {
		return nil
	}

	if info, ok := authlib.AuthInfoFrom(ctx); ok && identity.IsProvisioningServiceIdentity(info) {
		return nil
	}

	if op == admission.Update {
		if old, ok := a.GetOldObject().(*provisioning.Job); ok && equality.Semantic.DeepEqual(old.Spec, job.Spec) {
			return nil
		}
	}

	return v.connector.authorizeStoredJob(ctx, job.Namespace, job.Spec)
}

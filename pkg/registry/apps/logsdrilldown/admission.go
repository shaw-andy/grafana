package logsdrilldown

import (
	"context"
	"fmt"
	"io"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"

	logsdrilldownv1alpha1 "github.com/grafana/grafana/apps/logsdrilldown/pkg/apis/logsdrilldown/v1alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
)

var logsDrilldownGroupResource = schema.GroupResource{
	Group:    logsdrilldownv1alpha1.LogsDrilldownKind().Group(),
	Resource: logsdrilldownv1alpha1.LogsDrilldownKind().Plural(),
}

// createNameValidator enforces on create that a LogsDrilldown object is stored
// under the caller's own user id. The authorizer cannot do this because create
// requests carry no resource name at authorization time.
type createNameValidator struct{}

var _ admission.ValidationInterface = createNameValidator{}

func (createNameValidator) Handles(op admission.Operation) bool {
	return op == admission.Create
}

func (createNameValidator) Validate(ctx context.Context, a admission.Attributes, _ admission.ObjectInterfaces) error {
	if a.GetOperation() != admission.Create || a.GetSubresource() != "" || a.GetResource().GroupResource() != logsDrilldownGroupResource {
		return nil
	}

	u, err := identity.GetRequester(ctx)
	if err != nil {
		return apierrors.NewForbidden(logsDrilldownGroupResource, a.GetName(), fmt.Errorf("valid user is required"))
	}

	// Validate the name on the object that will be stored, not the request
	// attribute, so a generated or rewritten name cannot slip past the check.
	obj, err := utils.MetaAccessor(a.GetObject())
	if err != nil {
		return apierrors.NewBadRequest(fmt.Sprintf("failed to read object metadata: %v", err))
	}
	name := obj.GetName()
	if a.GetName() != "" && a.GetName() != name {
		return apierrors.NewForbidden(logsDrilldownGroupResource, name, fmt.Errorf("request name does not match object name"))
	}
	if !compareResourceNameAndUserUID(name, u) {
		return apierrors.NewForbidden(logsDrilldownGroupResource, name, fmt.Errorf("name must match <service>:<user_uid> of the requesting user"))
	}
	return nil
}

func newAdmissionFactory(inner admission.Factory) admission.Factory {
	return func(r io.Reader) (admission.Interface, error) {
		chain := []admission.Interface{createNameValidator{}}
		if inner != nil {
			plugin, err := inner(r)
			if err != nil {
				return nil, err
			}
			if plugin != nil {
				chain = append(chain, plugin)
			}
		}
		return admission.NewChainHandler(chain...), nil
	}
}

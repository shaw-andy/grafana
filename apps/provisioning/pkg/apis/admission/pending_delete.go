package admission

import (
	"errors"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apiserver/pkg/admission"

	appcontroller "github.com/grafana/grafana/apps/provisioning/pkg/controller"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
)

var (
	errPendingDeletion           = errors.New("namespace is pending deletion")
	errPendingDeleteLabelChanged = errors.New("the pending-delete label is managed by the platform and cannot be changed: it records whether the namespace is pending deletion")
)

// ValidatePendingDeletion blocks mutations on resources whose namespace is pending deletion.
//
// The pending-delete label is owned by the platform: the tenant watcher adds and
// removes it by writing to storage directly, never through admission. Any API
// request that adds, removes or changes the label is therefore rejected, so a
// caller cannot unlock a resource by dropping the label from an update.
//
// On Update it also returns Forbidden when the stored object carries the label,
// unless the request is a subresource write that leaves spec and secure untouched
// or the object is already being deleted (so finalizers can still be removed).
// On Create it returns Forbidden when the incoming object carries the label.
func ValidatePendingDeletion(a admission.Attributes, meta utils.GrafanaMetaAccessor) error {
	switch a.GetOperation() {
	case admission.Update:
		var oldLabels map[string]string
		if old := a.GetOldObject(); old != nil {
			oldMeta, err := utils.MetaAccessor(old)
			if err != nil {
				return pendingDeleteForbidden(a, errPendingDeletion)
			}
			oldLabels = oldMeta.GetLabels()
		}
		if pendingDeleteLabelChanged(oldLabels, meta.GetLabels()) {
			return pendingDeleteForbidden(a, errPendingDeleteLabelChanged)
		}
		if !appcontroller.IsPendingDelete(oldLabels) {
			return nil
		}
		if meta.GetDeletionTimestamp() != nil {
			return nil
		}
		if a.GetSubresource() != "" && !SpecAndSecureChanged(a) {
			return nil // status (and other subresource) patches are allowed
		}
		return pendingDeleteForbidden(a, errPendingDeletion)
	case admission.Create:
		if _, ok := meta.GetLabels()[appcontroller.LabelPendingDelete]; ok {
			return pendingDeleteForbidden(a, errPendingDeletion)
		}
	case admission.Delete, admission.Connect:
		// no checks needed
	}
	return nil
}

func pendingDeleteLabelChanged(oldLabels, newLabels map[string]string) bool {
	oldValue, oldOK := oldLabels[appcontroller.LabelPendingDelete]
	newValue, newOK := newLabels[appcontroller.LabelPendingDelete]
	return oldOK != newOK || oldValue != newValue
}

func pendingDeleteForbidden(a admission.Attributes, err error) error {
	return apierrors.NewForbidden(a.GetResource().GroupResource(), a.GetName(), err)
}

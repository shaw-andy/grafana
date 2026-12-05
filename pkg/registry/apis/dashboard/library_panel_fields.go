package dashboard

import (
	"fmt"

	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/generic"
	"k8s.io/apiserver/pkg/registry/generic/registry"

	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
)

// LibraryPanelTitleField selects library panels by their exact title.
const LibraryPanelTitleField = "spec.title"

// LibraryPanelToSelectableFields returns fields available for selectors.
func LibraryPanelToSelectableFields(obj *dashv0.LibraryPanel) fields.Set {
	objectMetaFields := generic.ObjectMetaFieldsSet(&obj.ObjectMeta, true)
	specificFields := fields.Set{
		LibraryPanelTitleField: obj.Spec.Title,
	}
	return generic.MergeFieldsSets(objectMetaFields, specificFields)
}

// LibraryPanelGetAttrs returns labels and fields of a LibraryPanel object.
func LibraryPanelGetAttrs(obj runtime.Object) (labels.Set, fields.Set, error) {
	panel, ok := obj.(*dashv0.LibraryPanel)
	if !ok {
		return nil, nil, fmt.Errorf("given object is not a LibraryPanel")
	}
	return labels.Set(panel.Labels), LibraryPanelToSelectableFields(panel), nil
}

// newUnifiedLibraryPanelStore builds the unified storage registry for library
// panels with the complete strategy, so status.missing preserves legacy model
// fields that have no typed spec field, and with spec.title selectable.
func newUnifiedLibraryPanelStore(scheme *runtime.Scheme, resourceInfo utils.ResourceInfo, optsGetter generic.RESTOptionsGetter) (*registry.Store, error) {
	store, err := grafanaregistry.NewRegistryStoreWithSelectableFields(scheme, resourceInfo, optsGetter,
		grafanaregistry.SelectableFieldsOptions{GetAttrs: LibraryPanelGetAttrs})
	if err != nil {
		return nil, err
	}
	strategy := grafanaregistry.NewCompleteStrategy(scheme, resourceInfo.GroupVersion())
	store.CreateStrategy = strategy
	store.UpdateStrategy = strategy
	store.DeleteStrategy = strategy
	return store, nil
}

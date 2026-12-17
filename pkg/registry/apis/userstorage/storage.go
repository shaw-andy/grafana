package userstorage

import (
	"context"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/generic"
	genericregistry "k8s.io/apiserver/pkg/registry/generic/registry"
	"k8s.io/apiserver/pkg/registry/rest"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	userstorage "github.com/grafana/grafana/pkg/apis/userstorage/v0alpha1"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
)

var _ grafanarest.Storage = (*storage)(nil)

type storage struct {
	*genericregistry.Store
}

func newStorage(scheme *runtime.Scheme, optsGetter generic.RESTOptionsGetter, registerer prometheus.Registerer) (*storage, error) {
	resourceInfo := userstorage.UserStorageResourceInfo
	strategy := grafanaregistry.NewStrategy(scheme, resourceInfo.GroupVersion())
	storageStrategy := newStrategy(scheme, resourceInfo.GroupVersion(), registerer)

	store := &genericregistry.Store{
		NewFunc:                   resourceInfo.NewFunc,
		NewListFunc:               resourceInfo.NewListFunc,
		KeyRootFunc:               grafanaregistry.KeyRootFunc(resourceInfo.GroupResource()),
		KeyFunc:                   grafanaregistry.NamespaceKeyFunc(resourceInfo.GroupResource()),
		PredicateFunc:             grafanaregistry.Matcher,
		DefaultQualifiedResource:  resourceInfo.GroupResource(),
		SingularQualifiedResource: resourceInfo.SingularGroupResource(),
		TableConvertor:            resourceInfo.TableConverter(),
		CreateStrategy:            storageStrategy,
		UpdateStrategy:            storageStrategy,
		DeleteStrategy:            strategy,
	}
	options := &generic.StoreOptions{RESTOptions: optsGetter, AttrFunc: grafanaregistry.GetAttrs}
	if err := store.CompleteWithOptions(options); err != nil {
		return nil, err
	}
	return &storage{Store: store}, nil
}

func (s *storage) Create(ctx context.Context, obj runtime.Object, createValidation rest.ValidateObjectFunc, options *metav1.CreateOptions) (runtime.Object, error) {
	return s.Store.Create(ctx, obj, s.withObjectLimit(createValidation), options)
}

// Update can also create objects because the strategy allows create on update, so the
// per-user limit is applied to its create validation too.
func (s *storage) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, createValidation rest.ValidateObjectFunc, updateValidation rest.ValidateObjectUpdateFunc, forceAllowCreate bool, options *metav1.UpdateOptions) (runtime.Object, bool, error) {
	return s.Store.Update(ctx, name, objInfo, s.withObjectLimit(createValidation), updateValidation, forceAllowCreate, options)
}

func (s *storage) withObjectLimit(createValidation rest.ValidateObjectFunc) rest.ValidateObjectFunc {
	return func(ctx context.Context, obj runtime.Object) error {
		if createValidation != nil {
			if err := createValidation(ctx, obj); err != nil {
				return err
			}
		}
		return s.checkObjectLimit(ctx, obj)
	}
}

func (s *storage) checkObjectLimit(ctx context.Context, obj runtime.Object) error {
	objMeta, err := utils.MetaAccessor(obj)
	if err != nil {
		return apierrors.NewInternalError(err)
	}
	parsedName, err := parseName(objMeta.GetName())
	if err != nil {
		return apierrors.NewBadRequest(err.Error())
	}

	// Pages can be cut short by the storage backend's response size limit, so follow
	// continue tokens until the limit is reached or the list is exhausted.
	selector := labels.SelectorFromSet(labels.Set{ownerLabel: ownerLabelValue(parsedName.UID)})
	count := 0
	continueToken := ""
	for count < MaxObjectsPerUser {
		list, err := s.Store.List(ctx, &metainternalversion.ListOptions{
			LabelSelector: selector,
			Limit:         int64(MaxObjectsPerUser - count),
			Continue:      continueToken,
		})
		if err != nil {
			return err
		}
		count += meta.LenList(list)
		listMeta, err := meta.ListAccessor(list)
		if err != nil {
			return apierrors.NewInternalError(err)
		}
		continueToken = listMeta.GetContinue()
		if continueToken == "" {
			break
		}
	}
	if count >= MaxObjectsPerUser {
		return apierrors.NewForbidden(s.DefaultQualifiedResource, objMeta.GetName(),
			fmt.Errorf("user storage limit reached: at most %d objects per user", MaxObjectsPerUser))
	}
	return nil
}

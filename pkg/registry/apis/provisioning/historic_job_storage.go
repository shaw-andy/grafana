package provisioning

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	genericregistry "k8s.io/apiserver/pkg/registry/generic/registry"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	apiutils "github.com/grafana/grafana/pkg/apimachinery/utils"
)

// historicJobStorage serves completed job records. They are written once by the
// provisioning service when a job finishes and removed by it when they expire;
// nobody may replace a stored record.
type historicJobStorage struct {
	*genericregistry.Store
}

// callerMayWrite refuses every caller identity other than the provisioning service.
// Requests through the API always carry an identity and are also gated by the
// authorizer and admission; a context without one is an in-process storage call.
func callerMayWrite(ctx context.Context) bool {
	auth, ok := authlib.AuthInfoFrom(ctx)
	return !ok || identity.IsProvisioningServiceIdentity(auth)
}

func historicJobWriteForbidden(name string, verb string) error {
	return apierrors.NewForbidden(provisioning.HistoricJobResourceInfo.GroupResource(), name,
		fmt.Errorf("historic jobs are read-only; %s is not allowed", verb))
}

func (s *historicJobStorage) Create(ctx context.Context, obj runtime.Object, createValidation rest.ValidateObjectFunc, options *metav1.CreateOptions) (runtime.Object, error) {
	if !callerMayWrite(ctx) {
		name := ""
		if meta, err := apiutils.MetaAccessor(obj); err == nil {
			name = meta.GetName()
		}
		return nil, historicJobWriteForbidden(name, apiutils.VerbCreate)
	}
	if auth, ok := authlib.AuthInfoFrom(ctx); ok && identity.IsProvisioningServiceIdentity(auth) {
		if meta, err := apiutils.MetaAccessor(obj); err == nil && meta.GetCreatedBy() != "" {
			ctx = identity.WithOriginalIdentityUID(ctx, meta.GetCreatedBy())
		}
	}
	return s.Store.Create(ctx, obj, createValidation, options)
}

func (s *historicJobStorage) Update(_ context.Context, name string, _ rest.UpdatedObjectInfo, _ rest.ValidateObjectFunc, _ rest.ValidateObjectUpdateFunc, _ bool, _ *metav1.UpdateOptions) (runtime.Object, bool, error) {
	return nil, false, historicJobWriteForbidden(name, apiutils.VerbUpdate)
}

func (s *historicJobStorage) Delete(ctx context.Context, name string, deleteValidation rest.ValidateObjectFunc, options *metav1.DeleteOptions) (runtime.Object, bool, error) {
	if !callerMayWrite(ctx) {
		return nil, false, historicJobWriteForbidden(name, apiutils.VerbDelete)
	}
	return s.Store.Delete(ctx, name, deleteValidation, options)
}

func (s *historicJobStorage) DeleteCollection(ctx context.Context, deleteValidation rest.ValidateObjectFunc, options *metav1.DeleteOptions, listOptions *metainternalversion.ListOptions) (runtime.Object, error) {
	if !callerMayWrite(ctx) {
		return nil, historicJobWriteForbidden("", apiutils.VerbDeleteCollection)
	}
	return s.Store.DeleteCollection(ctx, deleteValidation, options, listOptions)
}

package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/grafana-app-sdk/operator"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/grafana/grafana-app-sdk/simple"
	quotasv0alpha1 "github.com/grafana/grafana/apps/quotas/pkg/apis/quotas/v0alpha1"
)

type QuotasAppConfig struct {
	ResourceClient resourcepb.QuotasClient
	// AccessClient decides whether the caller may list the kind whose usage is
	// requested. Usage requests are refused when it is nil.
	AccessClient authlib.AccessClient
}

type QuotasHandler struct {
	ResourceClient resourcepb.QuotasClient
	AccessClient   authlib.AccessClient
}

func NewQuotasHandler(cfg *QuotasAppConfig) *QuotasHandler {
	return &QuotasHandler{
		ResourceClient: cfg.ResourceClient,
		AccessClient:   cfg.AccessClient,
	}
}

// authorizeUsage requires list permission on the requested kind, because the
// usage reveals how many objects of that kind the namespace stores. The route
// itself is open to every org role, so this is the only per-kind check.
func (h *QuotasHandler) authorizeUsage(ctx context.Context, namespace, group, res string) error {
	gr := schema.GroupResource{Group: group, Resource: res}
	if h.AccessClient == nil {
		return apierrors.NewForbidden(gr, "", fmt.Errorf("quota usage authorization is not configured"))
	}
	ident, ok := authlib.AuthInfoFrom(ctx)
	if !ok || ident == nil {
		return apierrors.NewUnauthorized("no identity found for request")
	}
	rsp, err := h.AccessClient.Check(ctx, ident, authlib.CheckRequest{
		Verb:      "list",
		Group:     group,
		Resource:  res,
		Namespace: namespace,
	}, "")
	if err != nil {
		return apierrors.NewForbidden(gr, "", err)
	}
	if !rsp.Allowed {
		return apierrors.NewForbidden(gr, "", fmt.Errorf("not allowed to list %s", gr.String()))
	}
	return nil
}

// GetQuota handles requests for the GET /usage resource route
func (h *QuotasHandler) GetQuota(ctx context.Context, writer app.CustomRouteResponseWriter, request *app.CustomRouteRequest) error {
	if !request.URL.Query().Has("group") {
		// TODO its returning a 500 instead of 400 bad request
		writer.WriteHeader(http.StatusBadRequest)
		return fmt.Errorf("missing required query parameters: group")
	}
	if !request.URL.Query().Has("resource") {
		writer.WriteHeader(http.StatusBadRequest)
		return fmt.Errorf("missing required query parameters: resource")
	}
	group := request.URL.Query().Get("group")
	res := request.URL.Query().Get("resource")
	if group == "" || res == "" {
		return apierrors.NewBadRequest("group and resource must not be empty")
	}

	if err := h.authorizeUsage(ctx, request.ResourceIdentifier.Namespace, group, res); err != nil {
		return err
	}

	quotaReq := &resourcepb.QuotaUsageRequest{
		Key: &resourcepb.ResourceKey{
			Namespace: request.ResourceIdentifier.Namespace,
			Group:     group,
			Resource:  res,
		},
	}
	quota, err := h.ResourceClient.GetQuotaUsage(ctx, quotaReq)
	if err != nil {
		return err
	}
	if quota.Error != nil {
		code := int32(quota.Error.Code)
		if code < http.StatusBadRequest {
			code = http.StatusInternalServerError
		}
		return &apierrors.StatusError{ErrStatus: metav1.Status{
			Status:  metav1.StatusFailure,
			Code:    code,
			Message: quota.Error.Message,
		}}
	}

	writer.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(writer).Encode(quotasv0alpha1.GetUsageResponse{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "quotas.grafana.com/v0alpha1",
			Kind:       "Quotas",
		},
		GetUsageBody: quotasv0alpha1.GetUsageBody{
			Namespace: request.ResourceIdentifier.Namespace,
			Group:     group,
			Resource:  res,
			Usage:     quota.Usage,
			Limit:     quota.Limit,
		},
	})
}

func New(cfg app.Config) (app.App, error) {
	appConfig, ok := cfg.SpecificConfig.(*QuotasAppConfig)
	if !ok {
		return nil, fmt.Errorf("expected QuotasAppConfig but got %T", cfg.SpecificConfig)
	}
	handler := NewQuotasHandler(appConfig)

	simpleConfig := simple.AppConfig{
		Name:       "quotas",
		KubeConfig: cfg.KubeConfig,
		InformerConfig: simple.AppInformerConfig{
			InformerOptions: operator.InformerOptions{
				ErrorHandler: func(ctx context.Context, err error) {
					logging.FromContext(ctx).Error("Informer processing error", "error", err)
				},
			},
		},
		ManagedKinds: []simple.AppManagedKind{},
		VersionedCustomRoutes: map[string]simple.AppVersionRouteHandlers{
			"v0alpha1": {
				{
					Namespaced: true,
					Path:       "usage",
					Method:     "GET",
				}: handler.GetQuota,
			},
		},
	}

	a, err := simple.NewApp(simpleConfig)
	if err != nil {
		return nil, err
	}

	err = a.ValidateManifest(cfg.ManifestData)
	if err != nil {
		return nil, err
	}

	return a, nil
}

func GetKinds() map[schema.GroupVersion][]resource.Kind {
	return map[schema.GroupVersion][]resource.Kind{}
}

package annotation

import (
	"context"
	"fmt"
	"strconv"

	authtypes "github.com/grafana/authlib/types"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
)

// DashboardFolderResolver returns the parent folder UID for a dashboard, or "" if not found.
// Must run under service identity so the caller's missing dashboards:read does not block authz.
type DashboardFolderResolver interface {
	ResolveFolder(ctx context.Context, namespace, dashboardUID string) (string, error)
}

// GetAuthorizer returns the authorizer for the annotation app.
func (a *AppInstaller) GetAuthorizer() authorizer.Authorizer {
	return authorizer.AuthorizerFunc(func(
		ctx context.Context, attr authorizer.Attributes,
	) (authorized authorizer.Decision, reason string, err error) {
		if !attr.IsResourceRequest() {
			return authorizer.DecisionNoOpinion, "", nil
		}

		// Allow all authenticated users; fine-grained authz is handled per-operation in k8sRESTAdapter.
		return authorizer.DecisionAllow, "", nil
	})
}

// canAccessAnnotation checks that the caller has permission to perform verb on anno,
// using the legacy annotation authorization model (dashboard-scoped or org-scoped).
func canAccessAnnotation(ctx context.Context, tracer trace.Tracer, accessClient authtypes.AccessClient, folderResolver DashboardFolderResolver, namespace string, anno *annotationV0.Annotation, verb string) (bool, error) {
	if anno == nil {
		return false, apierrors.NewBadRequest("annotation must not be nil")
	}
	allowed, err := canAccessAnnotations(ctx, tracer, accessClient, folderResolver, namespace, []annotationV0.Annotation{*anno}, verb)
	if err != nil {
		return false, err
	}
	return allowed[0], nil
}

// canAccessAnnotations checks permissions for a batch of annotations,
// returning a boolean slice aligned with the input items slice
func canAccessAnnotations(ctx context.Context, tracer trace.Tracer, accessClient authtypes.AccessClient, folderResolver DashboardFolderResolver, namespace string, items []annotationV0.Annotation, verb string) ([]bool, error) {
	ctx, span := tracer.Start(ctx, "annotation.authz.canAccessAnnotations", trace.WithAttributes(
		attribute.Int("item_count", len(items)),
	))
	defer span.End()

	if len(items) == 0 {
		return nil, nil
	}

	authInfo, ok := authtypes.AuthInfoFrom(ctx)
	if !ok {
		return nil, apierrors.NewUnauthorized("no identity found for request")
	}

	folderByDash, err := resolveDashboardFolders(ctx, tracer, folderResolver, namespace, items)
	if err != nil {
		return nil, err
	}

	checks := make([]authtypes.BatchCheckItem, 0, len(items))
	for i, anno := range items {
		dashboardUID := ""
		if anno.Spec.DashboardUID != nil {
			dashboardUID = *anno.Spec.DashboardUID
		}
		checks = append(checks, annotationCheckItem(strconv.Itoa(i), verb, dashboardUID, folderByDash[dashboardUID]))
	}

	return batchCheck(ctx, accessClient, authInfo, namespace, checks)
}

// canReadDashboardAnnotations reports which of dashboardUIDs the caller may read annotations on,
// with "" standing for organization annotations. Without a folderResolver the checks carry no
// folder, so only grants on the dashboard itself apply.
func canReadDashboardAnnotations(ctx context.Context, tracer trace.Tracer, accessClient authtypes.AccessClient, folderResolver DashboardFolderResolver, namespace string, dashboardUIDs []string) (map[string]bool, error) {
	ctx, span := tracer.Start(ctx, "annotation.authz.canReadDashboardAnnotations", trace.WithAttributes(
		attribute.Int("dashboard_count", len(dashboardUIDs)),
	))
	defer span.End()

	authInfo, ok := authtypes.AuthInfoFrom(ctx)
	if !ok {
		return nil, apierrors.NewUnauthorized("no identity found for request")
	}

	var folderByDash map[string]string
	if folderResolver != nil {
		var err error
		if folderByDash, err = resolveFolders(ctx, tracer, folderResolver, namespace, dashboardUIDs); err != nil {
			return nil, err
		}
	}

	checks := make([]authtypes.BatchCheckItem, 0, len(dashboardUIDs))
	for i, uid := range dashboardUIDs {
		checks = append(checks, annotationCheckItem(strconv.Itoa(i), utils.VerbList, uid, folderByDash[uid]))
	}

	allowed, err := batchCheck(ctx, accessClient, authInfo, namespace, checks)
	if err != nil {
		return nil, err
	}
	readable := make(map[string]bool, len(dashboardUIDs))
	for i, uid := range dashboardUIDs {
		readable[uid] = allowed[i]
	}
	return readable, nil
}

// annotationCheckItem builds the check for an annotation on dashboardUID, or for an
// organization annotation when dashboardUID is "".
func annotationCheckItem(correlationID, verb, dashboardUID, folder string) authtypes.BatchCheckItem {
	item := authtypes.BatchCheckItem{CorrelationID: correlationID, Verb: verb}
	if dashboardUID == "" {
		item.Group = "annotation.grafana.app"
		item.Resource = "annotations"
		item.Name = "organization"
	} else {
		item.Group = "dashboard.grafana.app"
		item.Resource = "dashboards"
		item.Subresource = "annotations"
		item.Name = dashboardUID
		item.Folder = folder
	}
	return item
}

// batchCheck runs checks and returns the decisions aligned with checks. Each check's
// CorrelationID must be its index.
func batchCheck(ctx context.Context, accessClient authtypes.AccessClient, authInfo authtypes.AuthInfo, namespace string, checks []authtypes.BatchCheckItem) ([]bool, error) {
	allowed := make([]bool, len(checks))
	for start := 0; start < len(checks); start += authtypes.MaxBatchCheckItems {
		end := min(start+authtypes.MaxBatchCheckItems, len(checks))
		res, err := accessClient.BatchCheck(ctx, authInfo, authtypes.BatchCheckRequest{
			Namespace: namespace,
			Checks:    checks[start:end],
		})
		if err != nil {
			return nil, apierrors.NewInternalError(fmt.Errorf("batch authz check failed: %w", err))
		}
		for id, result := range res.Results {
			if idx, err := strconv.Atoi(id); err == nil && idx >= 0 && idx < len(allowed) {
				allowed[idx] = result.Allowed
			}
		}
	}

	return allowed, nil
}

// resolveDashboardFolders maps dashboard UID -> parent folder UID for unique dashboards in items.
func resolveDashboardFolders(ctx context.Context, tracer trace.Tracer, folderResolver DashboardFolderResolver, namespace string, items []annotationV0.Annotation) (map[string]string, error) {
	uids := make([]string, 0, len(items))
	for _, anno := range items {
		if anno.Spec.DashboardUID != nil {
			uids = append(uids, *anno.Spec.DashboardUID)
		}
	}
	return resolveFolders(ctx, tracer, folderResolver, namespace, uids)
}

// resolveFolders maps dashboard UID -> parent folder UID for the unique, non-empty dashboardUIDs.
func resolveFolders(ctx context.Context, tracer trace.Tracer, folderResolver DashboardFolderResolver, namespace string, dashboardUIDs []string) (map[string]string, error) {
	ctx, span := tracer.Start(ctx, "annotation.authz.resolveDashboardFolders")
	defer span.End()

	uids := make(map[string]struct{})
	for _, uid := range dashboardUIDs {
		if uid != "" {
			uids[uid] = struct{}{}
		}
	}
	if len(uids) == 0 {
		return nil, nil
	}
	if folderResolver == nil {
		return nil, fmt.Errorf("dashboard folder resolver is required to authorize dashboard annotations")
	}
	out := make(map[string]string, len(uids))
	for uid := range uids {
		folder, err := folderResolver.ResolveFolder(ctx, namespace, uid)
		if err != nil {
			return nil, fmt.Errorf("resolve folder for dashboard %q: %w", uid, err)
		}
		out[uid] = folder
	}
	return out, nil
}

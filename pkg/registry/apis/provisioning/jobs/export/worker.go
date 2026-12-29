package export

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/open-feature/go-sdk/openfeature"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/infra/features"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
)

//go:generate mockery --name ExportFn --structname MockExportFn --inpackage --filename mock_export_fn.go --with-expecter
type ExportFn func(ctx context.Context, repoName string, options provisioning.ExportJobOptions, clients resources.ResourceClients, repositoryResources resources.RepositoryResources, progress jobs.JobProgressRecorder) error

//go:generate mockery --name WrapWithStageFn --structname MockWrapWithStageFn --inpackage --filename mock_wrap_with_stage_fn.go --with-expecter
type WrapWithStageFn func(ctx context.Context, repo repository.Repository, stageOptions repository.StageOptions, fn func(repo repository.Repository, staged bool) error) error

type ExportWorker struct {
	clientFactory       resources.ClientFactory
	repositoryResources resources.RepositoryResourcesFactory
	resourceLister      resources.ResourceLister
	exportFn            ExportFn
	wrapWithStageFn     WrapWithStageFn
	metrics             jobs.JobMetrics
}

func NewExportWorker(
	clientFactory resources.ClientFactory,
	repositoryResources resources.RepositoryResourcesFactory,
	resourceLister resources.ResourceLister,
	exportFn ExportFn,
	wrapWithStageFn WrapWithStageFn,
	metrics jobs.JobMetrics,
) *ExportWorker {
	return &ExportWorker{
		clientFactory:       clientFactory,
		repositoryResources: repositoryResources,
		resourceLister:      resourceLister,
		exportFn:            exportFn,
		wrapWithStageFn:     wrapWithStageFn,
		metrics:             metrics,
	}
}

func (r *ExportWorker) IsSupported(ctx context.Context, job provisioning.Job) bool {
	return job.Spec.Action == provisioning.JobActionPush
}

// Process will start a job
func (r *ExportWorker) Process(ctx context.Context, repo repository.Repository, job provisioning.Job, progress jobs.JobProgressRecorder) (processErr error) {
	options := job.Spec.Push
	if options == nil {
		return errors.New("missing export settings")
	}

	cfg := repo.Config()
	evalCtx := features.EvaluationContextFromTargetingKey(cfg.Namespace)
	enabled := openfeature.NewDefaultClient().Boolean(ctx, featuremgmt.FlagProvisioningExport, false, evalCtx)
	if !enabled {
		// A disabled feature is an expected configuration state, not a failure:
		// complete the job in a warning state so it is not logged or alerted as an error.
		return jobs.AsWarning(errors.New("export functionality is disabled"))
	}

	logger := logging.FromContext(ctx).With("options", options)
	ctx = logging.Context(ctx, logger)
	ctx, span := tracing.Start(ctx, "provisioning.export.process")
	defer func() {
		if processErr != nil {
			_ = tracing.Error(span, processErr)
		}
		span.End()
	}()
	span.SetAttributes(
		attribute.String("export.branch", options.Branch),
		attribute.String("export.folder", options.Folder),
		attribute.String("export.path", options.Path),
		attribute.Int("export.resources_count", len(options.Resources)),
	)

	// Can write to external branch
	if err := repository.IsWriteAllowed(cfg, options.Branch); err != nil {
		return err
	}

	clients, err := r.clientFactory.Clients(ctx, cfg.Namespace)
	if err != nil {
		return fmt.Errorf("create clients: %w", err)
	}

	if err := checkExportQuota(ctx, cfg, *options, r.resourceLister, clients); err != nil {
		progress.Complete(ctx, err)
		return err
	}
	ctx = withExportQuota(ctx, cfg.Status.Quota, quotas.NewQuotaUsageFromStats(cfg.Status.Stats))

	defaultMsg := options.Message
	if defaultMsg == "" {
		defaultMsg = fmt.Sprintf("Export from Grafana %s", job.Name)
	}
	msg := jobs.CommitMessage(job, defaultMsg)

	cloneOptions := repository.StageOptions{
		Ref:                   options.Branch,
		Timeout:               10 * time.Minute,
		PushOnWrites:          false,
		Mode:                  repository.StageModeCommitOnlyOnce,
		CommitOnlyOnceMessage: msg,
	}

	fn := func(repo repository.Repository, _ bool) error {
		rw, ok := repo.(repository.ReaderWriter)
		if !ok {
			logger.Error("export job submitted targeting repository that is not a ReaderWriter")
			return errors.New("export job submitted targeting repository that is not a ReaderWriter")
		}

		repositoryResources, err := r.repositoryResources.Client(ctx, rw)
		if err != nil {
			logger.Error("failed to create repository resource client", "error", err)
			return fmt.Errorf("create repository resource client: %w", err)
		}

		return r.exportFn(ctx, cfg.Name, *options, clients, repositoryResources, progress)
	}

	err = r.wrapWithStageFn(ctx, repo, cloneOptions, fn)

	// Set RefURLs if the repository supports it and we have a target branch
	if options.Branch != "" {
		if repoWithURLs, ok := repo.(repository.RepositoryWithURLs); ok {
			if refURLs, urlErr := repoWithURLs.RefURLs(ctx, options.Branch); urlErr == nil && refURLs != nil {
				progress.SetRefURLs(ctx, refURLs)
			}
		}
	}

	if err != nil {
		logger.Error("failed to export", "error", err)
		return err
	}

	// Finalize the progress recorder. The job metric is recorded by the driver from
	// the job's final status, so the returned status is not needed here.
	progress.Complete(ctx, nil)

	return nil
}

func checkExportQuota(ctx context.Context, cfg *provisioning.Repository, options provisioning.ExportJobOptions, lister resources.ResourceLister, clients resources.ResourceClients) error {
	quota := cfg.Status.Quota
	if quota.MaxResourcesPerRepository == 0 {
		return nil
	}

	usage := quotas.NewQuotaUsageFromStats(cfg.Status.Stats)

	var netChange int64
	if len(options.Resources) > 0 {
		// A selective export writes the listed resources plus the unmanaged
		// parent folders they need, not every unmanaged resource in the
		// namespace. The listed count is an early rejection only: the exact
		// count, including generated parent folders, is enforced by
		// ExportSpecificResources through checkSelectiveExportQuota before it
		// writes anything.
		netChange = int64(len(options.Resources))
	} else {
		// A full export takes over every unmanaged resource in the namespace.
		stats, err := lister.Stats(ctx, cfg.Namespace, "")
		if err != nil {
			return fmt.Errorf("get resource stats for quota check: %w", err)
		}

		netChange, err = countSupportedResources(ctx, stats.Unmanaged, clients)
		if err != nil {
			return err
		}
	}

	return checkWithinQuota(quota, usage, netChange)
}

func checkWithinQuota(quota provisioning.QuotaStatus, usage quotas.Usage, netChange int64) error {
	if !quotas.WouldStayWithinQuota(quota, usage, netChange) {
		total := usage.TotalResources + netChange
		return quotas.NewQuotaExceededError(
			fmt.Errorf("export would exceed quota: %d/%d resources", total, quota.MaxResourcesPerRepository),
		)
	}
	return nil
}

type exportQuotaKey struct{}

type exportQuota struct {
	quota provisioning.QuotaStatus
	usage quotas.Usage
}

// withExportQuota binds the target repository's quota and current usage to the
// export, so a selective export can check the exact set of files it resolved
// (listed resources plus generated parent folders) before writing any of them.
func withExportQuota(ctx context.Context, quota provisioning.QuotaStatus, usage quotas.Usage) context.Context {
	return context.WithValue(ctx, exportQuotaKey{}, exportQuota{quota: quota, usage: usage})
}

// checkSelectiveExportQuota rejects a selective export whose newFiles would
// push the repository past its quota. It is a no-op when the export was not
// started by ExportWorker.Process, which binds the quota.
func checkSelectiveExportQuota(ctx context.Context, newFiles int64) error {
	q, ok := ctx.Value(exportQuotaKey{}).(exportQuota)
	if !ok {
		return nil
	}
	return checkWithinQuota(q.quota, q.usage, newFiles)
}

// countSupportedResources sums counts for resource types that support provisioning.
// The supported set is identified by group+kind; the plural resource used to match the
// stats is resolved via discovery.
func countSupportedResources(ctx context.Context, stats []provisioning.ResourceCount, clients resources.ResourceClients) (int64, error) {
	supported := make(map[schema.GroupResource]bool)
	for _, kind := range clients.SupportedResources() {
		_, gvr, err := clients.ForKind(ctx, schema.GroupVersionKind{Group: kind.Group, Kind: kind.Kind})
		if err != nil {
			return 0, fmt.Errorf("resolve client for %s/%s: %w", kind.Group, kind.Kind, err)
		}
		supported[gvr.GroupResource()] = true
	}

	var total int64
	for _, stat := range stats {
		if supported[schema.GroupResource{Group: stat.Group, Resource: stat.Resource}] {
			total += stat.Count
		}
	}
	return total, nil
}

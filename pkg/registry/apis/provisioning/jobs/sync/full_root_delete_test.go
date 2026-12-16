package sync

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// TestFullSyncDeleteRemovesNamedDashboard locks the outcome of the full sync a
// root-file delete or move job starts after it changes the configured branch.
// The sync deletes the Grafana object named by the repository file, and it does
// so with the provisioning identity the job driver installs, not the editor who
// created the job.
func TestFullSyncDeleteRemovesNamedDashboard(t *testing.T) {
	const dashboardName = "protected-dash"
	deleted := &recordingDynamic{}
	clients := resources.NewMockResourceClients(t)
	clients.EXPECT().ForResource(mock.Anything, schema.GroupVersionResource{
		Group:    resources.DashboardResource.Group,
		Resource: resources.DashboardResource.Resource,
	}).Return(deleted, schema.GroupVersionKind{
		Group: resources.DashboardResource.Group, Version: "v1", Kind: "Dashboard",
	}, nil)

	ctx, _, err := identity.WithProvisioningIdentity(context.Background(), "default")
	require.NoError(t, err)

	applyChange(ctx, ResourceFileChange{
		Path:   "protected.json",
		Action: repository.FileActionDeleted,
		Existing: &provisioning.ResourceListItem{
			Path:     "protected.json",
			Group:    resources.DashboardResource.Group,
			Resource: resources.DashboardResource.Resource,
			Name:     dashboardName,
		},
	}, clients, "", nil, discardSyncProgress{}, tracing.NewNoopTracerService(), quotas.NewInMemoryQuotaTracker(0, 0), false, nil)

	require.Equal(t, []string{dashboardName}, deleted.names)
	require.True(t, identity.IsProvisioningServiceIdentity(deleted.caller), "the live dashboard is deleted as the provisioning identity")
}

type recordingDynamic struct {
	dynamic.ResourceInterface
	names  []string
	caller identity.Requester
}

func (r *recordingDynamic) Delete(ctx context.Context, name string, _ metav1.DeleteOptions, _ ...string) error {
	if requester, err := identity.GetRequester(ctx); err == nil {
		r.caller = requester
	}
	r.names = append(r.names, name)
	return nil
}

type discardSyncProgress struct{}

func (discardSyncProgress) Started() time.Time                                   { return time.Time{} }
func (discardSyncProgress) Record(context.Context, jobs.JobResourceResult)       {}
func (discardSyncProgress) RecordDryRun(context.Context, jobs.JobResourceResult) {}
func (discardSyncProgress) ResetResults(bool)                                    {}
func (discardSyncProgress) SetFinalMessage(context.Context, string)              {}
func (discardSyncProgress) SetMessage(context.Context, string)                   {}
func (discardSyncProgress) SetTotal(context.Context, int)                        {}
func (discardSyncProgress) SetVariance(string)                                   {}
func (discardSyncProgress) Variance() string                                     { return "" }
func (discardSyncProgress) TooManyErrors() error                                 { return nil }
func (discardSyncProgress) StrictMaxErrors(int)                                  {}
func (discardSyncProgress) SetRefURLs(context.Context, *provisioning.RepositoryURLs) {
}
func (discardSyncProgress) Complete(context.Context, error) provisioning.JobStatus {
	return provisioning.JobStatus{}
}
func (discardSyncProgress) ResultReasons() []string                { return nil }
func (discardSyncProgress) HasDirPathFailedCreation(string) bool   { return false }
func (discardSyncProgress) HasDirPathFailedDeletion(string) bool   { return false }
func (discardSyncProgress) HasChildPathFailedCreation(string) bool { return false }
func (discardSyncProgress) HasChildPathFailedUpdate(string) bool   { return false }

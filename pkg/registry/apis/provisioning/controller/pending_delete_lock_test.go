package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"

	provisioningadmission "github.com/grafana/grafana/apps/provisioning/pkg/apis/admission"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/connection"
	githubconn "github.com/grafana/grafana/apps/provisioning/pkg/connection/github"
	appcontroller "github.com/grafana/grafana/apps/provisioning/pkg/controller"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	gitrepo "github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/grafana/grafana/pkg/infra/tracing"
)

const (
	pendingDeleteNamespace = "default"
	originalGitURL         = "https://example.com/org/original"
	retargetedGitURL       = "https://example.com/org/retargeted"
	originalTokenRef       = "original-token-ref"
	replacementTokenRef    = "replacement-token-ref"
	originalKeyRef         = "original-key-ref"
	replacementKeyRef      = "replacement-key-ref"
)

// pendingDeleteLock is the platform label the tenant watcher writes. An
// organization administrator already holds repositories:write and
// connections:write, so the freeze is this label, not a missing RBAC grant.
func pendingDeleteLabels() map[string]string {
	return map[string]string{appcontroller.LabelPendingDelete: "true"}
}

func gitSyncFactory(t *testing.T) repository.Factory {
	t.Helper()
	factory, err := repository.ProvideFactory(
		map[provisioning.RepositoryType]struct{}{provisioning.GitRepositoryType: {}},
		[]repository.Extra{gitrepo.Extra(nil, false, nil, nil)},
		tracing.InitializeTracerForTest(),
	)
	require.NoError(t, err)
	return factory
}

func githubConnectionFactory(t *testing.T) connection.Factory {
	t.Helper()
	factory, err := connection.ProvideFactory(
		map[provisioning.ConnectionType]struct{}{provisioning.GithubConnectionType: {}},
		[]connection.Extra{githubconn.Extra(nil, nil)},
		tracing.InitializeTracerForTest(),
	)
	require.NoError(t, err)
	return factory
}

func frozenGitRepository() *provisioning.Repository {
	return &provisioning.Repository{
		TypeMeta: metav1.TypeMeta{APIVersion: provisioning.APIVERSION, Kind: "Repository"},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "git-sync",
			Namespace:  pendingDeleteNamespace,
			Finalizers: []string{repository.CleanFinalizer},
			Labels:     pendingDeleteLabels(),
			Generation: 2,
		},
		Spec: provisioning.RepositorySpec{
			Title: "Git Sync",
			Type:  provisioning.GitRepositoryType,
			Sync: provisioning.SyncOptions{
				Enabled:         true,
				Target:          provisioning.SyncTargetTypeFolder,
				IntervalSeconds: 60,
			},
			Git: &provisioning.GitRepositoryConfig{
				URL:    originalGitURL,
				Branch: "main",
			},
			Workflows: []provisioning.Workflow{},
		},
		Secure: provisioning.SecureValues{
			Token: common.InlineSecureValue{Name: originalTokenRef},
		},
	}
}

func frozenGitHubConnection() *provisioning.Connection {
	return &provisioning.Connection{
		TypeMeta: metav1.TypeMeta{APIVersion: provisioning.APIVERSION, Kind: "Connection"},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "github-app",
			Namespace:  pendingDeleteNamespace,
			Labels:     pendingDeleteLabels(),
			Generation: 2,
		},
		Spec: provisioning.ConnectionSpec{
			Title: "GitHub App",
			Type:  provisioning.GithubConnectionType,
			GitHub: &provisioning.GitHubConnectionConfig{
				AppID:          "100",
				InstallationID: "200",
			},
		},
		Secure: provisioning.ConnectionSecure{
			PrivateKey: common.InlineSecureValue{Name: originalKeyRef},
		},
	}
}

func repositoryUpdateAttributes(obj, old *provisioning.Repository, subresource string) admission.Attributes {
	return admission.NewAttributesRecord(
		obj, old,
		provisioning.RepositoryResourceInfo.GroupVersionKind(),
		obj.Namespace, obj.Name,
		provisioning.RepositoryResourceInfo.GroupVersionResource(),
		subresource, admission.Update, nil, false, &user.DefaultInfo{Name: "org-admin"},
	)
}

func connectionUpdateAttributes(obj, old *provisioning.Connection, subresource string) admission.Attributes {
	return admission.NewAttributesRecord(
		obj, old,
		provisioning.ConnectionResourceInfo.GroupVersionKind(),
		obj.Namespace, obj.Name,
		provisioning.ConnectionResourceInfo.GroupVersionResource(),
		subresource, admission.Update, nil, false, &user.DefaultInfo{Name: "org-admin"},
	)
}

// admitRepositoryUpdate runs the same steps the apiserver runs for a repository
// PUT or PATCH: mutating admission, the storage strategy (which keeps status
// but not labels), then validating admission. The returned repository is what
// storage would commit. A validation error commits nothing.
func admitRepositoryUpdate(t *testing.T, updated, frozen *provisioning.Repository, subresource string) (*provisioning.Repository, error) {
	t.Helper()
	factory := gitSyncFactory(t)
	mutator := repository.NewAdmissionMutator(factory, 0)
	handler := provisioningadmission.NewHandler()
	handler.RegisterValidator(provisioning.RepositoryResourceInfo.GetName(), repository.NewAdmissionValidator(
		[]provisioning.SyncTargetType{provisioning.SyncTargetTypeFolder},
		repository.NewValidator(false, factory),
	))
	attrs := repositoryUpdateAttributes(updated, frozen, subresource)
	require.NoError(t, mutator.Mutate(context.Background(), attrs, nil))
	grafanaregistry.NewStrategy(nil, provisioning.RepositoryResourceInfo.GroupVersion()).PrepareForUpdate(context.Background(), updated, frozen)

	err := handler.Validate(context.Background(), attrs, nil)
	committed := frozen.DeepCopy()
	if err == nil {
		committed = updated.DeepCopy()
	}
	return committed, err
}

func admitConnectionUpdate(t *testing.T, updated, frozen *provisioning.Connection, subresource string) (*provisioning.Connection, error) {
	t.Helper()
	factory := githubConnectionFactory(t)
	mutator := connection.NewAdmissionMutator(factory)
	handler := provisioningadmission.NewHandler()
	handler.RegisterValidator(provisioning.ConnectionResourceInfo.GetName(), connection.NewAdmissionValidator(factory))
	attrs := connectionUpdateAttributes(updated, frozen, subresource)
	require.NoError(t, mutator.Mutate(context.Background(), attrs, nil))
	grafanaregistry.NewStrategy(nil, provisioning.ConnectionResourceInfo.GroupVersion()).PrepareForUpdate(context.Background(), updated, frozen)

	err := handler.Validate(context.Background(), attrs, nil)
	committed := frozen.DeepCopy()
	if err == nil {
		committed = updated.DeepCopy()
	}
	return committed, err
}

func requirePendingDeleteRejection(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Truef(t, apierrors.IsForbidden(err), "pending-delete lock must reject the update, got %v", err)
	require.ErrorContains(t, err, "namespace is pending deletion")
}

func retargetedRepository(frozen *provisioning.Repository, labels map[string]string) *provisioning.Repository {
	updated := frozen.DeepCopy()
	updated.Labels = labels
	updated.Spec.Git = &provisioning.GitRepositoryConfig{URL: retargetedGitURL, Branch: "main"}
	updated.Secure.Token = common.InlineSecureValue{Name: replacementTokenRef}
	return updated
}

func retargetedConnection(frozen *provisioning.Connection, labels map[string]string) *provisioning.Connection {
	updated := frozen.DeepCopy()
	updated.Labels = labels
	updated.Spec.GitHub = &provisioning.GitHubConnectionConfig{AppID: "101", InstallationID: "201"}
	updated.Secure.PrivateKey = common.InlineSecureValue{Name: replacementKeyRef}
	return updated
}

func TestPendingDeleteLock_RepositoryRetargetRejected(t *testing.T) {
	frozen := frozenGitRepository()
	updated := retargetedRepository(frozen, nil)

	committed, err := admitRepositoryUpdate(t, updated, frozen, "")
	require.Equal(t, originalGitURL, committed.URL())
	require.Equal(t, originalTokenRef, committed.Secure.Token.Name)
	require.Equal(t, "true", committed.Labels[appcontroller.LabelPendingDelete])
	require.Equal(t, originalGitURL, frozen.URL(), "admission must not mutate the stored object before it rejects")
	requirePendingDeleteRejection(t, err)
}

func TestPendingDeleteLock_RepositoryLabelFalseRejected(t *testing.T) {
	frozen := frozenGitRepository()
	updated := retargetedRepository(frozen, map[string]string{appcontroller.LabelPendingDelete: "false"})

	committed, err := admitRepositoryUpdate(t, updated, frozen, "")
	require.Equal(t, originalGitURL, committed.URL())
	require.Equal(t, "true", committed.Labels[appcontroller.LabelPendingDelete])
	requirePendingDeleteRejection(t, err)
}

func TestPendingDeleteLock_RepositoryLabelAddRejected(t *testing.T) {
	frozen := frozenGitRepository()
	delete(frozen.Labels, appcontroller.LabelPendingDelete)
	updated := frozen.DeepCopy()
	updated.Labels = pendingDeleteLabels()
	updated.Spec.Title = "claimed by a user"

	committed, err := admitRepositoryUpdate(t, updated, frozen, "")
	require.Empty(t, committed.Labels[appcontroller.LabelPendingDelete])
	require.Equal(t, "Git Sync", committed.Spec.Title)
	requirePendingDeleteRejection(t, err)
}

func TestPendingDeleteLock_ConnectionRetargetRejected(t *testing.T) {
	frozen := frozenGitHubConnection()
	updated := retargetedConnection(frozen, nil)

	committed, err := admitConnectionUpdate(t, updated, frozen, "")
	require.Equal(t, "100", committed.Spec.GitHub.AppID)
	require.Equal(t, "200", committed.Spec.GitHub.InstallationID)
	require.Equal(t, originalKeyRef, committed.Secure.PrivateKey.Name)
	require.Equal(t, "true", committed.Labels[appcontroller.LabelPendingDelete])
	require.Equal(t, "100", frozen.Spec.GitHub.AppID)
	requirePendingDeleteRejection(t, err)
}

func TestPendingDeleteLock_ConnectionLabelAddRejected(t *testing.T) {
	frozen := frozenGitHubConnection()
	delete(frozen.Labels, appcontroller.LabelPendingDelete)
	updated := frozen.DeepCopy()
	updated.Labels = pendingDeleteLabels()
	updated.Spec.Title = "claimed by a user"

	committed, err := admitConnectionUpdate(t, updated, frozen, "")
	require.Empty(t, committed.Labels[appcontroller.LabelPendingDelete])
	require.Equal(t, "GitHub App", committed.Spec.Title)
	requirePendingDeleteRejection(t, err)
}

func TestPendingDeleteLock_StatusUpdateStillAllowed(t *testing.T) {
	frozen := frozenGitRepository()
	updated := frozen.DeepCopy()
	updated.Status.Health.Healthy = false
	updated.Status.Health.Message = []string{"stack is being deleted"}

	committed, err := admitRepositoryUpdate(t, updated, frozen, "status")
	require.NoError(t, err)
	require.Equal(t, "true", committed.Labels[appcontroller.LabelPendingDelete])
	require.Equal(t, originalGitURL, committed.URL())
}

type countingQuota struct {
	inner quotas.QuotaGetter
	calls int
}

func (c *countingQuota) GetQuotaStatus(ctx context.Context, namespace string) (provisioning.QuotaStatus, error) {
	c.calls++
	return c.inner.GetQuotaStatus(ctx, namespace)
}

type staticRepositoryGetter struct {
	repo *provisioning.Repository
}

func (g staticRepositoryGetter) Get(_ context.Context, _, _ string) (*provisioning.Repository, error) {
	return g.repo, nil
}

func (g staticRepositoryGetter) List(context.Context, string) ([]*provisioning.Repository, error) {
	return []*provisioning.Repository{g.repo}, nil
}

type staticConnectionGetter struct {
	conn *provisioning.Connection
}

func (g staticConnectionGetter) Get(_ context.Context, _, _ string) (*provisioning.Connection, error) {
	return g.conn, nil
}

type recordingConnectionFactory struct {
	built bool
}

func (f *recordingConnectionFactory) Types() []provisioning.ConnectionType { return nil }

func (f *recordingConnectionFactory) Build(context.Context, *provisioning.Connection) (connection.Connection, error) {
	f.built = true
	return nil, errors.New("connection build must not run while the tenant is pending deletion")
}

func (f *recordingConnectionFactory) Mutate(context.Context, runtime.Object) error { return nil }

func (f *recordingConnectionFactory) Validate(context.Context, runtime.Object) field.ErrorList {
	return nil
}

func TestPendingDeleteLock_RepositoryControllerStaysFrozen(t *testing.T) {
	frozen := frozenGitRepository()
	updated := retargetedRepository(frozen, nil)
	committed, err := admitRepositoryUpdate(t, updated, frozen, "")

	quota := &countingQuota{inner: quotas.NewFixedQuotaGetter(provisioning.QuotaStatus{})}
	quota.inner.(*quotas.FixedQuotaGetter).SetError(errors.New("quota lookup must not run while pending deletion"))
	rc := &RepositoryController{
		repos:       staticRepositoryGetter{repo: committed},
		logger:      logging.DefaultLogger.With("logger", loggerName),
		tracer:      tracing.InitializeTracerForTest(),
		quotaGetter: quota,
	}

	_, processErr := rc.process(pendingDeleteNamespace + "/" + committed.Name)
	require.Zero(t, quota.calls, "repository reconcile resumed sync setup after the pending-delete label was removed")
	require.NoError(t, processErr)
	require.Equal(t, originalGitURL, committed.URL())
	require.Equal(t, "true", committed.Labels[appcontroller.LabelPendingDelete])
	requirePendingDeleteRejection(t, err)
}

type recordingHealth struct {
	called bool
}

func (r *recordingHealth) ShouldCheckHealth(*provisioning.Connection) bool {
	r.called = true
	return false
}

func (r *recordingHealth) RefreshHealthWithPatchOps(context.Context, *provisioning.Connection) (ConnectionHealthResultWithPatchOps, error) {
	r.called = true
	return ConnectionHealthResultWithPatchOps{}, errors.New("health refresh must not run while the tenant is pending deletion")
}

func TestPendingDeleteLock_ConnectionControllerStaysFrozen(t *testing.T) {
	frozen := frozenGitHubConnection()
	updated := retargetedConnection(frozen, nil)
	committed, err := admitConnectionUpdate(t, updated, frozen, "")

	health := &recordingHealth{}
	factory := &recordingConnectionFactory{}
	cc := &ConnectionController{
		conns:             staticConnectionGetter{conn: committed},
		logger:            logging.DefaultLogger.With("logger", connectionLoggerName),
		tracer:            tracing.InitializeTracerForTest(),
		healthChecker:     health,
		connectionFactory: factory,
	}

	processErr := cc.process(context.Background(), pendingDeleteNamespace+"/"+committed.Name)
	require.False(t, health.called, "connection reconcile resumed after the pending-delete label was removed")
	require.False(t, factory.built)
	require.NoError(t, processErr)
	require.Equal(t, "200", committed.Spec.GitHub.InstallationID)
	require.Equal(t, "true", committed.Labels[appcontroller.LabelPendingDelete])
	requirePendingDeleteRejection(t, err)
}

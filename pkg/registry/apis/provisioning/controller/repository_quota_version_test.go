package controller

import (
	"context"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/grafana/grafana-app-sdk/logging"
	natsserver "github.com/nats-io/nats-server/v2/server"
	natsclient "github.com/nats-io/nats.go"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/generated/clientset/versioned/fake"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/infra/nats"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/informer"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/resourcewatch"
)

type busHarness struct {
	urls       []string
	subscriber nats.Subscriber
	client     *fake.Clientset
}

type busHarnessKey struct{}

// TestForgedWatchVersionCannotHideRepositoriesFromQuota publishes deletes for a
// real repository and for a name the API does not have yet, each with a resource
// version no list can supersede, from an unauthenticated client on the embedded
// bus. After the informer re-lists the API, both objects must still be counted
// and the namespace must still be over its repository cap. File writes go
// through GetHealthyRepository, which rejects a repository the controller has
// marked unhealthy for that reason, so reconcile must still force that health.
func TestForgedWatchVersionCannotHideRepositoriesFromQuota(t *testing.T) {
	const namespace = "stack-1"
	h, getter, checker := startRepositoryInformer(t, namespace,
		quotaRepo(namespace, "repo-a", true),
		quotaRepo(namespace, "repo-b", true),
	)

	require.Eventually(t, func() bool {
		names, cond := quotaSnapshot(t, getter, checker, namespace, 1)
		return slices.Equal(names, []string{"repo-a", "repo-b"}) &&
			cond.Reason == provisioning.ReasonQuotaExceeded &&
			cond.Status == metav1.ConditionFalse
	}, 5*time.Second, 10*time.Millisecond, "initial API list of two repositories must exceed a cap of one")
	pre := reconcileQuotaHealth(t, getter, namespace, "repo-a", 1)
	require.False(t, pre.Healthy, "two repositories against a cap of one must force the repository unhealthy before any forged notification")

	// Distinct versions, none of them a single sentinel a check could special-case.
	publishForged(t, h, resourcepb.WatchNotification_DELETED, namespace, "repo-b", math.MaxInt64)
	publishForged(t, h, resourcepb.WatchNotification_DELETED, namespace, "phantom", math.MaxInt64-1)

	// NotFound write-back must not be what clears the tombstone: the object is
	// not in the API yet, and the delete recorded by the bus has to lose to the
	// list that later contains it.
	_, err := getter.Get(context.Background(), namespace, "phantom")
	require.Error(t, err)
	require.NoError(t, h.client.Tracker().Add(quotaRepo(namespace, "phantom", true)))

	names, cond := waitForQuota(t, getter, checker, namespace, 1, func(names []string, cond metav1.Condition) bool {
		_, _ = getter.Get(context.Background(), namespace, "repo-b")
		return slices.Equal(names, []string{"phantom", "repo-a", "repo-b"}) &&
			cond.Reason == provisioning.ReasonQuotaExceeded &&
			cond.Status == metav1.ConditionFalse
	})

	health := reconcileQuotaHealth(t, getter, namespace, "repo-a", 1)
	require.False(t, health.Healthy, "namespace still over its repository cap must leave the repository unhealthy (names=%v condition=%s)", names, cond.Reason)
}

// TestForgedWatchVersionCannotPinExtraRepositories publishes an add for a name
// the API list never returns. The quota snapshot must stay at the one real
// repository, so the namespace is at its cap rather than over it, and reconcile
// must not force the repository unhealthy.
func TestForgedWatchVersionCannotPinExtraRepositories(t *testing.T) {
	const namespace = "stack-1"
	h, getter, checker := startRepositoryInformer(t, namespace,
		quotaRepo(namespace, "repo-a", false),
	)

	require.Eventually(t, func() bool {
		names, cond := quotaSnapshot(t, getter, checker, namespace, 1)
		return slices.Equal(names, []string{"repo-a"}) && cond.Reason == provisioning.ReasonQuotaReached
	}, 5*time.Second, 10*time.Millisecond, "one repository against a cap of one starts at the cap")

	publishForged(t, h, resourcepb.WatchNotification_ADDED, namespace, "fake-repo", math.MaxInt64-3)

	names, cond := waitForQuota(t, getter, checker, namespace, 1, func(names []string, cond metav1.Condition) bool {
		return slices.Equal(names, []string{"repo-a"}) &&
			cond.Reason == provisioning.ReasonQuotaReached &&
			cond.Status == metav1.ConditionTrue
	})

	health := reconcileQuotaHealth(t, getter, namespace, "repo-a", 1)
	require.True(t, health.Healthy, "a namespace at its repository cap must not be forced unhealthy (names=%v condition=%s/%s)", names, cond.Reason, cond.Status)
}

func startRepositoryInformer(t *testing.T, namespace string, repos ...*provisioning.Repository) (*busHarness, informer.RepositoryGetter, *RepositoryQuotaChecker) {
	t.Helper()
	h := startUnauthenticatedEmbeddedBus(t)
	objects := make([]runtime.Object, 0, len(repos))
	for _, repo := range repos {
		objects = append(objects, repo)
	}
	h.client = fake.NewClientset(objects...)

	// Short resync so a forged version has to survive repeated API lists, not
	// only the gap before the first one.
	source, getter := informer.NewRepositoryDeltaSource(h.subscriber, h.client, 20*time.Millisecond)
	reg, err := source.AddEventHandler(cache.ResourceEventHandlerFuncs{})
	require.NoError(t, err)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go source.Run(stop)
	require.Eventually(t, reg.HasSynced, 5*time.Second, 5*time.Millisecond)

	return h, getter, NewRepositoryQuotaChecker(getter)
}

func quotaSnapshot(t *testing.T, getter informer.RepositoryGetter, checker *RepositoryQuotaChecker, namespace string, maxRepos int64) ([]string, metav1.Condition) {
	t.Helper()
	repos, err := getter.List(context.Background(), namespace)
	require.NoError(t, err)
	names := make([]string, 0, len(repos))
	for _, repo := range repos {
		names = append(names, repo.Name)
	}
	slices.Sort(names)
	cond, err := checker.RepositoryQuotaConditions(context.Background(), namespace, provisioning.QuotaStatus{MaxRepositories: maxRepos})
	require.NoError(t, err)
	return names, cond
}

func waitForQuota(t *testing.T, getter informer.RepositoryGetter, checker *RepositoryQuotaChecker, namespace string, maxRepos int64, want func([]string, metav1.Condition) bool) ([]string, metav1.Condition) {
	t.Helper()
	// The live notification is applied asynchronously. Require the snapshot to
	// stay on the API list across several re-lists, so a forged version that
	// lands a moment later cannot pass the check and then change the count the
	// reconcile reads.
	deadline := time.Now().Add(3 * time.Second)
	var names []string
	var cond metav1.Condition
	stable := 0
	for {
		nextNames, nextCond := quotaSnapshot(t, getter, checker, namespace, maxRepos)
		if slices.Equal(nextNames, names) && nextCond.Reason == cond.Reason && nextCond.Status == cond.Status && len(names) > 0 {
			stable++
		} else {
			stable = 0
			names, cond = nextNames, nextCond
		}
		if stable >= 5 && want(names, cond) {
			return names, cond
		}
		if time.Now().After(deadline) {
			t.Fatalf("quota snapshot did not follow the API list after forged notifications: names=%v reason=%s status=%s message=%q", names, cond.Reason, cond.Status, cond.Message)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func quotaRepo(namespace, name string, blocked bool) *provisioning.Repository {
	cond := metav1.Condition{
		Type:               provisioning.ConditionTypeNamespaceQuota,
		Status:             metav1.ConditionTrue,
		Reason:             provisioning.ReasonQuotaReached,
		LastTransitionTime: metav1.Now(),
	}
	if blocked {
		cond.Status = metav1.ConditionFalse
		cond.Reason = provisioning.ReasonQuotaExceeded
		cond.Message = "namespace quota exceeded"
	}
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  namespace,
			Generation: 1,
		},
		Spec: provisioning.RepositorySpec{
			Type: provisioning.LocalRepositoryType,
			Sync: provisioning.SyncOptions{Enabled: false},
		},
		Status: provisioning.RepositoryStatus{
			ObservedGeneration: 1,
			Quota:              provisioning.QuotaStatus{MaxRepositories: 1},
			Health: provisioning.HealthStatus{
				Healthy: true,
				Checked: time.Now().UnixMilli(),
			},
			Conditions: []metav1.Condition{cond},
		},
	}
}

// reconcileQuotaHealth runs one repository reconcile against the informer's
// getter and returns the health the controller would persist. GetHealthyRepository
// refuses file writes when that health is not healthy.
func reconcileQuotaHealth(t *testing.T, getter informer.RepositoryGetter, namespace, name string, maxRepos int64) provisioning.HealthStatus {
	t.Helper()
	repo, err := getter.Get(context.Background(), namespace, name)
	require.NoError(t, err)

	mockRepo := repository.NewMockRepository(t)
	mockRepo.On("Config").Return(repo).Maybe()
	mockRepo.On("Test", mock.Anything).Return(&provisioning.TestResults{Success: true}, nil).Maybe()
	repoFactory := repository.NewMockFactory(t)
	repoFactory.On("Build", mock.Anything, mock.Anything).Return(mockRepo, nil).Maybe()

	healthMetrics := NewMockHealthMetricsRecorder(t)
	healthMetrics.EXPECT().RecordHealthCheck(mock.Anything, mock.Anything, mock.Anything).Maybe()
	patcher := &capturePatcher{}
	reg := prometheus.NewPedanticRegistry()
	rc := &RepositoryController{
		repos:            getter,
		quotaGetter:      quotas.NewFixedQuotaGetter(provisioning.QuotaStatus{MaxRepositories: maxRepos}),
		quotaChecker:     NewRepositoryQuotaChecker(getter),
		statusPatcher:    patcher,
		repoFactory:      repoFactory,
		healthChecker:    NewRepositoryHealthChecker(patcher, repository.NewTester(), healthMetrics),
		reconcileMetrics: registerReconcileErrorMetrics(reg),
		resyncInterval:   time.Minute,
		logger:           logging.DefaultLogger.With("logger", loggerName),
		tracer:           tracing.InitializeTracerForTest(),
	}
	_, err = rc.process(namespace + "/" + name)
	require.NoError(t, err)

	op, ok := patcher.findPatchOp("/status/health")
	if !ok {
		return repo.Status.Health
	}
	switch health := op["value"].(type) {
	case provisioning.HealthStatus:
		return health
	case *provisioning.HealthStatus:
		return *health
	default:
		t.Fatalf("health patch value has type %T", op["value"])
		return provisioning.HealthStatus{}
	}
}

func publishForged(t *testing.T, h *busHarness, kind resourcepb.WatchNotification_Type, namespace, name string, rv int64) {
	t.Helper()
	require.NotEmpty(t, h.urls)
	nc, err := natsclient.Connect(h.urls[0], natsclient.Name("unauthenticated-publisher"), natsclient.Timeout(2*time.Second))
	require.NoError(t, err)
	t.Cleanup(nc.Close)

	gvr := provisioning.RepositoryResourceInfo.GroupVersionResource()
	// Concrete namespace token. The informer is subscribed to the all-namespace
	// wildcard of the same subject, which matches this publish.
	subject := resourcewatch.Subject(gvr, namespace)
	payload, err := proto.Marshal(&resourcepb.WatchNotification{
		Type:            kind,
		Group:           gvr.Group,
		Resource:        gvr.Resource,
		Namespace:       namespace,
		Name:            name,
		ResourceVersion: rv,
	})
	require.NoError(t, err)
	delivered := make(chan struct{}, 1)
	own, err := nc.Subscribe(subject, func(*natsclient.Msg) {
		select {
		case delivered <- struct{}{}:
		default:
		}
	})
	require.NoError(t, err)
	require.NoError(t, nc.FlushTimeout(2*time.Second))
	require.NoError(t, nc.Publish(subject, payload))
	require.NoError(t, nc.FlushTimeout(2*time.Second))
	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatal("embedded bus accepted the connection but did not deliver the unauthenticated publish")
	}
	require.NoError(t, own.Unsubscribe())
	// Leave time for the informer callback and at least one re-list after it.
	time.Sleep(100 * time.Millisecond)
}

type natsRunner interface {
	StartAsync(context.Context) error
	AwaitRunning(context.Context) error
	StopAsync()
	AwaitTerminated(context.Context) error
}

func startUnauthenticatedEmbeddedBus(t *testing.T) *busHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	// Shipped defaults once the bus is turned on: embedded, loopback, no auth.
	cfg := setting.NewCfg()
	cfg.NATS = setting.NATSSettings{
		Enabled:       true,
		Mode:          setting.NATSModeEmbedded,
		ListenAddress: "127.0.0.1",
		ClientPort:    natsserver.RANDOM_PORT,
		ClusterPort:   natsserver.RANDOM_PORT,
		Auth:          setting.NATSAuthSettings{Mode: setting.NATSAuthModeNone},
	}
	server, err := nats.ProvideServer(cfg, nil, prometheus.NewRegistry())
	require.NoError(t, err)
	startNATSService(t, ctx, server)

	natsCfg := nats.ProvideNATSConfig(cfg, server)
	sub := nats.ProvideSubscriber(natsCfg, prometheus.NewRegistry())
	startNATSService(t, ctx, sub)
	return &busHarness{urls: natsCfg.URLs(), subscriber: sub}
}

func startNATSService(t *testing.T, ctx context.Context, svc natsRunner) {
	t.Helper()
	require.NoError(t, svc.StartAsync(ctx))
	require.NoError(t, svc.AwaitRunning(ctx))
	t.Cleanup(func() {
		svc.StopAsync()
		_ = svc.AwaitTerminated(context.Background())
	})
}

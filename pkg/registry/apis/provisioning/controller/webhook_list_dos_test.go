package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	listers "github.com/grafana/grafana/apps/provisioning/pkg/generated/listers/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	githubrepo "github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/informer"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
)

// TestRepositoryController_EndlessWebhookListBlocksOtherRepositories runs the
// repository controller with the single worker it ships with. The first
// repository's webhook registration talks to a host that answers "hook already
// exists" and then never ends the hook list. The second repository must still
// be reconciled. While the list is unbounded, the only worker never leaves the
// first repository.
func TestRepositoryController_EndlessWebhookListBlocksOtherRepositories(t *testing.T) {
	host := newControllerEndlessHookList()
	t.Cleanup(host.close)

	factory := githubrepo.ProvideFactory()
	ghClient, err := factory.New("owner", "repo", "placeholder-token", githubrepo.WithCustomServerURL(host.server.URL+"/owner/repo"))
	require.NoError(t, err)

	namespace := "default"
	hostile := newWebhookRepoObject(namespace, "hostile")
	other := newWebhookRepoObject(namespace, "other")

	otherStarted := make(chan struct{})
	var otherOnce atomic.Bool
	hostileStub := &hookRepoStub{
		cfg: hostile,
		createWebhook: func(ctx context.Context, url string, events []string, secret string) (repository.WebhookConfig, error) {
			return ghClient.CreateWebhook(ctx, url, events, secret)
		},
	}
	otherStub := &hookRepoStub{
		cfg:        other,
		hookErr:    repository.ErrUnauthorized,
		hookErrSet: true,
		createWebhook: func(ctx context.Context, url string, events []string, secret string) (repository.WebhookConfig, error) {
			if otherOnce.CompareAndSwap(false, true) {
				close(otherStarted)
			}
			return nil, repository.ErrUnauthorized
		},
	}

	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	require.NoError(t, indexer.Add(hostile))
	require.NoError(t, indexer.Add(other))
	repoGetter := informer.NewCachedRepositoryGetter(listers.NewRepositoryLister(indexer))

	patcher := &capturePatcher{}
	healthMetrics := NewMockHealthMetricsRecorder(t)
	healthMetrics.EXPECT().RecordHealthCheck(mock.Anything, mock.Anything, mock.Anything).Maybe()

	repoFactory := repository.NewMockFactory(t)
	repoFactory.EXPECT().Build(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, obj *provisioning.Repository) (repository.Repository, error) {
		if obj.GetName() == other.GetName() {
			return otherStub, nil
		}
		return hostileStub, nil
	}).Maybe()

	reg := prometheus.NewRegistry()
	rc := &RepositoryController{
		repos:            repoGetter,
		quotaGetter:      quotas.NewFixedQuotaGetter(provisioning.QuotaStatus{}),
		quotaChecker:     NewRepositoryQuotaChecker(repoGetter),
		healthChecker:    NewRepositoryHealthChecker(patcher, repository.NewTester(), healthMetrics),
		statusPatcher:    patcher,
		repoFactory:      repoFactory,
		jobs:             &mockJobsQueueStore{MockQueue: jobs.NewMockQueue(t), MockStore: jobs.NewMockStore(t)},
		logger:           logging.DefaultLogger.With("logger", loggerName),
		tracer:           tracing.InitializeTracerForTest(),
		reconcileMetrics: registerReconcileErrorMetrics(reg),
		drainTimeout:     time.Second,
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.DefaultTypedControllerRateLimiter[string](),
			workqueue.TypedRateLimitingQueueConfig[string]{Name: "webhook-list-dos"},
		),
	}
	rc.processFn = rc.process

	// Queue the hostile repository first. One worker must finish it before the other key runs.
	rc.queue.Add(namespace + "/" + hostile.GetName())
	rc.queue.Add(namespace + "/" + other.GetName())

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		host.close()
	})
	go rc.Run(ctx, 1, func() {}, func() {})

	select {
	case <-otherStarted:
		require.GreaterOrEqual(t, host.listCalls.Load(), int32(1), "the first repository must have listed hooks before the worker moved on")
		// Retries of the hostile repository may list again before this assertion runs.
		// The per-call cap is enforced by TestCreateWebhook_EndlessHookListStops.
		require.LessOrEqual(t, host.listCalls.Load(), int32(maxAttempts)*(100+1), "the worker moved on, but hook listing was still unbounded")
	case <-time.After(5 * time.Second):
		t.Fatalf("the other repository was not reconciled within 5s while the first repository was still listing hooks (%d ListHooks calls); one repository worker is stuck", host.listCalls.Load())
	}
}

func newWebhookRepoObject(namespace, name string) *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  namespace,
			Generation: 1,
		},
		Spec: provisioning.RepositorySpec{
			Type:      provisioning.GitHubRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
			Sync:      provisioning.SyncOptions{Enabled: false},
			Webhook:   &provisioning.WebhookConfig{BaseURL: "https://grafana.example"},
		},
		Status: provisioning.RepositoryStatus{
			ObservedGeneration: 0,
		},
	}
}

// controllerEndlessHookList speaks the GitHub hook API the real client uses.
// See apps/provisioning/pkg/repository/github/webhook_list_limit_test.go for the
// same response shape.
type controllerEndlessHookList struct {
	server    *httptest.Server
	listCalls atomic.Int32
}

func newControllerEndlessHookList() *controllerEndlessHookList {
	h := &controllerEndlessHookList{}
	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v3/repos/owner/repo/hooks" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": "Validation Failed",
				"errors": []map[string]string{{
					"resource": "Hook",
					"code":     "custom",
					"message":  "Hook already exists on this repository",
				}},
			})
		case http.MethodGet:
			n := h.listCalls.Add(1)
			page := 1
			if _, err := fmt.Sscan(r.URL.Query().Get("page"), &page); err != nil || page < 1 {
				page = 1
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Link", fmt.Sprintf(
				`<%s/api/v3/repos/owner/repo/hooks?page=%d&per_page=100>; rel="next"`,
				h.server.URL, page+1,
			))
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id":     n,
				"config": map[string]string{"url": "https://not-the-grafana-webhook.example/hook"},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	return h
}

func (h *controllerEndlessHookList) close() {
	if h.server != nil {
		h.server.Close()
		h.server = nil
	}
}

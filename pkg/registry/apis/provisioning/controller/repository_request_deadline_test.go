package controller

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/tracing"
)

// TestRepositoryController_SingleWorkerDoesNotStayInHungGitHubMetadata is the
// reconcile path an organization administrator reaches by saving a GitHub
// repository whose branch is empty and whose host accepts the connection
// without answering. Production starts this controller with one worker, and
// process builds its context from context.Background, so the hung metadata
// call has to return and the other namespace's repository has to be reconciled.
func TestRepositoryController_SingleWorkerDoesNotStayInHungGitHubMetadata(t *testing.T) {
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("NO_PROXY", "127.0.0.1")

	remote := startSilentHTTPServer(t)
	blockerCfg := githubRepo("stacks-123", "hung", remote.URL)
	mockGit := git.NewMockGitRepository(t)
	mockGit.EXPECT().URL().Return(remote.URL).Maybe()
	blocker, err := github.NewRepository(context.Background(), blockerCfg, mockGit, github.ProvideFactory(), common.RawSecureValue(""))
	require.NoError(t, err)

	victimCfg := githubRepo("stacks-456", "other", "https://github.com/example/other")
	victimStarted := make(chan struct{})
	factory := &routingRepositoryFactory{
		blockerName:   blockerCfg.GetName(),
		blocker:       blocker,
		victimStarted: victimStarted,
	}
	repos := mapGetter{items: map[string]*provisioning.Repository{
		"stacks-123/hung":  blockerCfg,
		"stacks-456/other": victimCfg,
	}}
	reg := prometheus.NewRegistry()
	rc := NewRepositoryController(
		nil,
		repos,
		factory,
		nil,
		nil,
		nil,
		nil,
		NewRepositoryHealthChecker(nopStatusPatcher{}, repository.NewTester(), nopHealthMetrics{}),
		nopStatusPatcher{},
		reg,
		tracing.NewNoopTracerService(),
		1,
		time.Minute,
		time.Second,
		time.Second,
		quotas.NewFixedQuotaGetter(provisioning.QuotaStatus{}),
		NewRepositoryQuotaChecker(repos),
		repository.IncrementalSyncPolicy{},
		time.Hour,
		false,
	)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	started := make(chan struct{})
	go rc.Run(ctx, 1, func() { close(started) }, func() {})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("repository controller worker did not start")
	}

	rc.EventHandler().AddFunc(blockerCfg, false)
	rc.EventHandler().AddFunc(victimCfg, false)

	select {
	case <-remote.requested:
	case <-victimStarted:
		t.Fatal("second namespace was reconciled before the hung repository contacted its host")
	case <-time.After(5 * time.Second):
		t.Fatal("reconcile never called the GitHub client")
	}
	select {
	case <-victimStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the only repository worker stayed inside the hung GitHub metadata call and did not reconcile another namespace")
	}
}

func githubRepo(namespace, name, repoURL string) *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:  namespace,
			Name:       name,
			Generation: 1,
		},
		Spec: provisioning.RepositorySpec{
			Type: provisioning.GitHubRepositoryType,
			GitHub: &provisioning.GitHubRepositoryConfig{
				URL: repoURL,
			},
		},
	}
}

type mapGetter struct {
	items map[string]*provisioning.Repository
}

func (g mapGetter) Get(_ context.Context, namespace, name string) (*provisioning.Repository, error) {
	item, ok := g.items[namespace+"/"+name]
	if !ok {
		return nil, errors.New("repository not found")
	}
	return item, nil
}

func (g mapGetter) List(context.Context, string) ([]*provisioning.Repository, error) {
	return nil, nil
}

type routingRepositoryFactory struct {
	blockerName   string
	blocker       repository.Repository
	victimStarted chan struct{}
}

func (f *routingRepositoryFactory) Types() []provisioning.RepositoryType { return nil }

func (f *routingRepositoryFactory) Build(_ context.Context, repo *provisioning.Repository) (repository.Repository, error) {
	if repo.GetName() == f.blockerName {
		return f.blocker, nil
	}
	select {
	case <-f.victimStarted:
	default:
		close(f.victimStarted)
	}
	return immediateBranchRepo{cfg: repo}, nil
}

func (f *routingRepositoryFactory) Mutate(context.Context, runtime.Object, runtime.Object) error {
	return nil
}

func (f *routingRepositoryFactory) Validate(context.Context, runtime.Object) field.ErrorList {
	return nil
}

type immediateBranchRepo struct {
	cfg *provisioning.Repository
}

func (r immediateBranchRepo) Config() *provisioning.Repository { return r.cfg }

func (r immediateBranchRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{Success: true}, nil
}

func (r immediateBranchRepo) GetCurrentBranch() string { return "" }

func (r immediateBranchRepo) GetDefaultBranch(context.Context) (string, error) {
	return "", errors.New("stopped")
}

func (r immediateBranchRepo) SetBranch(string) {}

type nopStatusPatcher struct{}

func (nopStatusPatcher) Patch(context.Context, *provisioning.Repository, ...map[string]interface{}) error {
	return nil
}

type nopHealthMetrics struct{}

func (nopHealthMetrics) RecordHealthCheck(string, string, float64) {}

type silentHTTPServer struct {
	URL       string
	requested chan struct{}
}

func startSilentHTTPServer(t *testing.T) *silentHTTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &silentHTTPServer{
		URL:       "http://" + ln.Addr().String() + "/owner/repo",
		requested: make(chan struct{}),
	}
	var once sync.Once
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			go func(conn net.Conn) {
				buf := make([]byte, 1)
				if _, err := conn.Read(buf); err == nil {
					once.Do(func() { close(server.requested) })
				}
				_, _ = readUntilClosed(conn)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	return server
}

func readUntilClosed(conn net.Conn) (int, error) {
	buf := make([]byte, 1024)
	total := 0
	for {
		n, err := conn.Read(buf)
		total += n
		if err != nil {
			return total, err
		}
	}
}

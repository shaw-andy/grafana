package supportbundlesimpl

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/supportbundles"
	"github.com/grafana/grafana/pkg/services/supportbundles/bundleregistry"
	"github.com/grafana/grafana/pkg/services/user"
)

// TestStartBundleWorkDoesNotLeaveCollectorRunningAfterCancel is the bundle
// worker half of the folder-statistics walk. startBundleWork runs collectors
// on a goroutine and returns when ctx is cancelled. The goroutine must exit
// too: once this function has taken the cancelled branch, a later send on the
// result channel has no receiver.
func TestStartBundleWorkDoesNotLeaveCollectorRunningAfterCancel(t *testing.T) {
	s := &Service{
		log:            log.New("test"),
		bundleRegistry: bundleregistry.ProvideService(),
		store:          newStore(kvstore.NewFakeKVStore()),
		tracer:         tracing.InitializeTracerForTest(),
	}
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	started := make(chan struct{})
	release := make(chan struct{})
	s.bundleRegistry.RegisterSupportItemCollector(supportbundles.Collector{
		UID:     "folder-stats",
		Default: true,
		Fn: func(ctx context.Context) (*supportbundles.SupportItem, error) {
			close(started)
			// Stay inside the collector until the caller has observed
			// startBundleWork return. Watching ctx is not enough: the send
			// back to startBundleWork happens after that return.
			<-ctx.Done()
			<-release
			return nil, ctx.Err()
		},
	})

	created, err := s.store.Create(context.Background(), &user.SignedInUser{UserID: 1, Login: "admin"})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan struct{})
	go func() {
		s.startBundleWork(ctx, []string{"folder-stats"}, created.UID)
		close(returned)
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("collector was not started")
	}
	cancel()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("startBundleWork did not return after its context was cancelled")
	}
	close(release)
}

func TestBundleIncludesExplicitFolderStatsCollector(t *testing.T) {
	s := &Service{
		log:            log.New("test"),
		bundleRegistry: bundleregistry.ProvideService(),
		store:          newStore(kvstore.NewFakeKVStore()),
		tracer:         tracing.InitializeTracerForTest(),
	}
	called := make(chan struct{})
	s.bundleRegistry.RegisterSupportItemCollector(supportbundles.Collector{
		UID:               "folder-stats",
		IncludedByDefault: false,
		Default:           true,
		Fn: func(context.Context) (*supportbundles.SupportItem, error) {
			close(called)
			return &supportbundles.SupportItem{Filename: "folders.json", FileBytes: []byte("{}")}, nil
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := s.bundle(ctx, []string{"folder-stats"}, "bundle")
	require.NoError(t, err)
	select {
	case <-called:
	default:
		t.Fatal("requesting the folder-stats collector did not run it")
	}
}

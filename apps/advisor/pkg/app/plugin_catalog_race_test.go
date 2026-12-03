package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-app-sdk/logging"
	advisorv0alpha1 "github.com/grafana/grafana/apps/advisor/pkg/apis/advisor/v0alpha1"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks/plugincheck"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/repo"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginchecker"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
)

const catalogRaceChildEnv = "ADVISOR_CATALOG_RACE_CHILD"

// TestConcurrentPluginCatalogDoesNotExitProcess runs the two admission
// operations that rebuild the plugin catalog: creating a plugin check
// (processCheck) and retrying one (processCheckRetry). app.New keeps a single
// plugin check for the process and both operations call its Init. Init
// publishes the catalog by writing one map on that check.
//
// Overlapping runs must not exit the process. In the Go version this module
// builds with, a concurrent map write is a fatal error that terminates the
// process, and recover does not stop it. The child exits while the shared map
// is still filled in place. It stays up once each run publishes only a fully
// built catalog, or the same lock covers every read and write of that map,
// including the reads Steps makes for that run.
//
// The scheduler's createChecks is not called here. It creates Check objects
// through the same admission validator, which calls processCheck on this same
// check. The datasource check is not covered: its Init replaces its cache map
// in one assignment and later fills that cache under a mutex.
func TestConcurrentPluginCatalogDoesNotExitProcess(t *testing.T) {
	if os.Getenv(catalogRaceChildEnv) == "1" {
		if runtime.GOMAXPROCS(0) < 4 {
			runtime.GOMAXPROCS(4)
		}
		runConcurrentPluginCatalog(t)
		fmt.Println("catalog checks completed")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConcurrentPluginCatalogDoesNotExitProcess$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), catalogRaceChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("concurrent plugin checks did not finish before the timeout\n%s", out)
	}
	if err != nil || !bytes.Contains(out, []byte("catalog checks completed")) {
		t.Fatalf("concurrent plugin check runs exited the process\nerror: %v\n%s", err, out)
	}
}

func runConcurrentPluginCatalog(t *testing.T) {
	t.Helper()
	const installedPluginID = "installed"
	const runners = 3

	store := &staticPluginStore{plugins: []pluginstore.Plugin{{
		JSONData: plugins.JSONData{
			ID:   installedPluginID,
			Name: "Installed",
			Info: plugins.Info{Version: "1.0.0"},
		},
	}}}
	catalog := make([]repo.PluginInfo, 0, 4097)
	catalog = append(catalog, repo.PluginInfo{Slug: installedPluginID, Status: "deprecated", Version: "1.0.0"})
	for i := 0; i < 4096; i++ {
		catalog = append(catalog, repo.PluginInfo{Slug: fmt.Sprintf("plugin-%d", i), Status: "active", Version: "1.0.0"})
	}

	repos := &swapPluginRepo{}
	// One check for the process. app.New stores this object once and the
	// admission validator resolves every plugin Check onto it.
	shared := plugincheck.New(store, repos, updatablePlugins{}, noopErrorResolver{}, "10.0.0")
	checkMap := map[string]checks.Check{shared.ID(): shared}

	for round := 0; round < 8; round++ {
		lookup := pluginCheckObject("lookup")
		lookup.SetLabels(map[string]string{checks.TypeLabel: plugincheck.CheckID})
		resolved, err := getCheck(lookup, checkMap)
		if err != nil {
			t.Fatal(err)
		}
		if resolved != shared {
			t.Fatal("plugin check resolved for a second object is not the process-wide check")
		}

		repos.current = &gatingPluginRepo{need: runners, release: make(chan struct{}), plugins: catalog}

		creates := []*advisorv0alpha1.Check{
			pluginCheckObject(fmt.Sprintf("create-a-%d", round)),
			pluginCheckObject(fmt.Sprintf("create-b-%d", round)),
		}
		retry := pluginCheckObject(fmt.Sprintf("retry-%d", round))
		retry.SetAnnotations(map[string]string{
			checks.StatusAnnotation: checks.StatusAnnotationProcessed,
			checks.RetryAnnotation:  installedPluginID,
		})

		var wg sync.WaitGroup
		errCh := make(chan error, runners)
		for _, obj := range creates {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errCh <- processCheck(context.Background(), logging.DefaultLogger, &mockClient{res: obj}, &mockTypesClient{}, obj, shared)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- processCheckRetry(context.Background(), logging.DefaultLogger, &mockClient{res: retry}, &mockTypesClient{}, retry, shared)
		}()
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		for _, obj := range append(creates, retry) {
			if !reportHasDeprecation(obj, installedPluginID) {
				t.Fatalf("round %d: check %s did not record the deprecation from its catalog", round, obj.GetName())
			}
		}
	}
}

func pluginCheckObject(name string) *advisorv0alpha1.Check {
	obj := &advisorv0alpha1.Check{}
	obj.SetName(name)
	obj.SetNamespace("org-1")
	return obj
}

func reportHasDeprecation(obj *advisorv0alpha1.Check, itemID string) bool {
	for _, failure := range obj.Status.Report.Failures {
		if failure.StepID == plugincheck.DeprecationStepID && failure.ItemID == itemID {
			return true
		}
	}
	return false
}

// swapPluginRepo is the repository stored on the shared check. Each round
// installs a new gate before the runs start.
type swapPluginRepo struct {
	current checks.PluginInfoGetter
}

func (s *swapPluginRepo) GetPluginsInfo(ctx context.Context, options repo.GetPluginsInfoOptions, compatOpts repo.CompatOpts) ([]repo.PluginInfo, error) {
	return s.current.GetPluginsInfo(ctx, options, compatOpts)
}

// gatingPluginRepo blocks until every overlapping check run has entered
// GetPluginsInfo, then returns the same catalog to all of them so their
// catalog writes start together.
type gatingPluginRepo struct {
	mu       sync.Mutex
	waiting  int
	need     int
	release  chan struct{}
	plugins  []repo.PluginInfo
	released bool
}

func (g *gatingPluginRepo) GetPluginsInfo(context.Context, repo.GetPluginsInfoOptions, repo.CompatOpts) ([]repo.PluginInfo, error) {
	g.mu.Lock()
	g.waiting++
	if g.waiting == g.need && !g.released {
		g.released = true
		close(g.release)
	}
	g.mu.Unlock()
	<-g.release
	return g.plugins, nil
}

type staticPluginStore struct {
	pluginstore.Store
	plugins []pluginstore.Plugin
}

func (s *staticPluginStore) Plugins(context.Context, ...plugins.Type) []pluginstore.Plugin {
	return s.plugins
}

func (s *staticPluginStore) Plugin(context.Context, string) (pluginstore.Plugin, bool) {
	if len(s.plugins) == 0 {
		return pluginstore.Plugin{}, false
	}
	return s.plugins[0], true
}

type updatablePlugins struct{}

func (updatablePlugins) IsUpdatable(context.Context, pluginstore.Plugin) bool { return true }

func (updatablePlugins) CanUpdate(string, string, string, bool) bool { return false }

type noopErrorResolver struct{}

func (noopErrorResolver) PluginErrors(context.Context) []*plugins.Error { return nil }

func (noopErrorResolver) PluginError(context.Context, string) *plugins.Error { return nil }

var _ pluginchecker.PluginUpdateChecker = updatablePlugins{}
var _ plugins.ErrorResolver = noopErrorResolver{}

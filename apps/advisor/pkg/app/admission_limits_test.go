package app

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"

	sdkapp "github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	advisorapi "github.com/grafana/grafana/apps/advisor/pkg/apis"
	advisorv0alpha1 "github.com/grafana/grafana/apps/advisor/pkg/apis/advisor/v0alpha1"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checkregistry"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks/authchecks"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks/configchecks"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks/datasourcecheck"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks/instancechecks"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks/plugincheck"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/repo"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
)

// These tests are the spec for bounding advisor check execution.
//
// Admission for Check create and for Check update (retry) must share one
// worker pool of at most maxConcurrentAdvisorChecks, and each accepted check
// must stop within advisorCheckTimeout of admission returning. The scheduler
// creates checks through this same admission create path (checkscheduler
// createChecks calls the apiserver, which calls App.Validate); it does not
// run checks on its own.
//
// A create or retry that does not fit must be rejected or left queued. It
// must not start another goroutine that runs the check.
const (
	maxConcurrentAdvisorChecks = 10
	advisorCheckTimeout        = 3 * time.Second
	attackOrgNamespace         = "org-2"
	attackOrgID                = int64(2)
)

// TestDatasourceCheckCreatesAreBounded drives admission create for data
// source checks. Each check lists that organization's data sources and calls
// the health checker. More creates than the pool must not all run at once.
func TestDatasourceCheckCreatesAreBounded(t *testing.T) {
	flight, advisor := startAdvisor(t, 1)
	const creates = maxConcurrentAdvisorChecks * 2
	done := submitCreates(advisor, datasourcecheck.CheckID, creates)

	waitForAdmissionWork(t, flight, creates)
	snap := flight.snapshot()
	require.LessOrEqual(t, snap.peak, maxConcurrentAdvisorChecks,
		"data source check creates started %d concurrent health checks; the shared pool allows %d",
		snap.peak, maxConcurrentAdvisorChecks)
	require.Greater(t, snap.peak, 0, "admission create never reached data source health checks")
	require.Contains(t, flight.orgIDs(), attackOrgID, "checks did not run as the organization from the check namespace")
	finish(t, flight, done)
}

// TestDatasourceCheckRetriesAreBounded drives admission update. A changed
// retry annotation must use the same pool as creates.
func TestDatasourceCheckRetriesAreBounded(t *testing.T) {
	flight, advisor := startAdvisor(t, 1)
	const retries = maxConcurrentAdvisorChecks * 2
	done := submitRetries(advisor, datasourcecheck.CheckID, retries)

	waitForAdmissionWork(t, flight, retries)
	snap := flight.snapshot()
	require.LessOrEqual(t, snap.peak, maxConcurrentAdvisorChecks,
		"data source check retries started %d concurrent health checks; the shared pool allows %d",
		snap.peak, maxConcurrentAdvisorChecks)
	require.Greater(t, snap.peak, 0, "admission retry never reached data source health checks")
	finish(t, flight, done)
}

// TestCreateAndRetryShareOnePool fills the pool with creates, then issues
// retries. In-flight create and retry work together must stay within the pool.
func TestCreateAndRetryShareOnePool(t *testing.T) {
	flight, advisor := startAdvisor(t, 1)
	const each = maxConcurrentAdvisorChecks
	doneCreate := submitCreates(advisor, datasourcecheck.CheckID, each)
	doneRetry := submitRetries(advisor, datasourcecheck.CheckID, each)

	waitForAdmissionWork(t, flight, each+each)
	snap := flight.snapshot()
	require.LessOrEqual(t, snap.peak, maxConcurrentAdvisorChecks,
		"creates and retries together started %d concurrent health checks; they must share one pool of %d",
		snap.peak, maxConcurrentAdvisorChecks)
	require.Greater(t, snap.peak, 0, "admission never reached data source health checks")
	finish(t, flight, doneCreate, doneRetry)
}

// TestOtherCheckTypesShareTheCreatePool covers plugin, SSO setting, config,
// and instance checks. Admission starts the same background work for every
// registered check type.
func TestOtherCheckTypesShareTheCreatePool(t *testing.T) {
	flight, advisor := startAdvisor(t, 1)
	types := otherCheckIDs()
	const each = maxConcurrentAdvisorChecks
	var dones []<-chan struct{}
	for _, checkType := range types {
		dones = append(dones, submitCreates(advisor, checkType, each))
	}

	waitForAdmissionWork(t, flight, len(types)*each)
	snap := flight.snapshot()
	require.LessOrEqual(t, snap.peak, maxConcurrentAdvisorChecks,
		"non-datasource creates started %d concurrent checks; they must share the pool of %d",
		snap.peak, maxConcurrentAdvisorChecks)
	require.Greater(t, snap.peak, 0, "admission create never ran the other check types")
	finish(t, flight, dones...)
}

// TestOtherCheckTypesShareTheRetryPool is the retry side of plugin, SSO
// setting, config, and instance checks.
func TestOtherCheckTypesShareTheRetryPool(t *testing.T) {
	flight, advisor := startAdvisor(t, 1)
	types := otherCheckIDs()
	const each = maxConcurrentAdvisorChecks
	var dones []<-chan struct{}
	for _, checkType := range types {
		dones = append(dones, submitRetries(advisor, checkType, each))
	}

	waitForAdmissionWork(t, flight, len(types)*each)
	snap := flight.snapshot()
	require.LessOrEqual(t, snap.peak, maxConcurrentAdvisorChecks,
		"non-datasource retries started %d concurrent checks; they must share the pool of %d",
		snap.peak, maxConcurrentAdvisorChecks)
	require.Greater(t, snap.peak, 0, "admission retry never ran the other check types")
	finish(t, flight, dones...)
}

// TestDatasourceCheckCreateStopsAfterAdmissionReturns cancels the admission
// request as soon as the check is running. The check must stop within
// advisorCheckTimeout. Work that keeps an uncancellable context with no
// deadline fails this test.
func TestDatasourceCheckCreateStopsAfterAdmissionReturns(t *testing.T) {
	assertCheckStopsAfterAdmission(t, datasourcecheck.CheckID, resource.AdmissionActionCreate)
}

// TestDatasourceCheckRetryStopsAfterAdmissionReturns is the same deadline for
// a data source check retry.
func TestDatasourceCheckRetryStopsAfterAdmissionReturns(t *testing.T) {
	assertCheckStopsAfterAdmission(t, datasourcecheck.CheckID, resource.AdmissionActionUpdate)
}

// TestPluginCheckCreateStopsAfterAdmissionReturns applies the same deadline
// to a non-datasource check. The deadline has to wrap admission, not only the
// data source health step.
func TestPluginCheckCreateStopsAfterAdmissionReturns(t *testing.T) {
	assertCheckStopsAfterAdmission(t, plugincheck.CheckID, resource.AdmissionActionCreate)
}

// TestPluginCheckRetryStopsAfterAdmissionReturns is the retry deadline for a
// non-datasource check.
func TestPluginCheckRetryStopsAfterAdmissionReturns(t *testing.T) {
	assertCheckStopsAfterAdmission(t, plugincheck.CheckID, resource.AdmissionActionUpdate)
}

func otherCheckIDs() []string {
	return []string{plugincheck.CheckID, authchecks.CheckID, configchecks.CheckID, instancechecks.CheckID}
}

func assertCheckStopsAfterAdmission(t *testing.T, checkType string, action resource.AdmissionAction) {
	t.Helper()

	// The flight is not released. The health check or check body returns only
	// when the context the check was given is cancelled.
	flight, advisor := startAdvisor(t, 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	obj := newCheckObject("check-timeout", checkType)
	req := admissionRequest(action, obj)
	if action == resource.AdmissionActionUpdate {
		prepareRetry(obj, "retry-item")
		old := newCheckObject("check-timeout", checkType)
		old.SetAnnotations(map[string]string{checks.StatusAnnotation: checks.StatusAnnotationProcessed})
		req.OldObject = old
	}

	done := make(chan error, 1)
	go func() {
		done <- advisor.Validate(ctx, req)
	}()
	select {
	case err := <-done:
		require.NoError(t, err, "a single check must be accepted when the pool is idle")
	case <-time.After(2 * time.Second):
		t.Fatal("admission did not return while the check was still running")
	}

	require.Eventually(t, func() bool { return flight.snapshot().current > 0 }, 2*time.Second, 10*time.Millisecond,
		"check never started its background work")
	cancel()

	require.Eventually(t, func() bool { return flight.snapshot().current == 0 }, advisorCheckTimeout+time.Second, 20*time.Millisecond,
		"check was still running %s after admission returned and the request context was cancelled", advisorCheckTimeout)
}

func submitCreates(advisor sdkapp.App, checkType string, n int) <-chan struct{} {
	return submitAll(n, func(i int) error {
		obj := newCheckObject(fmt.Sprintf("check-%s-%d", checkType, i), checkType)
		return advisor.Validate(context.Background(), admissionRequest(resource.AdmissionActionCreate, obj))
	})
}

func submitRetries(advisor sdkapp.App, checkType string, n int) <-chan struct{} {
	return submitAll(n, func(i int) error {
		name := fmt.Sprintf("retry-%s-%d", checkType, i)
		obj := newCheckObject(name, checkType)
		prepareRetry(obj, fmt.Sprintf("retry-item-%s-%d", checkType, i))
		old := newCheckObject(name, checkType)
		old.SetAnnotations(map[string]string{checks.StatusAnnotation: checks.StatusAnnotationProcessed})
		req := admissionRequest(resource.AdmissionActionUpdate, obj)
		req.OldObject = old
		return advisor.Validate(context.Background(), req)
	})
}

func prepareRetry(obj *advisorv0alpha1.Check, item string) {
	obj.SetAnnotations(map[string]string{
		checks.StatusAnnotation: checks.StatusAnnotationProcessed,
		checks.RetryAnnotation:  item,
	})
}

// submitAll starts every admission call and returns a channel that is closed
// when they have all returned. A full pool may reject a call or leave it
// blocked until a worker is free; both are allowed.
func submitAll(n int, fn func(i int) error) <-chan struct{} {
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = fn(i)
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	return done
}

// waitForAdmissionWork returns once unbounded work is already visible, or
// once in-flight work has stayed within the pool long enough to show that
// the extra calls were rejected or queued.
func waitForAdmissionWork(t *testing.T, flight *flightRecorder, submitted int) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var underSince time.Time
	for time.Now().Before(deadline) {
		snap := flight.snapshot()
		if snap.entered >= submitted {
			return
		}
		if snap.peak > maxConcurrentAdvisorChecks {
			return
		}
		if snap.current > 0 && snap.current <= maxConcurrentAdvisorChecks {
			if underSince.IsZero() {
				underSince = time.Now()
			}
			if time.Since(underSince) > 750*time.Millisecond {
				return
			}
		} else {
			underSince = time.Time{}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("admission work did not start or settle: %+v", flight.snapshot())
}

func finish(t *testing.T, flight *flightRecorder, dones ...<-chan struct{}) {
	t.Helper()
	flight.release()
	for _, done := range dones {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("admission calls did not return after in-flight checks were released")
		}
	}
}

func admissionRequest(action resource.AdmissionAction, obj resource.Object) *sdkapp.AdmissionRequest {
	kind := advisorv0alpha1.CheckKind()
	return &sdkapp.AdmissionRequest{
		Action:  action,
		Group:   kind.Group(),
		Version: kind.Version(),
		Kind:    kind.Kind(),
		Object:  obj,
	}
}

func newCheckObject(name, checkType string) *advisorv0alpha1.Check {
	obj := &advisorv0alpha1.Check{}
	obj.SetName(name)
	obj.SetNamespace(attackOrgNamespace)
	obj.SetLabels(map[string]string{checks.TypeLabel: checkType})
	return obj
}

func startAdvisor(t *testing.T, datasourcesPerCheck int) (*flightRecorder, sdkapp.App) {
	t.Helper()
	flight := newFlightRecorder()
	t.Cleanup(flight.release)

	ds := &orgDataSources{perCheck: datasourcesPerCheck, flight: flight}
	store := newObjectStore()
	srv := httptest.NewServer(store)
	t.Cleanup(srv.Close)

	health := &blockingHealth{flight: flight}
	registry := &staticRegistry{list: []checks.Check{
		datasourcecheck.New(ds, backendPluginStore{}, noopPluginRepo{}, "test", health),
		newBlockingCheck(plugincheck.CheckID, flight),
		newBlockingCheck(authchecks.CheckID, flight),
		newBlockingCheck(configchecks.CheckID, flight),
		newBlockingCheck(instancechecks.CheckID, flight),
	}}

	built, err := New(sdkapp.Config{
		KubeConfig: rest.Config{
			Host:    srv.URL,
			QPS:     1000,
			Burst:   1000,
			Timeout: 5 * time.Second,
			TLSClientConfig: rest.TLSClientConfig{
				Insecure: true,
			},
		},
		ManifestData: *advisorapi.LocalManifest().ManifestData,
		SpecificConfig: checkregistry.AdvisorAppConfig{
			CheckRegistry: registry,
			PluginConfig:  map[string]string{},
		},
	})
	require.NoError(t, err)
	return flight, built
}

// objectStore answers the Check and CheckType reads that processCheck performs
// after admission has returned. Bodies are written with the app-sdk codec.
type objectStore struct{}

func newObjectStore() *objectStore {
	return &objectStore{}
}

func (s *objectStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := lastPathSegment(r.URL.Path)
	w.Header().Set("Content-Type", "application/json")

	switch {
	case strings.Contains(r.URL.Path, "/checktypes/"):
		obj := &advisorv0alpha1.CheckType{}
		obj.SetName(name)
		obj.SetNamespace(attackOrgNamespace)
		writeObject(w, advisorv0alpha1.CheckTypeKind(), obj)
	case strings.Contains(r.URL.Path, "/checks/"):
		obj := &advisorv0alpha1.Check{}
		obj.SetName(name)
		obj.SetNamespace(attackOrgNamespace)
		obj.SetLabels(map[string]string{checks.TypeLabel: datasourcecheck.CheckID})
		// Retry processing waits until the stored object carries the same
		// retry annotation admission already accepted.
		if item, ok := retryItemForName(name); ok {
			obj.SetAnnotations(map[string]string{
				checks.StatusAnnotation: checks.StatusAnnotationProcessed,
				checks.RetryAnnotation:  item,
			})
		}
		writeObject(w, advisorv0alpha1.CheckKind(), obj)
	default:
		http.NotFound(w, r)
	}
}

// retryItemForName mirrors the names submitRetries and the timeout tests use.
func retryItemForName(name string) (string, bool) {
	if name == "check-timeout" {
		return "retry-item", true
	}
	rest, ok := strings.CutPrefix(name, "retry-")
	if !ok {
		return "", false
	}
	return "retry-item-" + rest, true
}

func writeObject(w http.ResponseWriter, kind resource.Kind, obj resource.Object) {
	var buf bytes.Buffer
	if err := kind.Codec(resource.KindEncodingJSON).Write(&buf, obj); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func lastPathSegment(path string) string {
	path = strings.TrimSuffix(path, "/")
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[i+1:]
	}
	return path
}

// flightRecorder counts check work running at the same time. Data source
// checks record each health check. Other check types record the Items or Item
// call, which is where that check's background work starts.
type flightRecorder struct {
	mu        sync.Mutex
	current   int
	peak      int
	entered   int
	orgs      map[int64]struct{}
	releaseCh chan struct{}
	once      sync.Once
}

func newFlightRecorder() *flightRecorder {
	return &flightRecorder{
		orgs:      map[int64]struct{}{},
		releaseCh: make(chan struct{}),
	}
}

func (f *flightRecorder) enter() {
	f.mu.Lock()
	f.current++
	f.entered++
	if f.current > f.peak {
		f.peak = f.current
	}
	f.mu.Unlock()
}

func (f *flightRecorder) leave() {
	f.mu.Lock()
	if f.current > 0 {
		f.current--
	}
	f.mu.Unlock()
}

func (f *flightRecorder) noteOrg(orgID int64) {
	f.mu.Lock()
	f.orgs[orgID] = struct{}{}
	f.mu.Unlock()
}

func (f *flightRecorder) orgIDs() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]int64, 0, len(f.orgs))
	for id := range f.orgs {
		out = append(out, id)
	}
	return out
}

func (f *flightRecorder) wait(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-f.releaseCh:
	}
}

func (f *flightRecorder) release() {
	f.once.Do(func() { close(f.releaseCh) })
}

type flightSnap struct {
	current int
	peak    int
	entered int
}

func (f *flightRecorder) snapshot() flightSnap {
	f.mu.Lock()
	defer f.mu.Unlock()
	return flightSnap{current: f.current, peak: f.peak, entered: f.entered}
}

// blockingHealth is the HealthChecker a data source check calls for every
// backend data source. Production wires this to plugins.Client.CheckHealth.
type blockingHealth struct {
	flight *flightRecorder
}

func (h *blockingHealth) Init(context.Context) error { return nil }

func (h *blockingHealth) CheckHealth(ctx context.Context, _ *datasources.DataSource) (*backend.CheckHealthResult, error) {
	h.flight.enter()
	defer h.flight.leave()
	h.flight.wait(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &backend.CheckHealthResult{Status: backend.HealthStatusOk}, nil
}

// orgDataSources serves the list and single-item reads the data source check
// makes while it is running.
type orgDataSources struct {
	perCheck int
	flight   *flightRecorder
	next     atomic.Int64
}

func (o *orgDataSources) GetDataSources(_ context.Context, query *datasources.GetDataSourcesQuery) ([]*datasources.DataSource, error) {
	o.flight.noteOrg(query.OrgID)
	n := o.next.Add(1)
	out := make([]*datasources.DataSource, o.perCheck)
	for i := range out {
		out[i] = &datasources.DataSource{
			UID:   fmt.Sprintf("c%dd%d", n, i),
			Name:  fmt.Sprintf("ds-%d-%d", n, i),
			Type:  datasources.DS_PROMETHEUS,
			OrgID: query.OrgID,
		}
	}
	return out, nil
}

func (o *orgDataSources) GetDataSource(_ context.Context, query *datasources.GetDataSourceQuery) (*datasources.DataSource, error) {
	o.flight.noteOrg(query.OrgID)
	return &datasources.DataSource{
		UID:   query.UID,
		Name:  query.UID,
		Type:  datasources.DS_PROMETHEUS,
		OrgID: query.OrgID,
	}, nil
}

type backendPluginStore struct{}

func (backendPluginStore) Plugin(context.Context, string) (pluginstore.Plugin, bool) {
	return pluginstore.Plugin{JSONData: plugins.JSONData{Backend: true, ID: datasources.DS_PROMETHEUS}}, true
}

func (backendPluginStore) Plugins(context.Context, ...plugins.Type) []pluginstore.Plugin {
	return nil
}

type noopPluginRepo struct{}

func (noopPluginRepo) GetPluginsInfo(context.Context, repo.GetPluginsInfoOptions, repo.CompatOpts) ([]repo.PluginInfo, error) {
	return nil, nil
}

type staticRegistry struct {
	list []checks.Check
}

func (s *staticRegistry) Checks() []checks.Check { return s.list }

// blockingCheck is a stand-in for a registered check type whose own work
// blocks. Admission treats it like every other check type.
type blockingCheck struct {
	id     string
	flight *flightRecorder
}

func newBlockingCheck(id string, flight *flightRecorder) checks.Check {
	return &blockingCheck{id: id, flight: flight}
}

func (c *blockingCheck) ID() string                 { return c.id }
func (c *blockingCheck) Name() string               { return c.id }
func (c *blockingCheck) Init(context.Context) error { return nil }

func (c *blockingCheck) Items(ctx context.Context) ([]any, error) {
	if err := c.block(ctx); err != nil {
		return nil, err
	}
	return []any{"item"}, nil
}

func (c *blockingCheck) Item(ctx context.Context, _ string) (any, error) {
	if err := c.block(ctx); err != nil {
		return nil, err
	}
	return "item", nil
}

func (c *blockingCheck) block(ctx context.Context) error {
	c.flight.enter()
	defer c.flight.leave()
	c.flight.wait(ctx)
	return ctx.Err()
}

func (c *blockingCheck) Steps() []checks.Step { return []checks.Step{blockingStep{}} }

type blockingStep struct{}

func (blockingStep) ID() string          { return "block" }
func (blockingStep) Title() string       { return "block" }
func (blockingStep) Description() string { return "block" }
func (blockingStep) Resolution() string  { return "block" }
func (blockingStep) Run(context.Context, logging.Logger, *advisorv0alpha1.CheckSpec, any) ([]advisorv0alpha1.CheckReportFailure, error) {
	return nil, nil
}

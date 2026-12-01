package annotation

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"testing"

	authtypes "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/require"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metainternalversionscheme "k8s.io/apimachinery/pkg/apis/meta/internalversion/scheme"
	metainternalversionvalidation "k8s.io/apimachinery/pkg/apis/meta/internalversion/validation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/features"
	utilfeature "k8s.io/apiserver/pkg/util/feature"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
)

const (
	// maxAnnotationPage is the largest limit the collection may hand to the store.
	maxAnnotationPage = int64(100)
	// attackerLimit is large enough that a pointer slice of this capacity is
	// several megabytes, and small enough for the test process to survive it.
	attackerLimit = int64(2_000_000)
	// maxListAllocBytes is well above a page of 100 pointers and well below a
	// slice sized from attackerLimit.
	maxListAllocBytes  = uint64(4 << 20)
	attackDashboardUID = "any"
)

// TestAnnotationCollectionListDoesNotAllocateCallerLimit decodes a collection
// list the way the kube-apiserver list handler does, then runs the annotation
// REST adapter on the legacy SQL repository. The caller limit must be clamped
// before it reaches the store, and the repository must not reserve that limit
// before authorization.
func TestAnnotationCollectionListDoesNotAllocateCallerLimit(t *testing.T) {
	requireDashboardUIDSelectable(t)

	t.Run("authorized caller", func(t *testing.T) {
		harness := newLimitHarness(t, true)
		opts := decodeAnnotationListOptions(t, attackerLimit, attackDashboardUID)

		var err error
		allocated := allocatedDuring(func(baseline uint64) { harness.authz.baseline = baseline }, func() {
			_, err = harness.adapter.List(harness.ctx, &opts)
		})

		require.NoError(t, err)
		assertBoundedList(t, harness, allocated, true)
	})

	t.Run("denied caller", func(t *testing.T) {
		harness := newLimitHarness(t, false)
		opts := decodeAnnotationListOptions(t, attackerLimit, attackDashboardUID)

		var err error
		allocated := allocatedDuring(func(baseline uint64) { harness.authz.baseline = baseline }, func() {
			_, err = harness.adapter.List(harness.ctx, &opts)
		})

		require.Error(t, err)
		assertBoundedList(t, harness, allocated, false)
	})
}

// TestAnnotationSearchDoesNotAllocateCallerLimit covers the namespaced /search
// route, which parses its own limit query and calls the same store.
func TestAnnotationSearchDoesNotAllocateCallerLimit(t *testing.T) {
	requireDashboardUIDSelectable(t)

	t.Run("authorized caller", func(t *testing.T) {
		harness := newLimitHarness(t, true)
		handler := newSearchHandler(harness.store, testTracer, denyAllAccess(), NoopDashboardFolderResolver{}, ProvideMetrics(nil), log.NewNopLogger())
		request := searchRequest(attackerLimit, attackDashboardUID)

		var err error
		allocated := allocatedDuring(func(baseline uint64) { harness.authz.baseline = baseline }, func() {
			err = handler(harness.ctx, &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}, request)
		})

		require.NoError(t, err)
		assertBoundedList(t, harness, allocated, true)
	})

	t.Run("denied caller", func(t *testing.T) {
		harness := newLimitHarness(t, false)
		handler := newSearchHandler(harness.store, testTracer, denyAllAccess(), NoopDashboardFolderResolver{}, ProvideMetrics(nil), log.NewNopLogger())
		request := searchRequest(attackerLimit, attackDashboardUID)

		var err error
		allocated := allocatedDuring(func(baseline uint64) { harness.authz.baseline = baseline }, func() {
			err = handler(harness.ctx, &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}, request)
		})

		require.Error(t, err)
		assertBoundedList(t, harness, allocated, false)
	})
}

func denyAllAccess() *fakeAccessClient {
	return &fakeAccessClient{fn: func(authtypes.BatchCheckItem) bool { return false }}
}

func assertBoundedList(t *testing.T, harness *limitHarness, allocated uint64, readExpected bool) {
	t.Helper()
	require.True(t, harness.authz.called, "authorization must run for a dashboard-scoped list")
	require.Equal(t, attackDashboardUID, harness.authz.dashboardUID, "authorization must see the dashboard the query reads")
	require.Equal(t, attackDashboardUID, harness.recording.dashboardUID)
	require.Less(t, harness.authz.bytesBefore, maxListAllocBytes, "capacity was reserved before authorization")
	require.Less(t, allocated, maxListAllocBytes, "the call reserved the caller limit")
	require.LessOrEqual(t, harness.recording.limit, maxAnnotationPage, "store received the caller limit")
	if readExpected {
		require.Equal(t, attackDashboardUID, harness.reader.dashboardUID, "the read must use the dashboard that was authorized")
		require.NotZero(t, harness.reader.calls)
	} else {
		require.Zero(t, harness.reader.calls, "a denied list must not read rows")
	}
}

type limitHarness struct {
	ctx       context.Context
	adapter   *k8sRESTAdapter
	store     Store
	recording *limitRecordingStore
	reader    *limitCapturingReader
	authz     *orderRecordingAuthorizer
}

func newLimitHarness(t *testing.T, allow bool) *limitHarness {
	t.Helper()
	reader := &limitCapturingReader{}
	authz := &orderRecordingAuthorizer{allow: allow}
	repo := annotationsimpl.NewRepositoryImpl(authz, nil, reader, nil)
	sqlStore := NewSQLAdapter(repo, nil, annotations.CleanupSettings{})
	recording := &limitRecordingStore{Store: sqlStore}
	metrics := ProvideMetrics(nil)
	instrumented := newInstrumentedStore(recording, testTracer, metrics, log.NewNopLogger())
	user := &identity.StaticRequester{UserID: 7, OrgID: 1, Login: "viewer", Namespace: "default"}
	ctx := k8srequest.WithNamespace(identity.WithRequester(context.Background(), user), "default")
	return &limitHarness{
		ctx:       ctx,
		adapter:   newTestAdapter(instrumented, denyAllAccess()),
		store:     instrumented,
		recording: recording,
		reader:    reader,
		authz:     authz,
	}
}

// limitRecordingStore records the limit the adapter or search handler passes
// into the store, then delegates to the legacy SQL adapter.
type limitRecordingStore struct {
	Store
	limit        int64
	dashboardUID string
}

func (s *limitRecordingStore) List(ctx context.Context, namespace string, opts ListOptions) (*AnnotationList, error) {
	s.limit = opts.Limit
	s.dashboardUID = opts.DashboardUID
	return s.Store.List(ctx, namespace, opts)
}

// decodeAnnotationListOptions follows the kube-apiserver list handler:
// query parameters are decoded into internal ListOptions, defaults are applied,
// and ValidateListOptions must accept the request.
func decodeAnnotationListOptions(t *testing.T, limit int64, dashboardUID string) metainternalversion.ListOptions {
	t.Helper()
	raw := "limit=" + strconv.FormatInt(limit, 10) + "&fieldSelector=" + url.QueryEscape("spec.dashboardUID="+dashboardUID)
	req := httptest.NewRequest(http.MethodGet, "/apis/annotation.grafana.app/v0alpha1/namespaces/default/annotations?"+raw, nil)

	opts := metainternalversion.ListOptions{}
	require.NoError(t, metainternalversionscheme.ParameterCodec.DecodeParameters(req.URL.Query(), metav1.SchemeGroupVersion, &opts))
	watchList := utilfeature.DefaultFeatureGate.Enabled(features.WatchList)
	metainternalversion.SetListOptionsDefaults(&opts, watchList)
	errs := metainternalversionvalidation.ValidateListOptions(&opts, watchList)
	require.Empty(t, errs)
	require.Equal(t, limit, opts.Limit, "list decoding dropped the caller limit before storage")
	matched, ok := opts.FieldSelector.RequiresExactMatch("spec.dashboardUID")
	require.True(t, ok, "field selector was not decoded")
	require.Equal(t, dashboardUID, matched)
	return opts
}

func requireDashboardUIDSelectable(t *testing.T) {
	t.Helper()
	for _, field := range annotationV0.AnnotationSchema().SelectableFields() {
		if field.FieldSelector == "spec.dashboardUID" {
			return
		}
	}
	t.Fatal("spec.dashboardUID is not a selectable field, so the apiserver would reject the field selector before List")
}

func searchRequest(limit int64, dashboardUID string) *app.CustomRouteRequest {
	u := &url.URL{
		Scheme: "http",
		Host:   "localhost",
		Path:   "/apis/annotation.grafana.app/v0alpha1/namespaces/default/search",
		RawQuery: url.Values{
			"limit":        []string{strconv.FormatInt(limit, 10)},
			"dashboardUID": []string{dashboardUID},
		}.Encode(),
	}
	return &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: "default"},
		URL:                u,
		Method:             http.MethodGet,
	}
}

// orderRecordingAuthorizer stands in for accesscontrol.AuthService at the call
// RepositoryImpl.Find makes. It records heap reserved before that call returns.
type orderRecordingAuthorizer struct {
	allow        bool
	baseline     uint64
	bytesBefore  uint64
	dashboardUID string
	called       bool
}

func (a *orderRecordingAuthorizer) Authorize(_ context.Context, query annotations.ItemQuery) (*accesscontrol.AccessResources, error) {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	if stats.TotalAlloc > a.baseline {
		a.bytesBefore = stats.TotalAlloc - a.baseline
	}
	a.called = true
	a.dashboardUID = query.DashboardUID
	if !a.allow {
		return nil, accesscontrol.ErrReadForbidden.Errorf("denied")
	}
	return &accesscontrol.AccessResources{Dashboards: map[string]int64{}}, nil
}

type limitCapturingReader struct {
	limit        int64
	dashboardUID string
	calls        int
}

func (r *limitCapturingReader) Type() string { return "test" }

func (r *limitCapturingReader) Get(_ context.Context, query annotations.ItemQuery, resources *accesscontrol.AccessResources) ([]*annotations.ItemDTO, error) {
	r.calls++
	r.limit = query.Limit
	r.dashboardUID = query.DashboardUID
	if resources == nil {
		return nil, accesscontrol.ErrReadForbidden.Errorf("read without authorization resources")
	}
	return []*annotations.ItemDTO{}, nil
}

func (r *limitCapturingReader) GetTags(context.Context, annotations.TagsQuery) (annotations.FindTagsResult, error) {
	return annotations.FindTagsResult{}, nil
}

func allocatedDuring(setBaseline func(uint64), fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	setBaseline(before.TotalAlloc)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc > before.TotalAlloc {
		return after.TotalAlloc - before.TotalAlloc
	}
	return 0
}

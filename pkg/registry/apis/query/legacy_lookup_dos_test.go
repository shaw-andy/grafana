package query

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	gokitlog "github.com/go-kit/log"
	"github.com/go-kit/log/level"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	claims "github.com/grafana/authlib/types"
	appsdkapiserver "github.com/grafana/grafana-app-sdk/k8s/apiserver"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/expr"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/apiserver/builder"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
)

// TestQueryAPILegacyDatasourceLookupAvailability exercises the query API path that
// resolves datasource UIDs through the production legacy lookup. A signed-in Viewer
// with no datasource permissions must not be able to stall other query-service
// lookups on a process-wide lock, force a database read for every repeated miss or
// hit, or emit an error log for an ordinary not-found result.
func TestQueryAPILegacyDatasourceLookupAvailability(t *testing.T) {
	t.Run("signed-in viewer is authorized when the query API is registered", func(t *testing.T) {
		for _, flag := range []string{
			featuremgmt.FlagQueryService,
			featuremgmt.FlagGrafanaAPIServerWithExperimentalAPIs,
		} {
			t.Run(flag, func(t *testing.T) {
				builder := registerQueryAPI(t, featuremgmt.WithFeatures(flag))
				require.NotNil(t, builder)

				chain := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
				chain.Register(builder.GetGroupVersion(), builder.GetAuthorizer())

				ctx := viewerContext(1)
				decision, reason, err := chain.Authorize(ctx, authorizer.AttributesRecord{
					User:            &fakeK8sUser{},
					Verb:            "create",
					APIGroup:        builder.GetGroupVersion().Group,
					APIVersion:      builder.GetGroupVersion().Version,
					Namespace:       "default",
					Resource:        "query",
					ResourceRequest: true,
					Path:            "/apis/query.grafana.app/v0alpha1/namespaces/default/query",
				})
				require.NoError(t, err)
				require.Equal(t, authorizer.DecisionAllow, decision, "viewer was denied: %s", reason)
			})
		}
	})

	t.Run("query API is not registered without the enabling flags", func(t *testing.T) {
		require.Nil(t, registerQueryAPI(t, featuremgmt.WithFeatures()))
	})

	shapes := []queryShape{
		{name: "uid and type", kind: shapeUIDAndType},
		{name: "uid without type", kind: shapeUIDOnly},
		{name: "numeric id", kind: shapeIDOnly},
	}

	for _, shape := range shapes {
		t.Run(shape.name, func(t *testing.T) {
			t.Run("distinct lookups are not serialized on the database", func(t *testing.T) {
				store := newScriptedRetriever()
				store.entered = make(chan struct{}, 8)
				store.release = make(chan struct{})
				lookup := newProductionLegacyLookup(store)
				api := newQueryBuilder(lookup)

				const wantInFlight = 2
				done := make(chan struct{}, wantInFlight)
				for i := 0; i < wantInFlight; i++ {
					body := shape.body(fmt.Sprintf("missing-%d", i), int64(1000+i))
					go func() {
						defer func() { done <- struct{}{} }()
						postQuery(api, viewerContext(1), body)
					}()
				}

				got := 0
				timeout := time.After(2 * time.Second)
			wait:
				for got < wantInFlight {
					select {
					case <-store.entered:
						got++
					case <-timeout:
						break wait
					}
				}
				close(store.release)
				for i := 0; i < wantInFlight; i++ {
					<-done
				}

				require.GreaterOrEqual(t, got, wantInFlight, "a datasource lookup held the process-wide lock across the database call, so another viewer's query could not start its lookup")
				require.GreaterOrEqual(t, store.maxInFlight(), wantInFlight)
			})

			t.Run("repeated misses and hits do not re-read the database", func(t *testing.T) {
				const uid = "prom-main"
				const id int64 = 42
				store := newScriptedRetriever()
				store.allow(1, uid, id, &datasources.DataSource{UID: uid, Type: "prometheus", OrgID: 1})
				// A second org has its own row for the same uid. A cache that ignores org
				// would answer this from the first org's result.
				store.allow(2, uid, id, &datasources.DataSource{UID: uid, Type: "loki", OrgID: 2})
				lookup := newProductionLegacyLookup(store)
				api := newQueryBuilder(lookup)

				missBody := shape.body("does-not-exist", 99)
				postQuery(api, viewerContext(1), missBody)
				afterMiss := store.callCount()
				require.Positive(t, afterMiss, "the query never resolved the datasource through the legacy lookup")

				postQuery(api, viewerContext(1), missBody)
				postQuery(api, viewerContext(1), missBody)
				require.Equal(t, afterMiss, store.callCount(), "repeating a query for an unknown datasource read the database again")

				// The other org must still be resolved on its own.
				postQuery(api, viewerContext(2), missBody)
				require.Greater(t, store.callCount(), afterMiss, "a miss cached for one org answered the same uid for another org")

				hitBody := shape.body(uid, id)
				beforeHit := store.callCount()
				postQuery(api, viewerContext(1), hitBody)
				afterHit := store.callCount()
				require.Greater(t, afterHit, beforeHit, "a query for a datasource that exists never reached the store")

				postQuery(api, viewerContext(1), hitBody)
				postQuery(api, viewerContext(1), hitBody)
				require.Equal(t, afterHit, store.callCount(), "repeating a query for a known datasource read the database again")

				postQuery(api, viewerContext(2), hitBody)
				require.Greater(t, store.callCount(), afterHit, "a hit cached for one org was returned to another org")
			})
		})
	}

	t.Run("ordinary not-found results are not logged at error level", func(t *testing.T) {
		store := newScriptedRetriever()
		lookup := newProductionLegacyLookup(store)
		count, stop := captureLegacyLookupErrorLogs(lookup)
		t.Cleanup(stop)
		api := newQueryBuilder(lookup)

		before := count()
		for i := 0; i < 6; i++ {
			postQuery(api, viewerContext(1), queryShape{kind: shapeUIDAndType}.body(fmt.Sprintf("absent-%d", i), 0))
			postQuery(api, viewerContext(1), queryShape{kind: shapeUIDOnly}.body(fmt.Sprintf("absent-bare-%d", i), 0))
			postQuery(api, viewerContext(1), queryShape{kind: shapeIDOnly}.body("", int64(500+i)))
		}
		require.Equal(t, before, count(), "not-found datasource lookups wrote error logs, so a burst of unknown uids can fill the log disk")
		require.Positive(t, store.callCount())
	})
}

type shapeKind int

const (
	shapeUIDAndType shapeKind = iota
	shapeUIDOnly
	shapeIDOnly
)

type queryShape struct {
	name string
	kind shapeKind
}

func (s queryShape) body(uid string, id int64) string {
	switch s.kind {
	case shapeUIDOnly:
		return fmt.Sprintf(`{"from":"now-1h","to":"now","queries":[{"refId":"A","datasource":{"uid":%q}}]}`, uid)
	case shapeIDOnly:
		return fmt.Sprintf(`{"from":"now-1h","to":"now","queries":[{"refId":"A","datasourceId":%d}]}`, id)
	default:
		return fmt.Sprintf(`{"from":"now-1h","to":"now","queries":[{"refId":"A","datasource":{"type":"prometheus","uid":%q}}]}`, uid)
	}
}

func viewerContext(orgID int64) context.Context {
	ns := "default"
	if orgID != 1 {
		ns = fmt.Sprintf("org-%d", orgID)
	}
	user := &identity.StaticRequester{
		Type:        claims.TypeUser,
		UserID:      100 + orgID,
		OrgID:       orgID,
		OrgRole:     identity.RoleViewer,
		Namespace:   ns,
		Permissions: map[int64]map[string][]string{},
	}
	return claims.WithAuthInfo(identity.WithRequester(context.Background(), user), &mockAuthInfo{})
}

// newProductionLegacyLookup wires the production caching lookup around retriever,
// which stands in for the database read SqlStore performs under that lookup.
func newProductionLegacyLookup(retriever dsservice.DataSourceRetriever) dsservice.LegacyDataSourceLookup {
	svc := &dsservice.Service{}
	setUnexported(svc, "retriever", retriever)
	return dsservice.ProvideLegacyDataSourceLookup(svc)
}

func captureLegacyLookupErrorLogs(lookup dsservice.LegacyDataSourceLookup) (count func() int, stop func()) {
	logField := unexportedField(lookup, "log")
	logger := reflect.NewAt(logField.Type(), unsafe.Pointer(logField.UnsafeAddr())).Elem().Interface().(log.Logger)
	concrete := logger.(*log.ConcreteLogger)
	var mu sync.Mutex
	n := 0
	concrete.Swap(gokitlog.LoggerFunc(func(keyvals ...any) error {
		if logRecordIsError(keyvals) {
			mu.Lock()
			n++
			mu.Unlock()
		}
		return nil
	}))
	return func() int {
			mu.Lock()
			defer mu.Unlock()
			return n
		}, func() {
			concrete.Swap(gokitlog.NewNopLogger())
		}
}

func logRecordIsError(keyvals []any) bool {
	for i := 0; i+1 < len(keyvals); i++ {
		key, ok := keyvals[i].(string)
		if !ok || key != level.Key() {
			continue
		}
		if fmt.Sprint(keyvals[i+1]) == fmt.Sprint(level.ErrorValue()) {
			return true
		}
	}
	return false
}

func setUnexported(target any, name string, value any) {
	field := unexportedField(target, name)
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
}

func unexportedField(target any, name string) reflect.Value {
	return reflect.ValueOf(target).Elem().FieldByName(name)
}

func newQueryBuilder(lookup dsservice.LegacyDataSourceLookup) *QueryAPIBuilder {
	frame := data.NewFrame("", data.NewField("Value", nil, []float64{1}))
	return &QueryAPIBuilder{
		tracer:                 tracing.InitializeTracerForTest(),
		log:                    log.New("query-lookup-availability-test"),
		legacyDatasourceLookup: lookup,
		instanceProvider:       mockInstanceProvider{stubbedFrame: frame},
		reportStatus:           func(context.Context, int) {},
		converter: &expr.ResultConverter{
			Features: featuremgmt.WithFeatures(),
			Tracer:   tracing.InitializeTracerForTest(),
		},
	}
}

func postQuery(api *QueryAPIBuilder, ctx context.Context, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/apis/query.grafana.app/v0alpha1/namespaces/default/query", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	api.QueryDatasources(rr, req)
	return rr
}

type captureRegistrar struct {
	builder builder.APIGroupBuilder
}

func (c *captureRegistrar) RegisterAPI(b builder.APIGroupBuilder) {
	c.builder = b
}

func (c *captureRegistrar) RegisterAppInstaller(appsdkapiserver.AppInstaller) {}

func registerQueryAPI(t *testing.T, features featuremgmt.FeatureToggles) *QueryAPIBuilder {
	t.Helper()
	reg := &captureRegistrar{}
	built, err := RegisterAPIService(
		setting.NewCfg(),
		features,
		reg,
		nil, // datasources.DataSourceService
		nil, // pluginstore.Store
		nil, // accesscontrol.AccessControl
		nil, // plugins.Client
		nil, // *plugincontext.Provider
		prometheus.NewRegistry(),
		tracing.InitializeTracerForTest(),
		&dsservice.NoopLegacyDataSourcLookup{},
		nil,
	)
	require.NoError(t, err)
	if built != nil {
		require.Equal(t, built, reg.builder)
	}
	return built
}

type scriptedRetriever struct {
	mu       sync.Mutex
	calls    int
	inflight int
	max      int
	hits     map[string]*datasources.DataSource
	entered  chan struct{}
	release  chan struct{}
}

func newScriptedRetriever() *scriptedRetriever {
	return &scriptedRetriever{hits: map[string]*datasources.DataSource{}}
}

func (s *scriptedRetriever) allow(orgID int64, uid string, id int64, ds *datasources.DataSource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if uid != "" {
		s.hits[hitKey(orgID, uid, 0)] = ds
	}
	if id != 0 {
		s.hits[hitKey(orgID, "", id)] = ds
	}
}

func hitKey(orgID int64, uid string, id int64) string {
	return fmt.Sprintf("%d/%s/%d", orgID, uid, id)
}

func (s *scriptedRetriever) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *scriptedRetriever) maxInFlight() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.max
}

func (s *scriptedRetriever) GetDataSource(ctx context.Context, query *datasources.GetDataSourceQuery) (*datasources.DataSource, error) {
	s.mu.Lock()
	s.calls++
	s.inflight++
	if s.inflight > s.max {
		s.max = s.inflight
	}
	s.mu.Unlock()

	if s.entered != nil {
		select {
		case s.entered <- struct{}{}:
		case <-ctx.Done():
			s.leave()
			return nil, ctx.Err()
		}
	}
	if s.release != nil {
		select {
		case <-s.release:
		case <-ctx.Done():
			s.leave()
			return nil, ctx.Err()
		}
	}
	s.leave()

	s.mu.Lock()
	defer s.mu.Unlock()
	if query.UID != "" {
		if ds, ok := s.hits[hitKey(query.OrgID, query.UID, 0)]; ok {
			return ds, nil
		}
	}
	if query.Name != "" {
		if ds, ok := s.hits[hitKey(query.OrgID, query.Name, 0)]; ok {
			return ds, nil
		}
	}
	if query.ID != 0 {
		if ds, ok := s.hits[hitKey(query.OrgID, "", query.ID)]; ok {
			return ds, nil
		}
	}
	return nil, datasources.ErrDataSourceNotFound
}

func (s *scriptedRetriever) leave() {
	s.mu.Lock()
	s.inflight--
	s.mu.Unlock()
}

func (s *scriptedRetriever) GetDataSourceInNamespace(context.Context, string, string, string) (*datasources.DataSource, error) {
	return nil, datasources.ErrDataSourceNotFound
}

type fakeK8sUser struct{}

func (fakeK8sUser) GetName() string               { return "viewer" }
func (fakeK8sUser) GetUID() string                { return "viewer" }
func (fakeK8sUser) GetGroups() []string           { return nil }
func (fakeK8sUser) GetExtra() map[string][]string { return nil }

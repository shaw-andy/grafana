package routingtree

import (
	"context"
	"runtime"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	kjson "sigs.k8s.io/json"

	claims "github.com/grafana/authlib/types"

	model "github.com/grafana/grafana/apps/alerting/notifications/pkg/apis/alertingnotifications/v1beta1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	"github.com/grafana/grafana/pkg/services/user"
)

// Bounds the notification-policy tree is required to enforce.
// Depth counts RoutingTreeRoute objects along the longest chain and does not
// include the root defaults object. Count is the total number of RoutingTreeRoute
// objects in the tree.
const (
	maxNotificationRouteDepth = 20
	maxNotificationRouteCount = 2000
	// quadraticAllocBudget is far below the cost of walking a chain the API
	// decoder still accepts (depth 4999 allocates tens of megabytes today).
	quadraticAllocBudget = 2 << 20
)

func TestConvertToDomainModelAllowsBoundedTrees(t *testing.T) {
	deep, _, err := convertToDomainModel(chainRoutingTree(maxNotificationRouteDepth))
	if err != nil {
		t.Fatalf("depth %d: %v", maxNotificationRouteDepth, err)
	}
	if got := chainLen(deep); got != maxNotificationRouteDepth {
		t.Fatalf("depth %d: chain length = %d", maxNotificationRouteDepth, got)
	}

	wide, _, err := convertToDomainModel(wideRoutingTree(maxNotificationRouteCount))
	if err != nil {
		t.Fatalf("count %d: %v", maxNotificationRouteCount, err)
	}
	if got := len(wide.Routes); got != maxNotificationRouteCount {
		t.Fatalf("count %d: got %d routes", maxNotificationRouteCount, got)
	}
}

func TestConvertToDomainModelRejectsDeepChainBeforeQuadraticWalk(t *testing.T) {
	justOver := chainRoutingTree(maxNotificationRouteDepth + 1)
	if _, _, err := convertToDomainModel(justOver); !isDepthRejection(err) {
		t.Fatalf("depth %d: got %v, want a depth rejection", maxNotificationRouteDepth+1, err)
	}
}

func TestConvertToDomainModelRejectsDecoderMaxDepthWithoutQuadraticAlloc(t *testing.T) {
	// Largest chain sigs.k8s.io/json (the apiserver decoder) still accepts.
	// encoding/json and that decoder both stop at 10000 nested values, which is
	// 4999 route objects for this payload. The body is about 65KB.
	const decoderMaxDepth = 4999
	body := chainJSON(decoderMaxDepth)
	var parsed model.RoutingTree
	if err := kjson.UnmarshalCaseSensitivePreserveInts(body, &parsed); err != nil {
		t.Fatalf("decoder rejected depth %d (%d bytes): %v", decoderMaxDepth, len(body), err)
	}
	var convErr error
	used := minAlloc(func() {
		_, _, convErr = convertToDomainModel(&parsed)
	})
	if !isDepthRejection(convErr) {
		t.Fatalf("depth %d allocated %d bytes: got %v, want a depth rejection", decoderMaxDepth, used, convErr)
	}
	if used > quadraticAllocBudget {
		t.Fatalf("rejecting depth %d allocated %d bytes, budget is %d", decoderMaxDepth, used, quadraticAllocBudget)
	}
}

func TestConvertToDomainModelRejectsRouteCount(t *testing.T) {
	_, _, err := convertToDomainModel(wideRoutingTree(maxNotificationRouteCount + 1))
	if !isCountRejection(err) {
		t.Fatalf("count %d: got %v, want a route-count rejection", maxNotificationRouteCount+1, err)
	}
}

func TestLegacyStorageCreateDoesNotPersistDeepChain(t *testing.T) {
	svc := &fakeRouteService{}
	storage := &legacyStorage{service: svc, namespacer: func(int64) string { return "org-1" }, metadata: fakeRouteMetadata{}}
	obj := chainRoutingTree(maxNotificationRouteDepth + 1)
	obj.Name = "deep-policy"

	_, err := storage.Create(editorCtx(), obj, nil, &metav1.CreateOptions{})
	if svc.creates != 0 {
		t.Fatalf("CreateManagedRoute was called %d times before the tree was rejected", svc.creates)
	}
	if !isDepthRejection(err) {
		t.Fatalf("create: got %v, want a depth rejection", err)
	}
}

func TestLegacyStorageUpdateDoesNotPersistDeepChain(t *testing.T) {
	existing := v1.NewManagedRoute("deep-policy", &v1.Route{Receiver: "empty"})
	svc := &fakeRouteService{one: existing}
	storage := &legacyStorage{service: svc, namespacer: func(int64) string { return "org-1" }, metadata: fakeRouteMetadata{}}
	obj := chainRoutingTree(maxNotificationRouteDepth + 1)
	obj.Name = "deep-policy"

	_, _, err := storage.Update(editorCtx(), obj.Name, staticUpdate{obj: obj}, nil, nil, false, &metav1.UpdateOptions{})
	if svc.updates != 0 {
		t.Fatalf("UpdateManagedRoute was called %d times before the tree was rejected", svc.updates)
	}
	if !isDepthRejection(err) {
		t.Fatalf("update: got %v, want a depth rejection", err)
	}
}

func TestLegacyStorageGetAndListRejectStoredDeepChain(t *testing.T) {
	// A chain already in storage, including one saved before a depth check existed.
	stored := v1.NewManagedRoute("deep-policy", chainDomainRoute(maxNotificationRouteDepth+1))
	svc := &fakeRouteService{routes: v1.ManagedRoutes{stored}, one: stored}
	storage := &legacyStorage{service: svc, namespacer: func(int64) string { return "org-1" }, metadata: fakeRouteMetadata{}}
	ctx := editorCtx()

	if _, err := storage.Get(ctx, stored.GetUID(), &metav1.GetOptions{}); !isDepthRejection(err) {
		t.Fatalf("get: got %v, want a depth rejection", err)
	}

	listed, err := storage.List(ctx, nil)
	if isDepthRejection(err) {
		return
	}
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	page, ok := listed.(*model.RoutingTreeList)
	if !ok {
		t.Fatalf("list: got %T", listed)
	}
	if len(page.Items) != 0 {
		t.Fatalf("list returned %d routing trees; a stored over-deep tree must not be listed", len(page.Items))
	}
}

func TestLegacyStorageGetAllowsBoundedStoredChain(t *testing.T) {
	stored := v1.NewManagedRoute("bounded-policy", chainDomainRoute(maxNotificationRouteDepth))
	svc := &fakeRouteService{one: stored}
	storage := &legacyStorage{service: svc, namespacer: func(int64) string { return "org-1" }, metadata: fakeRouteMetadata{}}

	obj, err := storage.Get(editorCtx(), stored.GetUID(), &metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get depth %d: %v", maxNotificationRouteDepth, err)
	}
	tree, ok := obj.(*model.RoutingTree)
	if !ok {
		t.Fatalf("get: got %T", obj)
	}
	if got := k8sChainLen(tree.Spec.Routes); got != maxNotificationRouteDepth {
		t.Fatalf("get depth %d: chain length = %d", maxNotificationRouteDepth, got)
	}
}

func chainRoutingTree(depth int) *model.RoutingTree {
	obj := &model.RoutingTree{}
	obj.Spec.Defaults.Receiver = "empty"
	if depth == 0 {
		return obj
	}
	routes := make([]model.RoutingTreeRoute, depth)
	for i := depth - 1; i >= 1; i-- {
		routes[i-1].Routes = []model.RoutingTreeRoute{routes[i]}
	}
	obj.Spec.Routes = []model.RoutingTreeRoute{routes[0]}
	return obj
}

func wideRoutingTree(count int) *model.RoutingTree {
	obj := &model.RoutingTree{}
	obj.Spec.Defaults.Receiver = "empty"
	obj.Spec.Routes = make([]model.RoutingTreeRoute, count)
	return obj
}

func chainJSON(depth int) []byte {
	var b strings.Builder
	b.WriteString(`{"metadata":{"name":"deep-policy"},"spec":{"defaults":{"receiver":"empty"},"routes":[`)
	for i := 1; i < depth; i++ {
		b.WriteString(`{"routes":[`)
	}
	b.WriteString(`{}`)
	for i := 1; i < depth; i++ {
		b.WriteString(`]}`)
	}
	b.WriteString(`]}}`)
	return []byte(b.String())
}

func chainDomainRoute(depth int) *v1.Route {
	if depth == 0 {
		return &v1.Route{Receiver: "empty"}
	}
	node := &v1.Route{}
	for i := 1; i < depth; i++ {
		node = &v1.Route{Routes: []*v1.Route{node}}
	}
	return &v1.Route{Receiver: "empty", Routes: []*v1.Route{node}}
}

func chainLen(route v1.Route) int {
	n := 0
	cur := &route
	for len(cur.Routes) == 1 {
		n++
		cur = cur.Routes[0]
	}
	return n
}

func k8sChainLen(routes []model.RoutingTreeRoute) int {
	n := 0
	cur := routes
	for len(cur) == 1 {
		n++
		cur = cur[0].Routes
	}
	return n
}

func isDepthRejection(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "depth") || strings.Contains(msg, "nest")
}

func isCountRejection(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "count") || strings.Contains(msg, "too many")
}

func minAlloc(fn func()) uint64 {
	var min uint64 = ^uint64(0)
	for i := 0; i < 3; i++ {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		fn()
		runtime.ReadMemStats(&after)
		used := after.TotalAlloc - before.TotalAlloc
		if used < min {
			min = used
		}
	}
	return min
}

func editorCtx() context.Context {
	ctx := genericapirequest.WithNamespace(context.Background(), claims.OrgNamespaceFormatter(1))
	return identity.WithRequester(ctx, &user.SignedInUser{OrgID: 1, UserUID: "editor"})
}

type staticUpdate struct {
	obj k8sruntime.Object
}

func (s staticUpdate) Preconditions() *metav1.Preconditions { return nil }

func (s staticUpdate) UpdatedObject(context.Context, k8sruntime.Object) (k8sruntime.Object, error) {
	return s.obj, nil
}

type fakeRouteService struct {
	creates int
	updates int
	routes  v1.ManagedRoutes
	one     *v1.ManagedRoute
}

func (f *fakeRouteService) GetManagedRoutes(context.Context, int64, identity.Requester) (v1.ManagedRoutes, error) {
	return f.routes, nil
}

func (f *fakeRouteService) GetManagedRoute(context.Context, int64, string, identity.Requester) (v1.ManagedRoute, error) {
	if f.one != nil {
		return *f.one, nil
	}
	return v1.ManagedRoute{}, nil
}

func (f *fakeRouteService) DeleteManagedRoute(context.Context, int64, string, ngmodels.Provenance, string, identity.Requester) error {
	return nil
}

func (f *fakeRouteService) CreateManagedRoute(context.Context, int64, string, v1.Route, ngmodels.Provenance, identity.Requester) (*v1.ManagedRoute, error) {
	f.creates++
	return nil, errPersisted
}

func (f *fakeRouteService) UpdateManagedRoute(context.Context, int64, string, v1.Route, ngmodels.Provenance, string, identity.Requester) (*v1.ManagedRoute, error) {
	f.updates++
	return nil, errPersisted
}

type fakeRouteMetadata struct{}

func (fakeRouteMetadata) AccessControlMetadata(context.Context, identity.Requester, ...*v1.ManagedRoute) (map[string]ngmodels.RoutePermissionSet, error) {
	return map[string]ngmodels.RoutePermissionSet{}, nil
}

var errPersisted = persistedError{}

type persistedError struct{}

func (persistedError) Error() string { return "route service was called" }

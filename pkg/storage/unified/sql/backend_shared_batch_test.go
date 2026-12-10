package sql

import (
	"context"
	gosql "database/sql"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/dskit/services"

	authlib "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	sqldb "github.com/grafana/grafana/pkg/storage/unified/sql/db"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
	ustesting "github.com/grafana/grafana/pkg/storage/unified/testing"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// holdDB stalls the next read-write transaction. The resource-version batch is
// sealed before WithTx runs, so blocking here keeps the processor from starting
// the following batch until resume. Tests queue a conflicting write and an
// unrelated write in that window; both then share one batch.
type holdDB struct {
	sqldb.DB

	mu     sync.Mutex
	held   chan struct{}
	resume chan struct{}
}

func (h *holdDB) arm() (<-chan struct{}, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.held = make(chan struct{})
	h.resume = make(chan struct{})
	held, resume := h.held, h.resume
	return held, func() { close(resume) }
}

func (h *holdDB) WithTx(ctx context.Context, opts *gosql.TxOptions, fn sqldb.TxFunc) error {
	if opts != nil && !opts.ReadOnly {
		h.mu.Lock()
		held, resume := h.held, h.resume
		h.held, h.resume = nil, nil
		h.mu.Unlock()
		if held != nil {
			close(held)
			select {
			case <-resume:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return h.DB.WithTx(ctx, opts, fn)
}

type holdingProvider struct {
	db sqldb.DB
}

func (p holdingProvider) Init(context.Context) (sqldb.DB, error) {
	return p.db, nil
}

type sharedBatchFixture struct {
	t        *testing.T
	ctx      context.Context
	backend  *backend
	hold     *holdDB
	group    string
	resource string
}

func newSharedBatchFixture(t *testing.T, ctx context.Context) *sharedBatchFixture {
	t.Helper()
	t.Cleanup(db.CleanupTestDB)

	dbstore := db.InitTestDB(t) //nolint:staticcheck // same real sqlite setup as the other SQL backend integration tests
	eDB, err := dbimpl.ProvideResourceDB(dbstore, setting.NewCfg(), nil)
	require.NoError(t, err)
	raw, err := eDB.Init(ctx)
	require.NoError(t, err)

	hold := &holdDB{DB: raw}
	b, err := NewBackend(BackendOptions{
		DBProvider:    holdingProvider{db: hold},
		DisablePruner: true,
	})
	require.NoError(t, err)
	svc := b.(services.Service)
	require.NoError(t, services.StartAndAwaitRunning(ctx, svc))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = services.StopAndAwaitTerminated(stopCtx, svc)
	})

	return &sharedBatchFixture{
		t:        t,
		ctx:      ctx,
		backend:  b.(*backend),
		hold:     hold,
		group:    "dashboard.grafana.app",
		resource: "dashboards",
	}
}

func TestIntegrationSharedWriteBatchIsolatesCallerErrors(t *testing.T) {
	ctx := testutil.NewTestContext(t, time.Now().Add(2*time.Minute))
	f := newSharedBatchFixture(t, ctx)

	kinds := []struct {
		name     string
		group    string
		resource string
	}{
		{name: "dashboards", group: "dashboard.grafana.app", resource: "dashboards"},
		{name: "folders", group: "folder.grafana.app", resource: "folders"},
		{name: "alert rules", group: "rules.alerting.grafana.app", resource: "alertrules"},
	}

	for _, kind := range kinds {
		t.Run(kind.name, func(t *testing.T) {
			b := f.withKind(kind.group, kind.resource)
			t.Run("create in another org commits", func(t *testing.T) {
				b.expectIsolatedCreate(t, "org-2", "org-3")
			})
			t.Run("create in the same org commits", func(t *testing.T) {
				b.expectIsolatedCreate(t, "org-4", "org-4")
			})
			t.Run("update in another org commits", func(t *testing.T) {
				b.expectIsolatedUpdate(t, "org-5", "org-6")
			})
			t.Run("delete in another org commits", func(t *testing.T) {
				b.expectIsolatedDelete(t, "org-7", "org-8")
			})
		})
	}

	t.Run("server update", func(t *testing.T) {
		f.withKind("dashboard.grafana.app", "dashboards").expectServerUpdateIsolated(t)
	})
}

func (f *sharedBatchFixture) withKind(group, resource string) *sharedBatchFixture {
	next := *f
	next.group = group
	next.resource = resource
	return &next
}

func (f *sharedBatchFixture) id(prefix string) string {
	return prefix + "-" + time.Now().Format("150405.000000000") + "-" + f.group
}

func (f *sharedBatchFixture) opts(ns string, rv int64, value string) []ustesting.WriteEventOption {
	out := []ustesting.WriteEventOption{
		ustesting.WithNamespace(ns),
		ustesting.WithGroup(f.group),
		ustesting.WithResource(f.resource),
	}
	if rv > 0 {
		out = append(out, ustesting.WithNamespaceAndRV(ns, rv))
	}
	if value != "" {
		out = append(out, ustesting.WithValue(value))
	}
	return out
}

func (f *sharedBatchFixture) create(t *testing.T, ns, name, value string) int64 {
	t.Helper()
	rv, err := ustesting.WriteEvent(f.ctx, f.backend, name, resourcepb.WatchEvent_ADDED, f.opts(ns, 0, value)...)
	require.NoError(t, err)
	require.Positive(t, rv)
	return rv
}

func (f *sharedBatchFixture) key(ns, name string) *resourcepb.ResourceKey {
	return &resourcepb.ResourceKey{Namespace: ns, Group: f.group, Resource: f.resource, Name: name}
}

func (f *sharedBatchFixture) readValue(t *testing.T, ns, name string) (string, *resourcepb.ErrorResult) {
	t.Helper()
	rsp := f.backend.ReadResource(f.ctx, &resourcepb.ReadRequest{Key: f.key(ns, name)})
	if rsp.Error != nil {
		return "", rsp.Error
	}
	return string(rsp.Value), nil
}

// together runs hold, then queues every fn in the following batch before that
// batch starts. hold must be a write on the same group and resource as fn.
func (f *sharedBatchFixture) together(t *testing.T, hold func(), fns ...func()) {
	t.Helper()
	held, resume := f.hold.arm()
	holdDone := make(chan struct{})
	go func() {
		defer close(holdDone)
		hold()
	}()

	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the shared write batch to start")
	}

	var started atomic.Int32
	var wg sync.WaitGroup
	wg.Add(len(fns))
	for _, fn := range fns {
		go func() {
			defer wg.Done()
			started.Add(1)
			fn()
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for started.Load() < int32(len(fns)) {
		if time.Now().After(deadline) {
			t.Fatal("timed out starting the writes that share the batch")
		}
		time.Sleep(time.Millisecond)
	}
	// WriteEvent reaches the batch channel immediately after the goroutine
	// starts. Wait until those sends have happened while the processor is
	// still inside the held transaction.
	time.Sleep(100 * time.Millisecond)
	resume()

	select {
	case <-holdDone:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for the held write to finish")
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for the batched writes to finish")
	}
}

func (f *sharedBatchFixture) expectIsolatedCreate(t *testing.T, attackerNS, victimNS string) {
	t.Helper()
	attackerName := f.id("attacker")
	victimName := f.id("victim")
	f.create(t, attackerNS, attackerName, "attacker-original")

	var attackerErr, victimErr error
	f.together(t,
		func() {
			_, err := ustesting.WriteEvent(f.ctx, f.backend, f.id("holder"), resourcepb.WatchEvent_ADDED, f.opts(attackerNS, 0, "holder")...)
			require.NoError(t, err)
		},
		func() {
			_, attackerErr = ustesting.WriteEvent(f.ctx, f.backend, attackerName, resourcepb.WatchEvent_ADDED, f.opts(attackerNS, 0, "attacker-duplicate")...)
		},
		func() {
			_, victimErr = ustesting.WriteEvent(f.ctx, f.backend, victimName, resourcepb.WatchEvent_ADDED, f.opts(victimNS, 0, "victim-created")...)
		},
	)

	require.ErrorIs(t, attackerErr, resource.ErrResourceAlreadyExists)
	require.NoError(t, victimErr)
	got, readErr := f.readValue(t, victimNS, victimName)
	require.Nil(t, readErr)
	require.Contains(t, got, "victim-created")
	got, readErr = f.readValue(t, attackerNS, attackerName)
	require.Nil(t, readErr)
	require.Contains(t, got, "attacker-original")
	require.NotContains(t, got, "attacker-duplicate")
}

func (f *sharedBatchFixture) expectIsolatedUpdate(t *testing.T, attackerNS, victimNS string) {
	t.Helper()
	attackerName := f.id("attacker")
	victimName := f.id("victim")
	attackerRV := f.create(t, attackerNS, attackerName, "attacker-original")
	victimRV := f.create(t, victimNS, victimName, "victim-original")

	var attackerErr, victimErr error
	var victimRVOut int64
	f.together(t,
		func() {
			_, err := ustesting.WriteEvent(f.ctx, f.backend, f.id("holder"), resourcepb.WatchEvent_ADDED, f.opts(attackerNS, 0, "holder")...)
			require.NoError(t, err)
		},
		func() {
			_, attackerErr = ustesting.WriteEvent(f.ctx, f.backend, attackerName, resourcepb.WatchEvent_MODIFIED, f.opts(attackerNS, 1, "attacker-stale")...)
		},
		func() {
			victimRVOut, victimErr = ustesting.WriteEvent(f.ctx, f.backend, victimName, resourcepb.WatchEvent_MODIFIED, f.opts(victimNS, victimRV, "victim-saved")...)
		},
	)

	require.Error(t, attackerErr)
	require.True(t, apierrors.IsConflict(attackerErr), "attacker error = %v", attackerErr)
	require.NoError(t, victimErr)
	require.Greater(t, victimRVOut, victimRV)
	got, readErr := f.readValue(t, victimNS, victimName)
	require.Nil(t, readErr)
	require.Contains(t, got, "victim-saved")
	got, readErr = f.readValue(t, attackerNS, attackerName)
	require.Nil(t, readErr)
	require.Contains(t, got, "attacker-original")
	require.NotContains(t, got, "attacker-stale")
	_ = attackerRV
}

func (f *sharedBatchFixture) expectIsolatedDelete(t *testing.T, attackerNS, victimNS string) {
	t.Helper()
	attackerName := f.id("attacker")
	victimName := f.id("victim")
	_ = f.create(t, attackerNS, attackerName, "attacker-original")
	victimRV := f.create(t, victimNS, victimName, "victim-original")

	var attackerErr, victimErr error
	f.together(t,
		func() {
			_, err := ustesting.WriteEvent(f.ctx, f.backend, f.id("holder"), resourcepb.WatchEvent_ADDED, f.opts(attackerNS, 0, "holder")...)
			require.NoError(t, err)
		},
		func() {
			_, attackerErr = ustesting.WriteEvent(f.ctx, f.backend, attackerName, resourcepb.WatchEvent_DELETED, f.opts(attackerNS, 1, "")...)
		},
		func() {
			_, victimErr = ustesting.WriteEvent(f.ctx, f.backend, victimName, resourcepb.WatchEvent_DELETED, f.opts(victimNS, victimRV, "")...)
		},
	)

	require.Error(t, attackerErr)
	require.True(t, apierrors.IsConflict(attackerErr), "attacker error = %v", attackerErr)
	require.NoError(t, victimErr)
	_, readErr := f.readValue(t, victimNS, victimName)
	require.NotNil(t, readErr)
	require.Equal(t, int32(http.StatusNotFound), readErr.Code)
	got, readErr := f.readValue(t, attackerNS, attackerName)
	require.Nil(t, readErr)
	require.Contains(t, got, "attacker-original")
}

func (f *sharedBatchFixture) expectServerUpdateIsolated(t *testing.T) {
	t.Helper()
	const attackerNS, victimNS = "org-2", "org-3"
	access := &namespaceAccess{}
	srv, err := resource.NewResourceServer(resource.ResourceServerOptions{
		Backend:      f.backend,
		AccessClient: access,
	})
	require.NoError(t, err)

	attackerName := f.id("srv-attacker")
	victimName := f.id("srv-victim")
	attackerRV := f.create(t, attackerNS, attackerName, "attacker-original")
	victimRV := f.create(t, victimNS, victimName, "victim-original")

	attackerCtx := authlib.WithAuthInfo(f.ctx, editor(attackerNS))
	victimCtx := authlib.WithAuthInfo(f.ctx, editor(victimNS))

	denied, err := srv.Update(attackerCtx, &resourcepb.UpdateRequest{
		Key:             f.key(victimNS, victimName),
		ResourceVersion: victimRV,
		Value:           objectValue(f.group, f.resource, victimNS, victimName, "attacker-wrote-victim"),
	})
	require.NoError(t, err)
	require.NotNil(t, denied.Error)
	require.Equal(t, int32(http.StatusForbidden), denied.Error.Code)
	got, readErr := f.readValue(t, victimNS, victimName)
	require.Nil(t, readErr)
	require.NotContains(t, got, "attacker-wrote-victim")

	var attackerRsp, victimRsp *resourcepb.UpdateResponse
	var attackerErr, victimErr error
	f.together(t,
		func() {
			_, err := ustesting.WriteEvent(f.ctx, f.backend, f.id("holder"), resourcepb.WatchEvent_ADDED, f.opts(attackerNS, 0, "holder")...)
			require.NoError(t, err)
		},
		func() {
			attackerRsp, attackerErr = srv.Update(attackerCtx, &resourcepb.UpdateRequest{
				Key:             f.key(attackerNS, attackerName),
				ResourceVersion: 1,
				Value:           objectValue(f.group, f.resource, attackerNS, attackerName, "attacker-stale"),
			})
		},
		func() {
			victimRsp, victimErr = srv.Update(victimCtx, &resourcepb.UpdateRequest{
				Key:             f.key(victimNS, victimName),
				ResourceVersion: victimRV,
				Value:           objectValue(f.group, f.resource, victimNS, victimName, "victim-saved"),
			})
		},
	)

	require.NoError(t, attackerErr)
	require.NotNil(t, attackerRsp.GetError())
	require.Equal(t, int32(http.StatusConflict), attackerRsp.GetError().Code)
	require.NoError(t, victimErr)
	require.Nil(t, victimRsp.GetError())
	require.Greater(t, victimRsp.GetResourceVersion(), victimRV)
	got, readErr = f.readValue(t, victimNS, victimName)
	require.Nil(t, readErr)
	require.Contains(t, got, "victim-saved")
	got, readErr = f.readValue(t, attackerNS, attackerName)
	require.Nil(t, readErr)
	require.Contains(t, got, "attacker-original")
	require.NotContains(t, got, "attacker-stale")
	_ = attackerRV
}

func editor(namespace string) *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    1,
		UserUID:   "editor-" + namespace,
		OrgRole:   identity.RoleEditor,
		Namespace: namespace,
	}
}

func objectValue(group, resource, namespace, name, title string) []byte {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": group + "/v1",
		"kind":       resource,
		"metadata": map[string]any{
			"name":      name,
			"namespace": namespace,
		},
		"spec": map[string]any{"title": title},
	}}
	raw, err := u.MarshalJSON()
	if err != nil {
		panic(err)
	}
	return raw
}

// namespaceAccess allows a write only in the caller's own namespace. That is
// the org check in pkg/services/apiserver/auth/authorizer/namespace.go: an
// editor is denied when the request namespace is not their org.
type namespaceAccess struct{}

func (namespaceAccess) Check(_ context.Context, user authlib.AuthInfo, req authlib.CheckRequest, _ string) (authlib.CheckResponse, error) {
	allowed := user != nil && user.GetNamespace() == req.Namespace
	return authlib.CheckResponse{Allowed: allowed, Zookie: authlib.NoopZookie{}}, nil
}

func (c namespaceAccess) Compile(ctx context.Context, user authlib.AuthInfo, req authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return func(name, folder string) bool {
		rsp, err := c.Check(ctx, user, authlib.CheckRequest{
			Verb:      utils.VerbGet,
			Group:     req.Group,
			Resource:  req.Resource,
			Namespace: req.Namespace,
			Name:      name,
		}, folder)
		return err == nil && rsp.Allowed
	}, authlib.NoopZookie{}, nil
}

func (c namespaceAccess) BatchCheck(ctx context.Context, user authlib.AuthInfo, req authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	results := make(map[string]authlib.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		rsp, err := c.Check(ctx, user, authlib.CheckRequest{
			Verb: item.Verb, Group: item.Group, Resource: item.Resource, Name: item.Name, Namespace: item.Folder,
		}, item.Folder)
		results[item.CorrelationID] = authlib.BatchCheckResult{Allowed: rsp.Allowed, Error: err}
	}
	return authlib.BatchCheckResponse{Results: results}, nil
}

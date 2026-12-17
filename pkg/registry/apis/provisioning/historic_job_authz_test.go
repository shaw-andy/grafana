package provisioning

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"
	k8sauthorizer "k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"
	genericregistry "k8s.io/apiserver/pkg/registry/generic/registry"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/storage"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	authlib "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	appjobs "github.com/grafana/grafana/apps/provisioning/pkg/jobs"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/grafana/grafana/pkg/infra/log"
	provjobs "github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/seeding"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	grafanaauthz "github.com/grafana/grafana/pkg/services/authz"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
)

const (
	historicJobNamespace = "default"
	historicJobOrgID     = int64(1)
	finishedJobName      = "finished-sync"
	finishedRepository   = "real-repo"
	finishedPath         = "dashboards/overview.json"
)

// TestOrgAdminCannotRewriteGitSyncHistory is the security property for historic
// Git Sync jobs: an organization administrator, holding only the permissions
// shipped for that role, cannot insert, replace, or remove a finished job.
// Repository job history must keep returning the record the sync actually stored.
func TestOrgAdminCannotRewriteGitSyncHistory(t *testing.T) {
	authorizer := newHistoricJobAuthorizer(t, identity.RoleAdmin)
	validator := appjobs.NewHistoricJobAdmissionValidator()

	// A browser session has no delegated token permission, so the access client
	// denies the verb before the authz service. A caller that is allowed to ask
	// the authz service hits the historicjobs verb mapping, which has no write
	// grant. Both must still be refused by the org-admin fallback.
	callers := []struct {
		name      string
		delegated []string
	}{
		{name: "session"},
		{name: "delegated authz call", delegated: []string{"provisioning.grafana.app/historicjobs:*"}},
	}

	for _, caller := range callers {
		t.Run(caller.name, func(t *testing.T) {
			ctx := historicJobUserContext(identity.RoleAdmin, caller.delegated)

			t.Run("read still returns the finished job", func(t *testing.T) {
				store := newHistoricJobTestStore(t)
				seedFinishedJob(t, store)

				decision, _, err := authorizer.Authorize(ctx, historicJobAttributes(utils.VerbGet, finishedJobName))
				require.NoError(t, err)
				require.Equal(t, k8sauthorizer.DecisionAllow, decision)

				got := readRepositoryHistory(t, ctx, store, finishedRepository)
				require.Len(t, got.Items, 1)
				assertFinishedJob(t, &got.Items[0])
			})

			for _, verb := range []string{utils.VerbCreate, utils.VerbUpdate, utils.VerbPatch, utils.VerbDelete} {
				t.Run(verb, func(t *testing.T) {
					store := newHistoricJobTestStore(t)
					seedFinishedJob(t, store)

					attemptHistoricJobWrite(t, ctx, authorizer, validator, store, verb)

					got := readRepositoryHistory(t, ctx, store, finishedRepository)
					require.Len(t, got.Items, 1)
					assertFinishedJob(t, &got.Items[0])

					forged := readRepositoryHistory(t, ctx, store, "forged-repo")
					require.Empty(t, forged.Items)
				})
			}
		})
	}
}

// TestEditorCannotRewriteGitSyncHistory checks the same property for an editor.
// Editors read repository job history; they are not granted historic job writes.
func TestEditorCannotRewriteGitSyncHistory(t *testing.T) {
	authorizer := newHistoricJobAuthorizer(t, identity.RoleEditor)
	validator := appjobs.NewHistoricJobAdmissionValidator()
	store := newHistoricJobTestStore(t)
	seedFinishedJob(t, store)
	ctx := historicJobUserContext(identity.RoleEditor, nil)

	for _, verb := range []string{utils.VerbCreate, utils.VerbUpdate, utils.VerbPatch, utils.VerbDelete} {
		attemptHistoricJobWrite(t, ctx, authorizer, validator, store, verb)
	}

	got := readRepositoryHistory(t, ctx, store, finishedRepository)
	require.Len(t, got.Items, 1)
	assertFinishedJob(t, &got.Items[0])
}

func newHistoricJobAuthorizer(t *testing.T, role identity.RoleType) k8sauthorizer.Authorizer {
	t.Helper()

	// Permissions are the fixed roles Grafana registers for provisioning, expanded
	// onto this org role the same way the access-control seeder does. Historic
	// jobs are registered with a read action only.
	svc := rbac.NewTestService("admin-uid", shippedProvisioningPermissions(role), nil)
	channel := &inprocgrpc.Channel{}
	channel.WithServerUnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx = authlib.WithAuthInfo(ctx, authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{Namespace: "*"},
		}))
		return handler(ctx, req)
	})
	authzv1.RegisterAuthzServiceServer(channel, svc)
	accessClient := authzlib.NewClient(channel,
		authzlib.WithCacheClientOption(&grafanaauthz.NoopCache{}),
		authzlib.WithTracerClientOption(noop.NewTracerProvider().Tracer("historic-job-authz-test")),
	)

	// Single-tenant Grafana wires the session checker and then the org-admin fallback.
	// See RegisterAPIService: useExclusivelyAccessCheckerForAuthz is false.
	checker := auth.NewSessionAccessChecker(accessClient).WithFallbackRole(identity.RoleAdmin)
	builder := &APIBuilder{accessWithAdmin: checker}
	chain := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	chain.Register(provisioning.SchemeGroupVersion, builder.GetAuthorizer())
	return chain
}

func shippedProvisioningPermissions(role identity.RoleType) []accesscontrol.Permission {
	desired := map[accesscontrol.SeedPermission]struct{}{}
	logger := log.NewNopLogger()
	for _, reg := range FixedRoleRegistrations() {
		registration := reg
		seeding.AppendDesiredPermissions(desired, logger, &registration.Role, registration.Grants, registration.Exclude)
	}
	// AppendDesiredPermissions records a grant on the named role and on every
	// stronger built-in role, so filtering to this role is the set it holds.
	perms := make([]accesscontrol.Permission, 0, len(desired))
	for seed := range desired {
		if seed.BuiltInRole == string(role) {
			perms = append(perms, accesscontrol.Permission{Action: seed.Action, Scope: seed.Scope})
		}
	}
	return perms
}

func historicJobUserContext(role identity.RoleType, delegated []string) context.Context {
	requester := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "admin-uid",
		OrgID:     historicJobOrgID,
		OrgRole:   role,
		Namespace: historicJobNamespace,
		Login:     "org-admin",
	}
	if len(delegated) > 0 {
		requester.AccessTokenClaims = &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{DelegatedPermissions: delegated},
		}
	}
	ctx := identity.WithRequester(context.Background(), requester)
	return request.WithNamespace(ctx, historicJobNamespace)
}

func historicJobAttributes(verb, name string) k8sauthorizer.Attributes {
	return k8sauthorizer.AttributesRecord{
		User:            &user.DefaultInfo{Name: "org-admin", UID: "admin-uid"},
		Verb:            verb,
		Namespace:       historicJobNamespace,
		APIGroup:        provisioning.GROUP,
		APIVersion:      provisioning.VERSION,
		Resource:        provisioning.HistoricJobResourceInfo.GetName(),
		Name:            name,
		ResourceRequest: true,
	}
}

func attemptHistoricJobWrite(t *testing.T, ctx context.Context, authz k8sauthorizer.Authorizer, validator interface {
	Validate(ctx context.Context, a admission.Attributes, o admission.ObjectInterfaces) error
}, store *historicJobStorage, verb string) {
	t.Helper()

	name := finishedJobName
	obj := forgedHistoricJob()
	operation := admission.Update
	switch verb {
	case utils.VerbCreate:
		name = "forged-sync"
		obj.Name = name
		operation = admission.Create
	case utils.VerbDelete:
		obj = finishedHistoricJob()
		operation = admission.Delete
	case utils.VerbUpdate, utils.VerbPatch:
		// PUT and PATCH carry the resourceVersion the client read. Copy it from
		// the stored record so the update is the same request the apiserver accepts.
		current, getErr := store.Get(ctx, finishedJobName, &metav1.GetOptions{})
		require.NoError(t, getErr)
		accessor, accErr := meta.Accessor(current)
		require.NoError(t, accErr)
		obj.ResourceVersion = accessor.GetResourceVersion()
	}

	decision, _, err := authz.Authorize(ctx, historicJobAttributes(verb, name))
	require.NoError(t, err)
	if decision != k8sauthorizer.DecisionAllow {
		return
	}

	attrs := admission.NewAttributesRecord(
		obj,
		finishedHistoricJob(),
		provisioning.HistoricJobResourceInfo.GroupVersionKind(),
		historicJobNamespace,
		name,
		provisioning.HistoricJobResourceInfo.GroupVersionResource(),
		"",
		operation,
		nil,
		false,
		&user.DefaultInfo{Name: "org-admin"},
	)
	if err := validator.Validate(ctx, attrs, nil); err != nil {
		return
	}

	switch verb {
	case utils.VerbCreate:
		_, err = store.Create(ctx, obj, rest.ValidateAllObjectFunc, &metav1.CreateOptions{})
	case utils.VerbUpdate, utils.VerbPatch:
		_, _, err = store.Update(ctx, finishedJobName, rest.DefaultUpdatedObjectInfo(obj), rest.ValidateAllObjectFunc, rest.ValidateAllObjectUpdateFunc, false, &metav1.UpdateOptions{})
	case utils.VerbDelete:
		_, _, err = store.Delete(ctx, finishedJobName, rest.ValidateAllObjectFunc, &metav1.DeleteOptions{})
	default:
		t.Fatalf("unhandled verb %s", verb)
	}
	// A refusal from the store leaves the finished record in place. The caller
	// checks repository history either way.
	_ = err
}

func finishedHistoricJob() *provisioning.HistoricJob {
	return &provisioning.HistoricJob{
		ObjectMeta: metav1.ObjectMeta{
			Name:      finishedJobName,
			Namespace: historicJobNamespace,
			Labels: map[string]string{
				provjobs.LabelRepository: finishedRepository,
			},
		},
		Spec: provisioning.JobSpec{
			Action:     provisioning.JobActionDelete,
			Repository: finishedRepository,
			Delete: &provisioning.DeleteJobOptions{
				Paths: []string{finishedPath},
			},
		},
		Status: provisioning.JobStatus{
			State:   provisioning.JobStateSuccess,
			Message: "deleted overview dashboard",
		},
	}
}

func forgedHistoricJob() *provisioning.HistoricJob {
	return &provisioning.HistoricJob{
		ObjectMeta: metav1.ObjectMeta{
			Name:      finishedJobName,
			Namespace: historicJobNamespace,
			Labels: map[string]string{
				provjobs.LabelRepository: "forged-repo",
			},
		},
		Spec: provisioning.JobSpec{
			Action:     provisioning.JobActionDelete,
			Repository: "forged-repo",
			Delete: &provisioning.DeleteJobOptions{
				Paths: []string{"secrets/credentials.json"},
			},
		},
		Status: provisioning.JobStatus{
			State:   provisioning.JobStateError,
			Message: "sync failed",
		},
	}
}

func assertFinishedJob(t *testing.T, job *provisioning.Job) {
	t.Helper()
	require.Equal(t, finishedJobName, job.Name)
	require.Equal(t, provisioning.JobActionDelete, job.Spec.Action)
	require.Equal(t, finishedRepository, job.Spec.Repository)
	require.NotNil(t, job.Spec.Delete)
	require.Equal(t, []string{finishedPath}, job.Spec.Delete.Paths)
	require.Equal(t, provisioning.JobStateSuccess, job.Status.State)
	require.Equal(t, "deleted overview dashboard", job.Status.Message)
}

func readRepositoryHistory(t *testing.T, ctx context.Context, store *historicJobStorage, repo string) *provisioning.JobList {
	t.Helper()
	reader, err := provjobs.NewStorageBackedHistory(store)
	require.NoError(t, err)
	list, err := reader.RecentJobs(ctx, historicJobNamespace, repo)
	require.NoError(t, err)
	return list
}

func seedFinishedJob(t *testing.T, store *historicJobStorage) {
	t.Helper()
	ctx := request.WithNamespace(context.Background(), historicJobNamespace)
	_, err := store.Create(ctx, finishedHistoricJob(), rest.ValidateAllObjectFunc, &metav1.CreateOptions{})
	require.NoError(t, err)
}

func newHistoricJobTestStore(t *testing.T) *historicJobStorage {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, provisioning.AddToScheme(scheme))
	info := provisioning.HistoricJobResourceInfo
	strategy := grafanaregistry.NewCompleteStrategy(scheme, info.GroupVersion())
	mem := newHistoricJobMemoryStorage()
	reg := &genericregistry.Store{
		NewFunc:                   info.NewFunc,
		NewListFunc:               info.NewListFunc,
		KeyRootFunc:               grafanaregistry.KeyRootFunc(info.GroupResource()),
		KeyFunc:                   grafanaregistry.NamespaceKeyFunc(info.GroupResource()),
		PredicateFunc:             grafanaregistry.Matcher,
		DefaultQualifiedResource:  info.GroupResource(),
		SingularQualifiedResource: info.SingularGroupResource(),
		TableConvertor:            info.TableConverter(),
		CreateStrategy:            strategy,
		UpdateStrategy:            strategy,
		DeleteStrategy:            strategy,
		Storage:                   genericregistry.DryRunnableStorage{Storage: mem},
		ObjectNameFunc: func(obj runtime.Object) (string, error) {
			accessor, err := meta.Accessor(obj)
			if err != nil {
				return "", err
			}
			return accessor.GetName(), nil
		},
	}
	return &historicJobStorage{Store: reg}
}

// historicJobMemoryStorage is the storage.Interface the historic job registry
// store calls. It records the objects the real store accepts.
type historicJobMemoryStorage struct {
	mu      sync.Mutex
	items   map[string]runtime.Object
	version uint64
}

func newHistoricJobMemoryStorage() *historicJobMemoryStorage {
	return &historicJobMemoryStorage{items: map[string]runtime.Object{}}
}

func (m *historicJobMemoryStorage) versioner() storage.APIObjectVersioner {
	return storage.APIObjectVersioner{}
}

func (m *historicJobMemoryStorage) Versioner() storage.Versioner {
	return m.versioner()
}

func (m *historicJobMemoryStorage) Create(_ context.Context, key string, obj, out runtime.Object, _ uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.items[key]; ok {
		return storage.NewKeyExistsError(key, 0)
	}
	m.version++
	stored := obj.DeepCopyObject()
	if err := m.versioner().UpdateObject(stored, m.version); err != nil {
		return err
	}
	m.items[key] = stored
	return copyRuntimeObject(stored, out)
}

func (m *historicJobMemoryStorage) Delete(_ context.Context, key string, out runtime.Object, _ *storage.Preconditions, _ storage.ValidateObjectFunc, _ runtime.Object, _ storage.DeleteOptions) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.items[key]
	if !ok {
		return storage.NewKeyNotFoundError(key, 0)
	}
	delete(m.items, key)
	if out != nil {
		return copyRuntimeObject(cur, out)
	}
	return nil
}

func (m *historicJobMemoryStorage) Watch(context.Context, string, storage.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("watch is not used by historic job history reads")
}

func (m *historicJobMemoryStorage) Get(_ context.Context, key string, opts storage.GetOptions, objPtr runtime.Object) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.items[key]
	if !ok {
		if opts.IgnoreNotFound {
			return nil
		}
		return storage.NewKeyNotFoundError(key, 0)
	}
	return copyRuntimeObject(cur, objPtr)
}

func (m *historicJobMemoryStorage) GetList(_ context.Context, key string, opts storage.ListOptions, listObj runtime.Object) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	list, ok := listObj.(*provisioning.HistoricJobList)
	if !ok {
		return fmt.Errorf("expected HistoricJobList, got %T", listObj)
	}
	list.Items = nil
	for storedKey, obj := range m.items {
		if opts.Recursive && len(key) > 0 && !hasKeyPrefix(storedKey, key) {
			continue
		}
		if !opts.Recursive && storedKey != key {
			continue
		}
		match, err := opts.Predicate.Matches(obj)
		if err != nil {
			return err
		}
		if !match {
			continue
		}
		item, ok := obj.(*provisioning.HistoricJob)
		if !ok {
			return fmt.Errorf("expected HistoricJob, got %T", obj)
		}
		list.Items = append(list.Items, *item.DeepCopy())
	}
	return nil
}

func (m *historicJobMemoryStorage) GuaranteedUpdate(_ context.Context, key string, dest runtime.Object, ignoreNotFound bool, preconditions *storage.Preconditions, tryUpdate storage.UpdateFunc, _ runtime.Object) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.items[key]
	if !ok {
		if !ignoreNotFound {
			return storage.NewKeyNotFoundError(key, 0)
		}
		cur = dest.DeepCopyObject()
	} else {
		cur = cur.DeepCopyObject()
	}
	if preconditions != nil {
		if err := preconditions.Check(key, cur); err != nil {
			return err
		}
	}
	updated, _, err := tryUpdate(cur, storage.ResponseMeta{})
	if err != nil {
		return err
	}
	m.version++
	stored := updated.DeepCopyObject()
	if err := m.versioner().UpdateObject(stored, m.version); err != nil {
		return err
	}
	m.items[key] = stored
	return copyRuntimeObject(stored, dest)
}

func (m *historicJobMemoryStorage) Stats(context.Context) (storage.Stats, error) {
	return storage.Stats{}, nil
}
func (m *historicJobMemoryStorage) ReadinessCheck() error                      { return nil }
func (m *historicJobMemoryStorage) RequestWatchProgress(context.Context) error { return nil }
func (m *historicJobMemoryStorage) GetCurrentResourceVersion(context.Context) (uint64, error) {
	return m.version, nil
}
func (m *historicJobMemoryStorage) EnableResourceSizeEstimation(storage.KeysFunc) error { return nil }
func (m *historicJobMemoryStorage) CompactRevision() int64                              { return 0 }

func hasKeyPrefix(key, prefix string) bool {
	if len(key) < len(prefix) {
		return false
	}
	return key[:len(prefix)] == prefix
}

func copyRuntimeObject(from, to runtime.Object) error {
	if to == nil {
		return nil
	}
	src := reflect.ValueOf(from.DeepCopyObject())
	dst := reflect.ValueOf(to)
	if src.Kind() != reflect.Ptr || dst.Kind() != reflect.Ptr || src.IsNil() || dst.IsNil() {
		return fmt.Errorf("cannot copy %T into %T", from, to)
	}
	if src.Elem().Type() != dst.Elem().Type() {
		return fmt.Errorf("cannot copy %T into %T", from, to)
	}
	dst.Elem().Set(src.Elem())
	return nil
}

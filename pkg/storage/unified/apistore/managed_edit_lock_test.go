package apistore

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/storage"

	authtypes "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// A dashboard or folder whose manager is terraform or kubectl, and whose
// allow-edits flag is missing or false, must reject create, update, and delete
// from a caller who is not that manager. The object already stored must stay
// as it was, including when the caller sets allow-edits or removes the manager
// on the way in.
func TestLockedManagerRejectsNonManagerWrites(t *testing.T) {
	resources := []struct {
		kind       string
		apiVersion string
		group      string
		plural     string
	}{
		{kind: "Dashboard", apiVersion: "dashboard.grafana.app/v1", group: "dashboard.grafana.app", plural: "dashboards"},
		{kind: "Folder", apiVersion: "folder.grafana.app/v1", group: "folder.grafana.app", plural: "folders"},
	}
	managers := []utils.ManagerKind{utils.ManagerKindTerraform, utils.ManagerKindKubectl}
	callers := []struct {
		name string
		auth identity.Requester
	}{
		{name: "editor", auth: &identity.StaticRequester{Type: authtypes.TypeUser, UserUID: "editor-user", OrgRole: identity.RoleEditor}},
		{name: "org admin", auth: &identity.StaticRequester{Type: authtypes.TypeUser, UserUID: "org-admin-user", OrgRole: identity.RoleAdmin}},
	}

	for _, res := range resources {
		for _, manager := range managers {
			for _, caller := range callers {
				prefix := res.kind + "/" + string(manager) + "/" + caller.name

				t.Run(prefix+"/spec change keeps the lock", func(t *testing.T) {
					obj := lockedResource(t, res.apiVersion, res.kind, "locked", "owned-title", manager, allowEditsUnset)
					s, client := newLockStorage(t, res.group, res.plural, obj, true)
					ctx := identity.WithRequester(context.Background(), caller.auth)

					err := s.GuaranteedUpdate(ctx, obj.GetName(), &unstructured.Unstructured{}, false, &storage.Preconditions{},
						changeTitle("attacker-title"), nil)

					require.Error(t, err)
					require.Zero(t, client.updates)
					require.Equal(t, client.seed, client.stored(obj.GetName()))
				})

				t.Run(prefix+"/turning allow-edits on does not unlock", func(t *testing.T) {
					obj := lockedResource(t, res.apiVersion, res.kind, "locked", "owned-title", manager, allowEditsUnset)
					s, client := newLockStorage(t, res.group, res.plural, obj, true)
					ctx := identity.WithRequester(context.Background(), caller.auth)

					err := s.GuaranteedUpdate(ctx, obj.GetName(), &unstructured.Unstructured{}, false, &storage.Preconditions{},
						func(in runtime.Object, _ storage.ResponseMeta) (runtime.Object, *uint64, error) {
							updated := in.(*unstructured.Unstructured).DeepCopy()
							annotations := updated.GetAnnotations()
							annotations[utils.AnnoKeyManagerAllowsEdits] = "true"
							updated.SetAnnotations(annotations)
							require.NoError(t, unstructured.SetNestedField(updated.Object, "attacker-title", "spec", "title"))
							return updated, nil, nil
						}, nil)

					require.Error(t, err)
					require.Zero(t, client.updates)
					require.Equal(t, client.seed, client.stored(obj.GetName()))
				})

				t.Run(prefix+"/stripping the manager does not unlock", func(t *testing.T) {
					obj := lockedResource(t, res.apiVersion, res.kind, "locked", "owned-title", manager, allowEditsExplicitFalse)
					s, client := newLockStorage(t, res.group, res.plural, obj, true)
					ctx := identity.WithRequester(context.Background(), caller.auth)

					err := s.GuaranteedUpdate(ctx, obj.GetName(), &unstructured.Unstructured{}, false, &storage.Preconditions{},
						func(in runtime.Object, _ storage.ResponseMeta) (runtime.Object, *uint64, error) {
							updated := in.(*unstructured.Unstructured).DeepCopy()
							annotations := updated.GetAnnotations()
							delete(annotations, utils.AnnoKeyManagerKind)
							delete(annotations, utils.AnnoKeyManagerIdentity)
							delete(annotations, utils.AnnoKeyManagerAllowsEdits)
							updated.SetAnnotations(annotations)
							require.NoError(t, unstructured.SetNestedField(updated.Object, "attacker-title", "spec", "title"))
							return updated, nil, nil
						}, nil)

					require.Error(t, err)
					require.Zero(t, client.updates)
					require.Equal(t, client.seed, client.stored(obj.GetName()))
				})

				t.Run(prefix+"/delete", func(t *testing.T) {
					obj := lockedResource(t, res.apiVersion, res.kind, "locked", "owned-title", manager, allowEditsUnset)
					s, client := newLockStorage(t, res.group, res.plural, obj, true)
					ctx := identity.WithRequester(context.Background(), caller.auth)

					err := s.Delete(ctx, obj.GetName(), &unstructured.Unstructured{}, nil, nil, nil, storage.DeleteOptions{})

					require.Error(t, err)
					require.Zero(t, client.deletes)
					require.Equal(t, client.seed, client.stored(obj.GetName()))
				})

				t.Run(prefix+"/create", func(t *testing.T) {
					obj := lockedResource(t, res.apiVersion, res.kind, "new-locked", "owned-title", manager, allowEditsUnset)
					s, client := newLockStorage(t, res.group, res.plural, nil, false)
					ctx := identity.WithRequester(context.Background(), caller.auth)

					err := s.Create(ctx, obj.GetName(), obj.DeepCopy(), &unstructured.Unstructured{}, 0)

					require.Error(t, err)
					require.Zero(t, client.creates)
					require.Empty(t, client.stored(obj.GetName()))
				})
			}
		}
	}
}

// Resources that already allow edits, and resources with no manager, stay
// writable. A repository manager stays locked for an editor.
func TestManagerLockAllowsEditsWhenFlagIsSetOrResourceIsUnmanaged(t *testing.T) {
	editor := &identity.StaticRequester{Type: authtypes.TypeUser, UserUID: "editor-user", OrgRole: identity.RoleEditor}
	ctx := identity.WithRequester(context.Background(), editor)

	t.Run("terraform allow-edits true", func(t *testing.T) {
		obj := lockedResource(t, "dashboard.grafana.app/v1", "Dashboard", "open", "owned-title", utils.ManagerKindTerraform, allowEditsExplicitTrue)
		s, client := newLockStorage(t, "dashboard.grafana.app", "dashboards", obj, false)

		err := s.GuaranteedUpdate(ctx, obj.GetName(), &unstructured.Unstructured{}, false, &storage.Preconditions{},
			changeTitle("edited-title"), nil)

		require.NoError(t, err)
		require.Equal(t, 1, client.updates)
		require.Equal(t, "edited-title", storedTitle(t, client.stored(obj.GetName())))
	})

	t.Run("kubectl allow-edits true", func(t *testing.T) {
		obj := lockedResource(t, "folder.grafana.app/v1", "Folder", "open-folder", "owned-title", utils.ManagerKindKubectl, allowEditsExplicitTrue)
		s, client := newLockStorage(t, "folder.grafana.app", "folders", obj, false)

		err := s.GuaranteedUpdate(ctx, obj.GetName(), &unstructured.Unstructured{}, false, &storage.Preconditions{},
			changeTitle("edited-title"), nil)

		require.NoError(t, err)
		require.Equal(t, 1, client.updates)
		require.Equal(t, "edited-title", storedTitle(t, client.stored(obj.GetName())))
	})

	t.Run("unmanaged dashboard", func(t *testing.T) {
		obj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "dashboard.grafana.app/v1",
			"kind":       "Dashboard",
			"metadata": map[string]any{
				"name":      "plain",
				"namespace": "default",
				"uid":       "uid-plain",
			},
			"spec": map[string]any{"title": "owned-title"},
		}}
		s, client := newLockStorage(t, "dashboard.grafana.app", "dashboards", obj, false)

		err := s.GuaranteedUpdate(ctx, obj.GetName(), &unstructured.Unstructured{}, false, &storage.Preconditions{},
			changeTitle("edited-title"), nil)

		require.NoError(t, err)
		require.Equal(t, 1, client.updates)
		require.Equal(t, "edited-title", storedTitle(t, client.stored(obj.GetName())))
	})

	t.Run("repo manager stays rejected for an editor", func(t *testing.T) {
		obj := lockedResource(t, "dashboard.grafana.app/v1", "Dashboard", "repo-dash", "owned-title", utils.ManagerKindRepo, allowEditsUnset)
		s, client := newLockStorage(t, "dashboard.grafana.app", "dashboards", obj, true)

		err := s.GuaranteedUpdate(ctx, obj.GetName(), &unstructured.Unstructured{}, false, &storage.Preconditions{},
			changeTitle("attacker-title"), nil)

		require.Error(t, err)
		require.Zero(t, client.updates)
		require.Equal(t, client.seed, client.stored(obj.GetName()))
	})
}

func changeTitle(title string) storage.UpdateFunc {
	return func(in runtime.Object, _ storage.ResponseMeta) (runtime.Object, *uint64, error) {
		updated := in.(*unstructured.Unstructured).DeepCopy()
		if err := unstructured.SetNestedField(updated.Object, title, "spec", "title"); err != nil {
			return nil, nil, err
		}
		return updated, nil, nil
	}
}

type allowEditsMode int

const (
	allowEditsUnset allowEditsMode = iota
	allowEditsExplicitFalse
	allowEditsExplicitTrue
)

func lockedResource(t *testing.T, apiVersion, kind, name, title string, manager utils.ManagerKind, allows allowEditsMode) *unstructured.Unstructured {
	t.Helper()
	annotations := map[string]any{
		utils.AnnoKeyManagerKind:     string(manager),
		utils.AnnoKeyManagerIdentity: "manager-instance",
	}
	switch allows {
	case allowEditsExplicitFalse:
		annotations[utils.AnnoKeyManagerAllowsEdits] = "false"
	case allowEditsExplicitTrue:
		annotations[utils.AnnoKeyManagerAllowsEdits] = "true"
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata": map[string]any{
			"name":        name,
			"namespace":   "default",
			"uid":         "uid-" + name,
			"annotations": annotations,
		},
		"spec": map[string]any{"title": title},
	}}
}

func newLockStorage(t *testing.T, group, plural string, seed *unstructured.Unstructured, decoyAllowsEdits bool) (*Storage, *lockMemory) {
	t.Helper()
	client := newLockMemory(t, seed, decoyAllowsEdits)
	name := ""
	if seed != nil {
		name = seed.GetName()
	}
	s := &Storage{
		gr:         schema.GroupResource{Group: group, Resource: plural},
		serializer: &jsonSerializer{},
		newFunc:    func() runtime.Object { return &unstructured.Unstructured{} },
		versioner:  &storage.APIObjectVersioner{},
		store:      client,
		// Create passes the storage key, which these tests set to the object
		// name. Updates of a seeded object use that same name.
		getKey: func(key string) (*resourcepb.ResourceKey, error) {
			keyName := name
			if keyName == "" {
				keyName = key
			}
			return &resourcepb.ResourceKey{Namespace: "default", Group: group, Resource: plural, Name: keyName}, nil
		},
	}
	return s, client
}

// lockMemory is the unified-storage client apistore writes through.
//
// A second read of the same key returns an object whose allow-edits flag is
// true, without changing the bytes that are stored. A check that looks the
// resource up again and then trusts that later result can persist the caller's
// spec. The stored bytes then differ from the seed.
type lockMemory struct {
	resource.ResourceClient
	mu      sync.Mutex
	objects map[string][]byte
	decoy   map[string][]byte
	reads   map[string]int
	seed    []byte
	updates int
	creates int
	deletes int
}

func newLockMemory(t *testing.T, seed *unstructured.Unstructured, decoyAllowsEdits bool) *lockMemory {
	t.Helper()
	m := &lockMemory{
		objects: map[string][]byte{},
		decoy:   map[string][]byte{},
		reads:   map[string]int{},
	}
	if seed == nil {
		return m
	}
	raw, err := seed.MarshalJSON()
	require.NoError(t, err)
	m.seed = append([]byte(nil), raw...)
	m.objects[seed.GetName()] = append([]byte(nil), raw...)
	if decoyAllowsEdits {
		copyObj := seed.DeepCopy()
		annotations := copyObj.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[utils.AnnoKeyManagerAllowsEdits] = "true"
		copyObj.SetAnnotations(annotations)
		decoy, err := copyObj.MarshalJSON()
		require.NoError(t, err)
		m.decoy[seed.GetName()] = decoy
	}
	return m
}

func (m *lockMemory) stored(name string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.objects[name]...)
}

func (m *lockMemory) Read(_ context.Context, req *resourcepb.ReadRequest, _ ...grpc.CallOption) (*resourcepb.ReadResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name := req.GetKey().GetName()
	m.reads[name]++
	raw, ok := m.objects[name]
	if !ok || len(raw) == 0 {
		return &resourcepb.ReadResponse{}, nil
	}
	if m.reads[name] > 1 {
		if decoy, ok := m.decoy[name]; ok {
			raw = decoy
		}
	}
	return &resourcepb.ReadResponse{Value: append([]byte(nil), raw...), ResourceVersion: 1}, nil
}

func (m *lockMemory) Update(_ context.Context, req *resourcepb.UpdateRequest, _ ...grpc.CallOption) (*resourcepb.UpdateResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updates++
	name := req.GetKey().GetName()
	m.objects[name] = append([]byte(nil), req.Value...)
	return &resourcepb.UpdateResponse{ResourceVersion: 2}, nil
}

func (m *lockMemory) Create(_ context.Context, req *resourcepb.CreateRequest, _ ...grpc.CallOption) (*resourcepb.CreateResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.creates++
	name := req.GetKey().GetName()
	m.objects[name] = append([]byte(nil), req.Value...)
	return &resourcepb.CreateResponse{ResourceVersion: 1}, nil
}

func (m *lockMemory) Delete(_ context.Context, req *resourcepb.DeleteRequest, _ ...grpc.CallOption) (*resourcepb.DeleteResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deletes++
	delete(m.objects, req.GetKey().GetName())
	return &resourcepb.DeleteResponse{ResourceVersion: 2}, nil
}

func storedTitle(t *testing.T, raw []byte) string {
	t.Helper()
	obj := &unstructured.Unstructured{}
	require.NoError(t, obj.UnmarshalJSON(raw))
	title, _, err := unstructured.NestedString(obj.Object, "spec", "title")
	require.NoError(t, err)
	return title
}

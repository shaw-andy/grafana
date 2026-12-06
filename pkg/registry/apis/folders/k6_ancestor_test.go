package folders

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"

	authlib "github.com/grafana/authlib/types"
	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/user"
)

// k6AncestorStorage is the folder getter admission uses while it walks parents.
//
// A get is allowed when the caller holds folders:read on that folder's name, or
// when the caller is a service account or the in-process service identity.
// Ancestor grants are not consulted here: a grant on a descendant does not
// authorize get of a parent (checkPermissionWithMapping returns on a direct
// name scope, and checkInheritedPermissions only walks ancestors). A denied
// get is a Forbidden error, which is what resource.server.authorizeRead
// returns when access.Check is not allowed. The objects themselves stay in
// the map, so a later read as a service identity still resolves the chain.
type k6AncestorStorage struct {
	*grafanarest.MockStorage
	folders  map[string]*folders.Folder
	readable map[string]bool
}

func (s *k6AncestorStorage) Get(ctx context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	obj, ok := s.folders[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: folders.GROUP, Resource: "folders"}, name)
	}
	if s.canGet(ctx, name) {
		return obj.DeepCopy(), nil
	}
	return nil, apierrors.NewForbidden(
		schema.GroupResource{Group: folders.GROUP, Resource: "folders"},
		name,
		fmt.Errorf("folders:read denied"),
	)
}

func (s *k6AncestorStorage) canGet(ctx context.Context, name string) bool {
	if identity.IsServiceIdentity(ctx) {
		return true
	}
	requester, err := identity.GetRequester(ctx)
	if err != nil {
		return false
	}
	if requester.IsIdentityType(authlib.TypeServiceAccount, authlib.TypeAccessPolicy) {
		return true
	}
	return s.readable[name]
}

// allowMoveAccessClient lets the destination-write and tier checks succeed so a
// k6 rejection is the only reason a move is refused. Both sides of the tier
// comparison are allowed, so the tier does not increase.
type allowMoveAccessClient struct{}

func (allowMoveAccessClient) Check(context.Context, authlib.AuthInfo, authlib.CheckRequest, string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: true}, nil
}

func (allowMoveAccessClient) BatchCheck(_ context.Context, _ authlib.AuthInfo, req authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	results := make(map[string]authlib.BatchCheckResult, len(req.Checks))
	for _, check := range req.Checks {
		results[check.CorrelationID] = authlib.BatchCheckResult{Allowed: true}
	}
	return authlib.BatchCheckResponse{Results: results}, nil
}

func (allowMoveAccessClient) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return func(string, string) bool { return true }, authlib.NoopZookie{}, nil
}

func k6Folder(name, title, parent string) *folders.Folder {
	annotations := map[string]string{}
	if parent != "" {
		annotations[utils.AnnoKeyFolder] = parent
	}
	return &folders.Folder{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   "default",
			Annotations: annotations,
		},
		Spec: folders.FolderSpec{Title: title},
	}
}

func k6Tree() map[string]*folders.Folder {
	return map[string]*folders.Folder{
		accesscontrol.K6FolderUID: k6Folder(accesscontrol.K6FolderUID, "k6", ""),
		"intermediate":            k6Folder("intermediate", "Intermediate", accesscontrol.K6FolderUID),
		"working":                 k6Folder("working", "Working", "intermediate"),
		"leaf":                    k6Folder("leaf", "Leaf", "working"),
		"outside":                 k6Folder("outside", "Outside", folder.GeneralFolderUID),
	}
}

func newK6Builder(t *testing.T, readable map[string]bool) *FolderAPIBuilder {
	t.Helper()
	store := &k6AncestorStorage{
		MockStorage: grafanarest.NewMockStorage(t),
		folders:     k6Tree(),
		readable:    readable,
	}
	const maxDepth = 5
	return &FolderAPIBuilder{
		storage:              store,
		parents:              newParentsGetter(store, maxDepth),
		searcher:             &mockSearchClient{},
		accessClient:         allowMoveAccessClient{},
		maxNestedFolderDepth: maxDepth,
	}
}

func admitFolder(ctx context.Context, b *FolderAPIBuilder, obj, old *folders.Folder, op admission.Operation) error {
	return b.Validate(ctx, admission.NewAttributesRecord(
		obj,
		old,
		folders.SchemeGroupVersion.WithKind("folder"),
		obj.Namespace,
		obj.Name,
		folders.SchemeGroupVersion.WithResource("folders"),
		"",
		op,
		nil,
		false,
		nil,
	), nil)
}

func limitedUserCtx() context.Context {
	return identity.WithRequester(context.Background(), &user.SignedInUser{
		UserID: 7,
		OrgID:  1,
		Login:  "limited",
	})
}

func serviceAccountCtx() context.Context {
	return identity.WithRequester(context.Background(), &user.SignedInUser{
		UserID:           9,
		OrgID:            1,
		Login:            "k6",
		IsServiceAccount: true,
	})
}

// TestK6ContainmentHiddenByUnreadableAncestor covers folder create and move
// admission when a folder the caller cannot get sits between their folder and
// the k6 project. Repeating the same user-scoped walk still cannot see k6, so
// a fix that looks the chain up again as that user keeps failing. Reading the
// chain as a service identity, or treating the unread parent as inside the
// project, rejects the request.
//
// Legacy folder.Service.Move only special-cases the k6 folder uid and then
// updates through the same admission hook, so the update cases below are the
// gate for that path as well. Delete does not consult the ancestor chain.
func TestK6ContainmentHiddenByUnreadableAncestor(t *testing.T) {
	// Grant is folders:read/create/write on the working folder and the outside
	// folder only. "leaf" is included where a case nests one level further.
	limited := map[string]bool{"working": true, "outside": true, "leaf": true}

	t.Run("user cannot create a folder under a nested k6 folder", func(t *testing.T) {
		err := admitFolder(limitedUserCtx(), newK6Builder(t, limited), k6Folder("newchild", "Child", "working"), nil, admission.Create)
		require.ErrorIs(t, err, folder.ErrFolderCannotBeCreatedInK6)
	})

	t.Run("user cannot create a folder under a deeper nested k6 folder", func(t *testing.T) {
		err := admitFolder(limitedUserCtx(), newK6Builder(t, limited), k6Folder("newchild", "Child", "leaf"), nil, admission.Create)
		require.ErrorIs(t, err, folder.ErrFolderCannotBeCreatedInK6)
	})

	t.Run("user cannot move a nested k6 folder to the root", func(t *testing.T) {
		err := admitFolder(
			limitedUserCtx(),
			newK6Builder(t, limited),
			k6Folder("working", "Working", folder.GeneralFolderUID),
			k6Folder("working", "Working", "intermediate"),
			admission.Update,
		)
		require.ErrorIs(t, err, folder.ErrBadRequest)
		require.ErrorContains(t, err, "k6 project may not be moved")
	})

	t.Run("user cannot move a nested k6 folder to a folder they control", func(t *testing.T) {
		err := admitFolder(
			limitedUserCtx(),
			newK6Builder(t, limited),
			k6Folder("working", "Working", "outside"),
			k6Folder("working", "Working", "intermediate"),
			admission.Update,
		)
		require.ErrorIs(t, err, folder.ErrBadRequest)
		require.ErrorContains(t, err, "k6 project may not be moved")
	})

	t.Run("user cannot move a folder into the k6 tree under an unreadable ancestor", func(t *testing.T) {
		err := admitFolder(
			limitedUserCtx(),
			newK6Builder(t, limited),
			k6Folder("outside", "Outside", "working"),
			k6Folder("outside", "Outside", folder.GeneralFolderUID),
			admission.Update,
		)
		require.ErrorIs(t, err, folder.ErrFolderCannotBeMovedToK6)
	})

	t.Run("create is rejected when the caller can read up to k6 but not k6 itself", func(t *testing.T) {
		readable := map[string]bool{"working": true, "intermediate": true}
		err := admitFolder(limitedUserCtx(), newK6Builder(t, readable), k6Folder("newchild", "Child", "working"), nil, admission.Create)
		require.ErrorIs(t, err, folder.ErrFolderCannotBeCreatedInK6)
	})

	t.Run("create is rejected when the caller can read the whole chain", func(t *testing.T) {
		readable := map[string]bool{
			accesscontrol.K6FolderUID: true,
			"intermediate":            true,
			"working":                 true,
		}
		err := admitFolder(limitedUserCtx(), newK6Builder(t, readable), k6Folder("newchild", "Child", "working"), nil, admission.Create)
		require.ErrorIs(t, err, folder.ErrFolderCannotBeCreatedInK6)
	})

	t.Run("create directly inside k6 is rejected without reading k6", func(t *testing.T) {
		err := admitFolder(limitedUserCtx(), newK6Builder(t, limited), k6Folder("newchild", "Child", accesscontrol.K6FolderUID), nil, admission.Create)
		require.ErrorIs(t, err, folder.ErrFolderCannotBeCreatedInK6)
	})

	t.Run("service account can create a folder under the nested k6 folder", func(t *testing.T) {
		err := admitFolder(serviceAccountCtx(), newK6Builder(t, map[string]bool{}), k6Folder("newchild", "Child", "working"), nil, admission.Create)
		require.NoError(t, err)
	})
}

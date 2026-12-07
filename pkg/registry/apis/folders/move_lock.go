package folders

import (
	"context"
	"hash/fnv"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
)

// folderMoveLocks is shared by every folder storage version in this process: the circular
// reference check in validateOnUpdate reads the destination's ancestors, and that read is only
// meaningful if no other parent change in the namespace can be stored before this one is.
var folderMoveLocks [64]sync.Mutex

func folderMoveLock(namespace string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(namespace))
	return &folderMoveLocks[h.Sum32()%uint32(len(folderMoveLocks))]
}

// Update holds the namespace's move lock from the admission check of a parent change until the
// write has finished, so two concurrent moves cannot each validate against the pre-move tree.
func (s *cascadeDeleteStorage) Update(
	ctx context.Context,
	name string,
	objInfo rest.UpdatedObjectInfo,
	createValidation rest.ValidateObjectFunc,
	updateValidation rest.ValidateObjectUpdateFunc,
	forceAllowCreate bool,
	options *metav1.UpdateOptions,
) (runtime.Object, bool, error) {
	if updateValidation == nil {
		return s.Storage.Update(ctx, name, objInfo, createValidation, updateValidation, forceAllowCreate, options)
	}

	var held *sync.Mutex
	defer func() {
		if held != nil {
			held.Unlock()
		}
	}()

	guarded := func(ctx context.Context, obj, old runtime.Object) error {
		if held == nil {
			if namespace, changed := parentChange(ctx, obj, old); changed {
				held = folderMoveLock(namespace)
				held.Lock()
			}
		}
		return updateValidation(ctx, obj, old)
	}
	return s.Storage.Update(ctx, name, objInfo, createValidation, guarded, forceAllowCreate, options)
}

// parentChange reports whether the update moves the folder, along with its namespace. An object
// whose metadata cannot be read is treated as a move so it is still serialized.
func parentChange(ctx context.Context, obj, old runtime.Object) (string, bool) {
	namespace := k8srequest.NamespaceValue(ctx)
	newMeta, err := utils.MetaAccessor(obj)
	if err != nil {
		return namespace, true
	}
	if ns := newMeta.GetNamespace(); ns != "" {
		namespace = ns
	}
	oldMeta, err := utils.MetaAccessor(old)
	if err != nil {
		return namespace, true
	}
	return namespace, newMeta.GetFolder() != oldMeta.GetFolder()
}

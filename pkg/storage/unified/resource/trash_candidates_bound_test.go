package resource

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

func TestKVTrashCandidatesRetainBoundedWindow(t *testing.T) {
	ns := NamespacedResource{Namespace: "default", Group: "apps", Resource: "resources"}
	backend := setupTestStorageBackend(t, func(opts *KVBackendOptions) { opts.DisableStorageServices = true })
	ctx := t.Context()

	const deleted = 7
	var rvs []int64
	for i := range deleted {
		name := fmt.Sprintf("del-%02d", i)
		rv, obj := addTestObject(t, backend, ctx, ns, name, "v1")
		rvs = append(rvs, deleteTestObject(t, backend, ctx, obj, rv, ns, name))
	}

	req := trashListRequest(ns, 1)
	listKey := ListRequestKey{Group: ns.Group, Resource: ns.Resource, Namespace: ns.Namespace}

	got, truncated, err := backend.trashCandidates(ctx, req, listKey, 0, false, 3)
	require.NoError(t, err)
	require.True(t, truncated)
	require.Len(t, got, 3)
	for i, dk := range got {
		require.Equal(t, rvs[deleted-1-i], dk.ResourceVersion)
	}

	var all []int64
	_, err = backend.ListHistory(ctx, trashListRequest(ns, 1<<62), func(iter ListIterator) error {
		for iter.Next() {
			all = append(all, iter.ResourceVersion())
		}
		return iter.Error()
	})
	require.NoError(t, err)
	require.Len(t, all, deleted)
	for i := range all {
		require.Equal(t, rvs[deleted-1-i], all[i])
	}
}

func trashListRequest(ns NamespacedResource, limit int64) *resourcepb.ListRequest {
	return &resourcepb.ListRequest{
		Limit:  limit,
		Source: resourcepb.ListRequest_TRASH,
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{Namespace: ns.Namespace, Group: ns.Group, Resource: ns.Resource},
		},
	}
}

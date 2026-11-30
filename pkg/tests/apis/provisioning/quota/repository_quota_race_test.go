// SPDX-License-Identifier: AGPL-3.0-only

package quota

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/tests/apis/provisioning/common"
)

// Repository creates are admitted by counting objects already in storage and
// then saved in a later call. These tests send the creates that an organization
// administrator is allowed to make, all at once, and require the stored count
// to stay within max_repositories.
//
// They fail while that count is still taken before the save. A second look at
// storage that is not part of the same commit as the insert still lets the
// parallel creates through, so these tests keep failing until the committed
// count cannot pass the cap. Creating an object and deleting it afterwards
// still counts: the watch records every add.
//
// The same admission runs for every repository type. The requests below are
// local repositories so the test does not depend on a remote git server; git
// and github creates use the same validator. v1beta1 PUT and server-side apply
// are not given their own cases: they call the same create-on-update admission
// as the v0alpha1 PUT and apply cases. A merge patch of a missing repository
// does not create one, so it is not a way through this check.

const (
	repositoryQuotaRaceMax      int64 = 2
	repositoryQuotaRaceBurst          = 24
	repositoryQuotaRaceAttempts       = 4
)

func TestIntegrationProvisioning_RepositoryQuotaAdmissionRace(t *testing.T) {
	helper := sharedHelper(t)
	helper.SetQuotaStatus(provisioning.QuotaStatus{MaxRepositories: repositoryQuotaRaceMax})

	sequential := []struct {
		name    string
		version string
		op      raceCreateOp
	}{
		{name: "v0alpha1 POST", version: "v0alpha1", op: racePost},
		{name: "v0alpha1 PUT", version: "v0alpha1", op: racePut},
		{name: "v0alpha1 server-side apply", version: "v0alpha1", op: raceApply},
		{name: "v1beta1 POST", version: "v1beta1", op: racePost},
	}
	for _, tc := range sequential {
		t.Run("sequential "+tc.name, func(t *testing.T) {
			client := raceRepositoryClient(t, helper, tc.version)
			t.Cleanup(func() { deleteAllRepositories(t, client) })
			deleteAllRepositories(t, client)

			for i := int64(0); i < repositoryQuotaRaceMax; i++ {
				name := fmt.Sprintf("quota-race-seq-%d", i)
				obj := raceRepositoryObject(t, helper, tc.version, name)
				require.NoError(t, createRepositoryOnce(t.Context(), client, name, obj, tc.op))
			}
			name := "quota-race-seq-over"
			obj := raceRepositoryObject(t, helper, tc.version, name)
			err := createRepositoryOnce(t.Context(), client, name, obj, tc.op)
			require.Error(t, err)
			require.ErrorContains(t, err, fmt.Sprintf("Maximum number of %d repositories reached", repositoryQuotaRaceMax))
		})
	}

	cases := []struct {
		name    string
		version string
		op      raceCreateOp
	}{
		{name: "v0alpha1 POST", version: "v0alpha1", op: racePost},
		{name: "v0alpha1 PUT", version: "v0alpha1", op: racePut},
		{name: "v0alpha1 server-side apply", version: "v0alpha1", op: raceApply},
		{name: "v1beta1 POST", version: "v1beta1", op: racePost},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := raceRepositoryClient(t, helper, tc.version)
			t.Cleanup(func() { deleteAllRepositories(t, client) })
			assertConcurrentCreatesStayWithinCap(t, helper, client, tc.version, tc.op)
		})
	}
}

type raceCreateOp int

const (
	racePost raceCreateOp = iota
	racePut
	raceApply
)

func assertConcurrentCreatesStayWithinCap(t *testing.T, helper *common.ProvisioningTestHelper, client dynamic.ResourceInterface, version string, op raceCreateOp) {
	t.Helper()

	for attempt := 1; attempt <= repositoryQuotaRaceAttempts; attempt++ {
		deleteAllRepositories(t, client)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		added := watchRepositoryAdds(ctx, t, client)
		objects := make([]*unstructured.Unstructured, repositoryQuotaRaceBurst)
		names := make([]string, repositoryQuotaRaceBurst)
		for i := 0; i < repositoryQuotaRaceBurst; i++ {
			names[i] = fmt.Sprintf("quota-race-%s-%d-%d", version, attempt, i)
			objects[i] = raceRepositoryObject(t, helper, version, names[i])
		}
		succeeded := make([]string, repositoryQuotaRaceBurst)
		errs := make([]error, repositoryQuotaRaceBurst)

		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(repositoryQuotaRaceBurst)
		for i := 0; i < repositoryQuotaRaceBurst; i++ {
			go func(i int) {
				defer wg.Done()
				<-start
				err := createRepositoryOnce(ctx, client, names[i], objects[i], op)
				if isTransientLockError(err) {
					err = createRepositoryOnce(ctx, client, names[i], objects[i].DeepCopy(), op)
				}
				if err == nil || apierrors.IsAlreadyExists(err) {
					succeeded[i] = names[i]
					return
				}
				errs[i] = err
			}(i)
		}
		close(start)
		wg.Wait()
		// Give the watch a moment to observe an add that a later delete might remove.
		time.Sleep(500 * time.Millisecond)
		cancel()
		added.wait()

		listed, err := client.List(t.Context(), metav1.ListOptions{})
		require.NoError(t, err)
		stored := len(listed.Items)
		var storedNames []string
		for _, item := range listed.Items {
			storedNames = append(storedNames, item.GetName())
		}
		created := 0
		for _, name := range succeeded {
			if name != "" {
				created++
			}
		}
		addedCount := 0
		addedNames := added.names()
		for _, name := range addedNames {
			if strings.Contains(name, "quota-race-") {
				addedCount++
			}
		}

		t.Logf("attempt %d op stored=%d created=%d watchedAdds=%d", attempt, stored, created, addedCount)
		if stored > int(repositoryQuotaRaceMax) || created > int(repositoryQuotaRaceMax) || addedCount > int(repositoryQuotaRaceMax) {
			t.Fatalf("repository cap bypassed on attempt %d: max=%d stored=%d (%v) createsAccepted=%d watchedAdds=%d (%v) sampleErrors=%v",
				attempt, repositoryQuotaRaceMax, stored, storedNames, created, addedCount, addedNames, sampleErrors(errs))
		}

		quotaRejections := 0
		for _, err := range errs {
			if err == nil {
				continue
			}
			if isQuotaRejection(err) {
				quotaRejections++
				continue
			}
			t.Fatalf("attempt %d returned an error that is not the repository cap: %v", attempt, err)
		}
		if created < int(repositoryQuotaRaceMax) || quotaRejections == 0 {
			t.Fatalf("attempt %d did not exercise the cap: created=%d quotaRejections=%d errors=%v", attempt, created, quotaRejections, sampleErrors(errs))
		}
	}
}

func createRepositoryOnce(ctx context.Context, client dynamic.ResourceInterface, name string, obj *unstructured.Unstructured, op raceCreateOp) error {
	switch op {
	case racePost:
		_, err := client.Create(ctx, obj, metav1.CreateOptions{})
		return err
	case racePut:
		_, err := client.Update(ctx, obj, metav1.UpdateOptions{})
		return err
	case raceApply:
		_, err := client.Apply(ctx, name, obj, metav1.ApplyOptions{FieldManager: "quota-race-test", Force: true})
		return err
	default:
		return fmt.Errorf("unknown create operation %d", op)
	}
}

func isQuotaRejection(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Maximum number of") && strings.Contains(err.Error(), "repositories reached")
}

func isTransientLockError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked") ||
		strings.Contains(msg, "SQLITE_BUSY")
}

func sampleErrors(errs []error) []string {
	var out []string
	for _, err := range errs {
		if err == nil {
			continue
		}
		out = append(out, err.Error())
		if len(out) == 3 {
			break
		}
	}
	return out
}

type repositoryAddWatch struct {
	mu    sync.Mutex
	added map[string]struct{}
	done  sync.WaitGroup
}

func (w *repositoryAddWatch) wait() {
	w.done.Wait()
}

func (w *repositoryAddWatch) names() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	names := make([]string, 0, len(w.added))
	for name := range w.added {
		names = append(names, name)
	}
	return names
}

func watchRepositoryAdds(ctx context.Context, t *testing.T, client dynamic.ResourceInterface) *repositoryAddWatch {
	t.Helper()
	current, err := client.List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	watcher, err := client.Watch(ctx, metav1.ListOptions{ResourceVersion: current.GetResourceVersion()})
	require.NoError(t, err)
	t.Cleanup(watcher.Stop)
	seen := &repositoryAddWatch{added: map[string]struct{}{}}
	seen.done.Add(1)
	go func() {
		defer seen.done.Done()
		defer watcher.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-watcher.ResultChan():
				if !ok {
					return
				}
				obj, ok := ev.Object.(*unstructured.Unstructured)
				if !ok || obj == nil || ev.Type != watch.Added {
					continue
				}
				seen.mu.Lock()
				seen.added[obj.GetName()] = struct{}{}
				seen.mu.Unlock()
			}
		}
	}()
	return seen
}

func raceRepositoryClient(t *testing.T, helper *common.ProvisioningTestHelper, version string) dynamic.ResourceInterface {
	t.Helper()
	cfg := rest.CopyConfig(helper.Org1.Admin.NewRestConfig())
	cfg.QPS = 500
	cfg.Burst = 500
	client, err := dynamic.NewForConfig(cfg)
	require.NoError(t, err)
	gvr := schema.GroupVersionResource{Group: provisioning.GROUP, Version: version, Resource: "repositories"}
	return client.Resource(gvr).Namespace("default")
}

func raceRepositoryObject(t *testing.T, helper *common.ProvisioningTestHelper, version, name string) *unstructured.Unstructured {
	t.Helper()
	obj := helper.RenderObject(t, common.TestdataPath("local.json.tmpl"), map[string]any{
		"Name":          name,
		"SyncEnabled":   true,
		"SyncTarget":    "folder",
		"Path":          helper.ProvisioningPath,
		"WorkflowsJSON": `["write"]`,
	})
	obj.SetAPIVersion(provisioning.GROUP + "/" + version)
	obj.SetName(name)
	return obj
}

func deleteAllRepositories(t *testing.T, client dynamic.ResourceInterface) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	list, err := client.List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list repositories before delete: %v", err)
	}
	for _, item := range list.Items {
		clearFinalizers(ctx, client, item.GetName())
		if err := client.Delete(ctx, item.GetName(), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("delete repository %s: %v", item.GetName(), err)
		}
	}

	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		remaining, err := client.List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list repositories while deleting: %v", err)
		}
		if len(remaining.Items) == 0 {
			return
		}
		for _, item := range remaining.Items {
			clearFinalizers(ctx, client, item.GetName())
			_ = client.Delete(ctx, item.GetName(), metav1.DeleteOptions{})
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("timed out deleting repositories")
}

func clearFinalizers(ctx context.Context, client dynamic.ResourceInterface, name string) {
	patch := []byte(`{"metadata":{"finalizers":[]}}`)
	_, _ = client.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
}

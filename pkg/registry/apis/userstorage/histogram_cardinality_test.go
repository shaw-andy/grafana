package userstorage

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	userstorage "github.com/grafana/grafana/pkg/apis/userstorage/v0alpha1"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
)

// TestSignedInViewerCannotGrowUserStorageHistogram checks the security property
// that a signed-in Viewer cannot make the user-storage size histogram retain a
// new series for every service prefix they choose.
//
// Creates go through the same authorizer chain and rest.BeforeCreate path the
// apiserver store uses. Updates go through rest.BeforeUpdate, including updates
// the apiserver then rejects. Deletes go through rest.BeforeDelete on the
// generic strategy wired as the store's delete strategy. Series recorded by a
// request must not accumulate one per caller-chosen prefix, and deleting the
// object must not be what keeps that set bounded.
func TestSignedInViewerCannotGrowUserStorageHistogram(t *testing.T) {
	const (
		namespace = "default"
		userUID   = "vieweruid"
		attempts  = 12
	)

	scheme := runtime.NewScheme()
	require.NoError(t, userstorage.AddToScheme(scheme))

	reg := prometheus.NewRegistry()
	strategy := newStrategy(scheme, userstorage.SchemeGroupVersion, reg)
	if err := reg.Register(userstorageSize); err != nil {
		var already prometheus.AlreadyRegisteredError
		require.ErrorAs(t, err, &already)
	}

	viewer := &identity.StaticRequester{
		Type:      "user",
		UserUID:   userUID,
		UserID:    42,
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: namespace,
	}
	ctx := genericapirequest.WithNamespace(identity.WithRequester(context.Background(), viewer), namespace)

	authz := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	authz.Register((&UserStorageAPIBuilder{}).GetGroupVersion(), (&UserStorageAPIBuilder{}).GetAuthorizer())

	before := histogramLabelSets(t, userstorageSize)
	gatheredBefore := gatheredHistogramLabelSets(t, reg)

	var created []runtime.Object
	createAttempts := 0
	for i := 0; i < attempts; i++ {
		name := prefix(i, "create") + ":" + userUID
		decision, _, err := authz.Authorize(ctx, createAttrs())
		require.NoError(t, err)
		if decision != authorizer.DecisionAllow {
			continue
		}
		createAttempts++
		obj := userStorageObject(name, namespace)
		rest.FillObjectMetaSystemFields(obj)
		// BeforeCreate runs strategy validation, which is where the histogram
		// is observed, and then the apiserver's object-meta checks. A series
		// recorded before a later refusal is still retained by the client.
		if err := rest.BeforeCreate(strategy, ctx, obj); err != nil {
			continue
		}
		created = append(created, obj)
	}
	afterCreate := histogramLabelSets(t, userstorageSize)
	createDelta := afterCreate - before

	updateAttempts := 0
	for i := 0; i < attempts; i++ {
		// The URL name is the viewer's own object. The body carries a different
		// service prefix. Authorization is on the URL name; the histogram reads
		// the object that was submitted.
		urlName := prefix(0, "create") + ":" + userUID
		bodyName := prefix(i, "update") + ":" + userUID
		decision, _, err := authz.Authorize(ctx, updateAttrs(urlName))
		require.NoError(t, err)
		if decision != authorizer.DecisionAllow {
			continue
		}
		updateAttempts++
		oldObj := userStorageObject(urlName, namespace)
		rest.FillObjectMetaSystemFields(oldObj)
		oldObj.SetResourceVersion("1")
		newObj := userStorageObject(bodyName, namespace)
		newObj.SetResourceVersion("1")
		newObj.SetUID(oldObj.GetUID())
		newObj.SetCreationTimestamp(oldObj.GetCreationTimestamp())
		// The error is ignored on purpose. BeforeUpdate rejects a service prefix
		// that differs from the stored name, and the histogram must not retain
		// a series for a request the apiserver refuses.
		_ = rest.BeforeUpdate(strategy, ctx, newObj, oldObj)
	}
	afterUpdate := histogramLabelSets(t, userstorageSize)
	updateDelta := afterUpdate - afterCreate

	// storage.go wires the generic strategy, not the user-storage strategy, as
	// the delete strategy. Deleting must not be required to drop series that
	// the create and update paths already retained.
	deleteStrategy := grafanaregistry.NewStrategy(scheme, userstorage.SchemeGroupVersion)
	for _, obj := range created {
		_, _, err := rest.BeforeDelete(deleteStrategy, ctx, obj, metav1.NewDeleteOptions(0))
		require.NoError(t, err)
	}
	afterDelete := histogramLabelSets(t, userstorageSize)

	// Report every violation. Stopping at the first one would hide whether
	// updates and deletes also retain series.
	if createDelta >= positiveAttempts(createAttempts) {
		t.Errorf("create path retained %d histogram label sets for %d viewer requests; cardinality must not track caller-chosen service prefixes (before=%d after=%d)",
			createDelta, createAttempts, before, afterCreate)
	}
	if updateDelta >= positiveAttempts(updateAttempts) {
		t.Errorf("update path retained %d histogram label sets for %d viewer requests; cardinality must not track caller-chosen service prefixes (before=%d after=%d)",
			updateDelta, updateAttempts, afterCreate, afterUpdate)
	}
	if afterDelete != afterUpdate {
		t.Errorf("deleting user storage objects changed histogram cardinality from %d to %d", afterUpdate, afterDelete)
	}

	// Gathering the registry is the scrape path. The process registerer exposes
	// this same collector on /metrics.
	gatheredDelta := gatheredHistogramLabelSets(t, reg) - gatheredBefore
	if gatheredDelta >= positiveAttempts(createAttempts+updateAttempts) {
		t.Errorf("metrics gather grew by %d histogram label sets across %d viewer requests",
			gatheredDelta, createAttempts+updateAttempts)
	}
}

func positiveAttempts(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

func prefix(i int, kind string) string {
	return "zzsvc" + kind + strings.Repeat("x", i%3) + string(rune('a'+i))
}

func createAttrs() authorizer.AttributesRecord {
	return authorizer.AttributesRecord{
		Verb:            "create",
		Namespace:       "default",
		APIGroup:        userstorage.GROUP,
		APIVersion:      userstorage.VERSION,
		Resource:        "user-storage",
		Name:            "",
		ResourceRequest: true,
	}
}

func updateAttrs(name string) authorizer.AttributesRecord {
	return authorizer.AttributesRecord{
		Verb:            "update",
		Namespace:       "default",
		APIGroup:        userstorage.GROUP,
		APIVersion:      userstorage.VERSION,
		Resource:        "user-storage",
		Name:            name,
		ResourceRequest: true,
	}
}

func userStorageObject(name, namespace string) *userstorage.UserStorage {
	return &userstorage.UserStorage{
		TypeMeta: metav1.TypeMeta{
			APIVersion: userstorage.SchemeGroupVersion.String(),
			Kind:       "UserStorage",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: userstorage.UserStorageSpec{
			Data: map[string]string{"k": "v"},
		},
	}
}

// histogramLabelSets counts distinct label combinations currently retained by
// the user-storage size histogram. Bucket series share a combination, so the
// le label is ignored.
func histogramLabelSets(t *testing.T, c prometheus.Collector) int {
	t.Helper()
	ch := make(chan prometheus.Metric, 128)
	go func() {
		c.Collect(ch)
		close(ch)
	}()
	sets := map[string]struct{}{}
	for metric := range ch {
		var dm dto.Metric
		require.NoError(t, metric.Write(&dm))
		sets[labelSetSignature(dm.GetLabel())] = struct{}{}
	}
	return len(sets)
}

func gatheredHistogramLabelSets(t *testing.T, g prometheus.Gatherer) int {
	t.Helper()
	families, err := g.Gather()
	require.NoError(t, err)
	sets := map[string]struct{}{}
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			sets[labelSetSignature(metric.GetLabel())] = struct{}{}
		}
	}
	return len(sets)
}

func labelSetSignature(labels []*dto.LabelPair) string {
	parts := make([]string, 0, len(labels))
	for _, label := range labels {
		if label.GetName() == "le" {
			continue
		}
		parts = append(parts, label.GetName()+"="+label.GetValue())
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

package app

import (
	"context"
	"fmt"
	"testing"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	"github.com/grafana/grafana/apps/plugins/pkg/app/meta"
	"github.com/grafana/grafana/apps/plugins/pkg/app/metrics"
)

// TestPluginStorageDoesNotRetainUnboundedMetaMetricSeries is the security
// property for plugin metadata lookups made while an organization administrator
// creates or updates a plugin record.
//
// spec.id and spec.version are caller-controlled strings. A burst of distinct
// values must not leave one in-memory metric series per value after the
// request returns. A later burst of new values must not keep adding a series
// for every value.
func TestPluginStorageDoesNotRetainUnboundedMetaMetricSeries(t *testing.T) {
	reg := prometheus.NewRegistry()
	metrics.MustRegister(reg)

	const burst = 32

	t.Run("updates of one plugin", func(t *testing.T) {
		ctx := request.WithNamespace(context.Background(), "default")
		storage := newNotFoundPluginStorage()
		name := "meta-cardinality-update"

		_, err := storage.(rest.Creater).Create(ctx, plugin("default", name, "v-base", ""), nil, &metav1.CreateOptions{})
		require.NoError(t, err)

		before := metricSeries(t, reg)
		for i := 0; i < burst; i++ {
			updated := plugin("default", name, fmt.Sprintf("v-update-%d", i), "")
			_, _, err = storage.(rest.Updater).Update(ctx, name, rest.DefaultUpdatedObjectInfo(updated), nil, nil, false, &metav1.UpdateOptions{})
			require.NoError(t, err)
		}
		grown := metricSeries(t, reg) - before
		require.Less(t, grown, burst, "updating spec.version retained %d metric series for %d distinct versions", grown, burst)
	})

	t.Run("creates with distinct ids and versions", func(t *testing.T) {
		ctx := request.WithNamespace(context.Background(), "default")
		storage := newNotFoundPluginStorage()

		_, err := storage.(rest.Creater).Create(ctx, plugin("default", "meta-cardinality-warm", "v-warm", ""), nil, &metav1.CreateOptions{})
		require.NoError(t, err)

		before := metricSeries(t, reg)
		for i := 0; i < burst; i++ {
			id := fmt.Sprintf("meta-cardinality-id-%d", i)
			created := plugin("default", id, fmt.Sprintf("v-create-%d", i), "")
			_, err = storage.(rest.Creater).Create(ctx, created, nil, &metav1.CreateOptions{})
			require.NoError(t, err)
		}
		grown := metricSeries(t, reg) - before
		require.Less(t, grown, burst, "creating plugins retained %d metric series for %d distinct id/version pairs", grown, burst)
	})
}

func newNotFoundPluginStorage() rest.Storage {
	return newHookTestStorage(newFakePluginRESTStorage(), &logging.NoOpLogger{}, meta.NewProviderManager(&fakeMetaProvider{
		err: meta.ErrMetaNotFound,
	}))
}

func metricSeries(t *testing.T, reg prometheus.Gatherer) int {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	n := 0
	for _, family := range families {
		n += len(family.GetMetric())
	}
	return n
}

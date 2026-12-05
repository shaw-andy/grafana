package client

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1beta1"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/apiserver"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/search/sort"
	"github.com/grafana/grafana/pkg/setting"
)

// knownDashboardAPIVersions are the dashboard API versions this process is
// allowed to build a client for. Any other string, including one supplied as
// GET /api/dashboards/uid/{uid}?apiVersion=, must not be retained.
var knownDashboardAPIVersions = map[string]struct{}{
	v0alpha1.VERSION: {},
	"v1":             {},
	v1beta1.VERSION:  {},
	"v2alpha1":       {},
	"v2beta1":        {},
	"v2":             {},
}

// rejectedAPIVersions are distinct attacker-controlled values. Each one is long
// enough that retaining the key is visible, and none is a served dashboard version.
func rejectedAPIVersions() []string {
	versions := make([]string, 0, 8)
	for i := 0; i < 8; i++ {
		versions = append(versions, fmt.Sprintf("not-a-dashboard-version-%d-%s", i, strings.Repeat("x", 256)))
	}
	return versions
}

type recordingFactory struct {
	real      K8sClientFactory
	byVersion map[string][]client.K8sHandler
}

func (r *recordingFactory) build(ctx context.Context, version string) client.K8sHandler {
	handler := r.real(ctx, version)
	r.byVersion[version] = append(r.byVersion[version], handler)
	return handler
}

func newCachingHandler(t *testing.T, fallback *client.MockK8sHandler) (*K8sClientWithFallback, *recordingFactory) {
	t.Helper()
	rec := &recordingFactory{
		real: newK8sClientFactory(
			setting.NewCfg(),
			apiserver.WithoutRestConfig,
			nil,
			nil,
			sort.Service{},
			nil,
			nil,
		),
		byVersion: map[string][]client.K8sHandler{},
	}
	return &K8sClientWithFallback{
		K8sHandler:    fallback,
		newClientFunc: rec.build,
		metrics:       newK8sClientMetrics(prometheus.NewRegistry()),
		log:           log.NewNopLogger(),
	}, rec
}

func fallbackDashboard(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": v0alpha1.APIVERSION,
		"kind":       "Dashboard",
		"metadata": map[string]interface{}{
			"name": name,
		},
		"spec": map[string]interface{}{
			"title": "readable",
		},
	}}
}

func conversionFailure(name, storedVersion string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"metadata": map[string]interface{}{
			"name":            name,
			"resourceVersion": "1",
		},
		"status": map[string]interface{}{
			"conversion": map[string]interface{}{
				"failed":        true,
				"storedVersion": storedVersion,
				"error":         "conversion failed",
			},
		},
	}}
}

// assertRejectedVersionNotRetained fails while the process-wide client map keeps
// a handler that was built for a version outside the allowlist.
//
// A later lookup has to miss. Returning the same handler again means the first
// call stored it. Returning a different handler whose version is still the
// rejected string means the value was accepted as a client key. Handlers for a
// known version are the allowlist fallback and are not a failure.
func assertRejectedVersionNotRetained(t *testing.T, factory K8sClientFactory, version string, built []client.K8sHandler) {
	t.Helper()
	if _, known := knownDashboardAPIVersions[version]; known {
		t.Fatalf("test used a served version %q as a rejected value", version)
	}

	again := factory(context.Background(), version)
	if clientVersion(again) != version {
		return
	}
	for _, prev := range built {
		if sameClient(prev, again) {
			t.Fatalf("api version %q was retained in the dashboard client cache after the lookup failed", version)
		}
	}
	t.Fatalf("api version %q was accepted as a dashboard client key", version)
}

func sameClient(a, b client.K8sHandler) bool {
	if a == nil || b == nil {
		return a == b
	}
	return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}

func clientVersion(h client.K8sHandler) string {
	if h == nil {
		return ""
	}
	value := reflect.ValueOf(h)
	if value.Kind() != reflect.Ptr || value.IsNil() {
		return ""
	}
	gvr := value.Elem().FieldByName("gvr")
	if !gvr.IsValid() {
		return ""
	}
	version := gvr.FieldByName("Version")
	if !version.IsValid() || version.Kind() != reflect.String {
		return ""
	}
	return version.String()
}

func TestKnownDashboardAPIVersionStillBuildsThatClient(t *testing.T) {
	fallback := &client.MockK8sHandler{}
	handler, rec := newCachingHandler(t, fallback)
	ctx := context.Background()
	name := "known-dashboard"
	orgID := int64(1)
	options := metav1.GetOptions{}
	version := v1beta1.VERSION

	// The preferred client cannot reach an apiserver in this test. The default
	// client still has to answer, which is the supported fallback for a real version.
	fallback.On("Get", mock.Anything, name, orgID, options, mock.Anything).
		Return(fallbackDashboard(name), nil).Once()

	got, err := handler.GetWithPreferredAPIVersion(ctx, name, orgID, options, version, "")
	require.NoError(t, err)
	require.Equal(t, name, got.GetName())

	built := rec.byVersion[version]
	require.NotEmpty(t, built, "a served dashboard apiVersion must still select that version's client")
	require.Equal(t, version, clientVersion(built[0]))
	fallback.AssertExpectations(t)
}

func TestRejectedPreferredAPIVersionIsNotCachedAndFallsBack(t *testing.T) {
	for _, version := range rejectedAPIVersions() {
		t.Run(version[:32], func(t *testing.T) {
			fallback := &client.MockK8sHandler{}
			handler, rec := newCachingHandler(t, fallback)
			ctx := context.Background()
			name := "dash"
			orgID := int64(1)
			options := metav1.GetOptions{}
			want := fallbackDashboard(name)

			// Preferred get fails closed (no apiserver for an unknown version).
			// The handler must still return the default dashboard, and must not
			// keep a client keyed by the caller's apiVersion.
			fallback.On("Get", mock.Anything, name, orgID, options, mock.Anything).
				Return(want, nil).Once()

			got, err := handler.GetWithPreferredAPIVersion(ctx, name, orgID, options, version, "")
			require.NoError(t, err)
			require.Equal(t, want, got)
			fallback.AssertExpectations(t)

			assertRejectedVersionNotRetained(t, rec.real, version, rec.byVersion[version])
		})
	}
}

func TestRejectedStoredVersionFromGetIsNotCached(t *testing.T) {
	for _, version := range rejectedAPIVersions() {
		t.Run(version[:32], func(t *testing.T) {
			fallback := &client.MockK8sHandler{}
			handler, rec := newCachingHandler(t, fallback)
			ctx := context.Background()
			name := "dash"
			orgID := int64(1)
			options := metav1.GetOptions{}

			fallback.On("Get", mock.Anything, name, orgID, options, mock.Anything).
				Return(conversionFailure(name, version), nil).Once()

			_, err := handler.Get(ctx, name, orgID, options, "")
			require.Error(t, err)

			assertRejectedVersionNotRetained(t, rec.real, version, rec.byVersion[version])
		})
	}
}

func TestRejectedStoredVersionFromListIsNotCached(t *testing.T) {
	for _, version := range rejectedAPIVersions() {
		t.Run(version[:32], func(t *testing.T) {
			fallback := &client.MockK8sHandler{}
			handler, rec := newCachingHandler(t, fallback)
			ctx := context.Background()
			orgID := int64(1)
			options := metav1.ListOptions{}
			name := "dash"

			fallback.On("List", mock.Anything, orgID, options).
				Return(&unstructured.UnstructuredList{Items: []unstructured.Unstructured{
					*conversionFailure(name, version),
				}}, nil).Once()

			_, err := handler.List(ctx, orgID, options)
			require.Error(t, err)

			assertRejectedVersionNotRetained(t, rec.real, version, rec.byVersion[version])
		})
	}
}

func TestRejectedVersionFromUpdateIsNotCached(t *testing.T) {
	for _, version := range rejectedAPIVersions() {
		t.Run(version[:32], func(t *testing.T) {
			fallback := &client.MockK8sHandler{}
			handler, rec := newCachingHandler(t, fallback)
			ctx := context.Background()
			orgID := int64(1)

			obj := &unstructured.Unstructured{}
			obj.SetAPIVersion(v0alpha1.GROUP + "/" + version)
			obj.SetKind("Dashboard")
			obj.SetName("dash")

			_, err := handler.Update(ctx, obj, orgID, metav1.UpdateOptions{})
			require.Error(t, err)

			assertRejectedVersionNotRetained(t, rec.real, version, rec.byVersion[version])
		})
	}
}

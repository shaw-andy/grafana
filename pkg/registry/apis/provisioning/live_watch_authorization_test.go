package provisioning

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/watch"
	k8sauth "k8s.io/apiserver/pkg/authentication/authenticator"
	k8sfilters "k8s.io/apiserver/pkg/endpoints/filters"
	"k8s.io/apiserver/pkg/endpoints/request"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/client-go/rest"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	grafanafilters "github.com/grafana/grafana/pkg/apiserver/endpoints/filters"
	"github.com/grafana/grafana/pkg/apiserver/endpoints/responsewriter"
	grafanauthenticator "github.com/grafana/grafana/pkg/services/apiserver/auth/authenticator"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/live/features"
	"github.com/grafana/grafana/pkg/services/live/model"
)

// placeholderLoopbackToken is the in-process loopback credential this test
// registers with the API server authenticator. It is not a real secret.
const placeholderLoopbackToken = "placeholder-loopback-token"

const (
	homeOrgID    int64 = 1
	foreignOrgID int64 = 2

	connectionMarker        = "github-app-id"
	foreignConnectionMarker = "foreign-github-app-id"
	jobMarker               = "editor-job-record"
	historicJobMarker       = "admin-historic-job"
	statsMarker             = "admin-only-stats"
	repositoryMarker        = "viewer-repository-title"
	settingsMarker          = "viewer-settings"
)

// roleFallbackOnlyAccessClient denies every explicit permission so the
// provisioning authorizer's role fallback is what allows or denies the watch.
// That fallback is the fixed-role grant: connections, historic jobs, and stats
// require Admin; jobs require Editor; repositories and settings allow Viewer.
type roleFallbackOnlyAccessClient struct{}

func (roleFallbackOnlyAccessClient) Check(context.Context, authlib.AuthInfo, authlib.CheckRequest, string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: false}, nil
}

func TestLiveWatchHidesProvisioningObjectsTheCallerCannotRead(t *testing.T) {
	homeNS := authlib.OrgNamespaceFormatter(homeOrgID)
	foreignNS := authlib.OrgNamespaceFormatter(foreignOrgID)
	handler := provisioningWatchHandler(t, homeNS, foreignNS)

	cases := []struct {
		role     identity.RoleType
		resource string
		marker   string
		foreign  string
		allowed  bool
	}{
		{identity.RoleViewer, provisioning.ConnectionResourceInfo.GetName(), connectionMarker, foreignConnectionMarker, false},
		{identity.RoleViewer, provisioning.JobResourceInfo.GetName(), jobMarker, "", false},
		{identity.RoleViewer, provisioning.HistoricJobResourceInfo.GetName(), historicJobMarker, "", false},
		{identity.RoleViewer, "stats", statsMarker, "", false},
		{identity.RoleViewer, provisioning.RepositoryResourceInfo.GetName(), repositoryMarker, "", true},
		{identity.RoleViewer, "settings", settingsMarker, "", true},
		{identity.RoleEditor, provisioning.ConnectionResourceInfo.GetName(), connectionMarker, foreignConnectionMarker, false},
		{identity.RoleEditor, provisioning.JobResourceInfo.GetName(), jobMarker, "", true},
		{identity.RoleEditor, provisioning.HistoricJobResourceInfo.GetName(), historicJobMarker, "", false},
		{identity.RoleEditor, "stats", statsMarker, "", false},
		{identity.RoleAdmin, provisioning.ConnectionResourceInfo.GetName(), connectionMarker, foreignConnectionMarker, true},
		{identity.RoleAdmin, provisioning.JobResourceInfo.GetName(), jobMarker, "", true},
		{identity.RoleAdmin, provisioning.HistoricJobResourceInfo.GetName(), historicJobMarker, "", true},
		{identity.RoleAdmin, "stats", statsMarker, "", true},
	}

	for _, tc := range cases {
		t.Run(string(tc.role)+" "+tc.resource, func(t *testing.T) {
			published := subscribeWatch(t, handler, tc.role, tc.resource, homeNS)
			body := string(published)
			if tc.foreign != "" {
				require.NotContains(t, body, tc.foreign)
			}
			if tc.allowed {
				require.Contains(t, body, tc.marker)
				require.Contains(t, body, homeNS)
				return
			}
			require.NotContains(t, body, tc.marker)
		})
	}
}

func subscribeWatch(t *testing.T, handler http.Handler, role identity.RoleType, resource, namespace string) []byte {
	t.Helper()

	var mu sync.Mutex
	var published []byte
	runner := features.NewWatchRunner(func(_, _ string, data []byte) error {
		mu.Lock()
		published = append(published, data...)
		mu.Unlock()
		return nil
	}, restConfigProvider(handler))

	user := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "subscriber",
		OrgID:     homeOrgID,
		OrgRole:   role,
		Namespace: namespace,
	}
	channel := "watch/" + provisioning.GROUP + "/" + provisioning.VERSION + "/" + resource + "/" + user.GetIdentifier()
	_, status, err := runner.OnSubscribe(context.Background(), user, model.SubscribeEvent{
		Channel: channel,
		Path:    provisioning.VERSION + "/" + resource + "/" + user.GetIdentifier(),
		Data:    []byte(`{"resourceVersion":"0"}`),
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := len(published)
		mu.Unlock()
		if got > 0 || err != nil || status != 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if err != nil && len(published) == 0 {
		t.Logf("subscribe status=%v err=%v", status, err)
	}
	return append([]byte(nil), published...)
}

func restConfigProvider(handler http.Handler) interface {
	GetRestConfig(context.Context) (*rest.Config, error)
} {
	cfg := loopbackRestConfig(handler)
	return restConfigFunc(func(context.Context) (*rest.Config, error) {
		return cfg, nil
	})
}

type restConfigFunc func(context.Context) (*rest.Config, error)

func (f restConfigFunc) GetRestConfig(ctx context.Context) (*rest.Config, error) {
	return f(ctx)
}

// loopbackRestConfig matches the API server loopback client: a privileged bearer
// token plus an in-process transport that calls the server handler directly.
func loopbackRestConfig(handler http.Handler) *rest.Config {
	return &rest.Config{
		Host:        "https://127.0.0.1",
		BearerToken: placeholderLoopbackToken,
		QPS:         -1,
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			return responsewriter.WrapHandler(handler)(req)
		}),
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func provisioningWatchHandler(t *testing.T, homeNS, foreignNS string) http.Handler {
	t.Helper()

	session := auth.NewSessionAccessChecker(roleFallbackOnlyAccessClient{})
	builder := &APIBuilder{
		accessWithAdmin:  session.WithFallbackRole(identity.RoleAdmin),
		accessWithEditor: session.WithFallbackRole(identity.RoleEditor),
		accessWithViewer: session.WithFallbackRole(identity.RoleViewer),
	}
	grafanaAuthz := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	grafanaAuthz.Register(schema.GroupVersion{Group: provisioning.GROUP, Version: provisioning.VERSION}, builder.GetAuthorizer())

	negotiated := newStatusSerializer()
	authnInfo := &genericapiserver.AuthenticationInfo{
		Authenticator: grafanauthenticator.NewAuthenticator(k8sauth.RequestFunc(func(*http.Request) (*k8sauth.Response, bool, error) {
			return nil, false, nil
		})),
	}
	authzInfo := &genericapiserver.AuthorizationInfo{Authorizer: grafanaAuthz}
	genericapiserver.AuthorizeClientBearerToken(&rest.Config{BearerToken: placeholderLoopbackToken}, authnInfo, authzInfo)

	storage := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := request.RequestInfoFrom(r.Context())
		if !ok || !info.IsResourceRequest || info.Verb != "watch" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		for _, namespace := range []string{homeNS, foreignNS} {
			if info.Namespace != "" && info.Namespace != namespace {
				continue
			}
			for _, frame := range watchFrames(info.Resource, namespace) {
				_, _ = w.Write(frame)
			}
		}
	})

	// Same order as the API server chain: request info, authentication, authorization,
	// then the Grafana requester mapping, then storage.
	handler := grafanafilters.WithRequester(storage)
	handler = k8sfilters.WithAuthorization(handler, grafanaAuthz, negotiated)
	handler = k8sfilters.WithAuthentication(handler, authnInfo.Authenticator, k8sfilters.Unauthorized(negotiated), authnInfo.APIAudiences, nil)
	handler = k8sfilters.WithRequestInfo(handler, &request.RequestInfoFactory{
		APIPrefixes:          sets.NewString("apis"),
		GrouplessAPIPrefixes: sets.NewString(),
	})
	return handler
}

func newStatusSerializer() runtime.NegotiatedSerializer {
	scheme := runtime.NewScheme()
	metav1.AddToGroupVersion(scheme, schema.GroupVersion{Version: "v1"})
	return serializer.NewCodecFactory(scheme).WithoutConversion()
}

func watchFrames(resource, namespace string) [][]byte {
	switch resource {
	case provisioning.ConnectionResourceInfo.GetName():
		marker := connectionMarker
		if namespace == authlib.OrgNamespaceFormatter(foreignOrgID) {
			marker = foreignConnectionMarker
		}
		return [][]byte{watchAdded(map[string]any{
			"apiVersion": provisioning.APIVERSION,
			"kind":       "Connection",
			"metadata":   map[string]any{"name": "git-sync", "namespace": namespace},
			"spec": map[string]any{
				"type": "githubEnterprise",
				"githubEnterprise": map[string]any{
					"appID":          marker,
					"installationID": "installation-id",
					"serverUrl":      "https://ghes.example.com",
				},
				"oauth": map[string]any{"clientID": "oauth-client-id"},
			},
			"secure": map[string]any{
				"privateKey":   map[string]any{"name": "stored-secret-name"},
				"clientSecret": map[string]any{"name": "stored-client-secret-name"},
			},
		})}
	case provisioning.JobResourceInfo.GetName():
		return [][]byte{watchAdded(jobObject("Job", namespace, jobMarker))}
	case provisioning.HistoricJobResourceInfo.GetName():
		return [][]byte{watchAdded(jobObject("HistoricJob", namespace, historicJobMarker))}
	case "stats":
		return [][]byte{watchAdded(map[string]any{
			"apiVersion": provisioning.APIVERSION,
			"kind":       "Stats",
			"metadata":   map[string]any{"name": statsMarker, "namespace": namespace},
		})}
	case provisioning.RepositoryResourceInfo.GetName():
		return [][]byte{watchAdded(map[string]any{
			"apiVersion": provisioning.APIVERSION,
			"kind":       "Repository",
			"metadata":   map[string]any{"name": "repo", "namespace": namespace},
			"spec":       map[string]any{"title": repositoryMarker},
		})}
	case "settings":
		return [][]byte{watchAdded(map[string]any{
			"apiVersion": provisioning.APIVERSION,
			"kind":       "Settings",
			"metadata":   map[string]any{"name": settingsMarker, "namespace": namespace},
		})}
	default:
		return nil
	}
}

func jobObject(kind, namespace, marker string) map[string]any {
	return map[string]any{
		"apiVersion": provisioning.APIVERSION,
		"kind":       kind,
		"metadata":   map[string]any{"name": marker, "namespace": namespace},
		"spec":       map[string]any{"action": "pull", "repository": "git-sync", "message": marker},
	}
}

func watchAdded(obj map[string]any) []byte {
	raw, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	frame, err := json.Marshal(metav1.WatchEvent{
		Type:   string(watch.Added),
		Object: runtime.RawExtension{Raw: raw},
	})
	if err != nil {
		panic(err)
	}
	return append(frame, '\n')
}

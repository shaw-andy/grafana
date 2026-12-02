package webhooks

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	"k8s.io/apiserver/pkg/endpoints/request"

	claims "github.com/grafana/authlib/types"
	provisioningv0 "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/middleware"
	provisioningapis "github.com/grafana/grafana/pkg/registry/apis/provisioning"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/web"
)

// placeholderWebhookSecret is not a real credential. An unsigned delivery must
// fail closed the same way whether or not a repository has a signing secret.
const placeholderWebhookSecret = "placeholder-webhook-secret"

// TestUnsignedGitSyncWebhookDoesNotRevealRepositoryState is the spec for the
// Git Sync webhook oracle. An unsigned POST is admitted as anonymous, and the
// connector loads the named repository before it checks a delivery signature.
// Callers who cannot already list repositories learn which names exist, which
// are healthy, and which accept webhooks, because each state is a different
// HTTP status. Every unsigned call must produce one client error.
func TestUnsignedGitSyncWebhookDoesNotRevealRepositoryState(t *testing.T) {
	const (
		repoName  = "git-sync"
		namespace = "default"
		otherNS   = "org-2"
	)
	webhookPath := "/apis/" + provisioningv0.APIVERSION + "/namespaces/" + namespace + "/repositories/" + repoName + "/webhook"

	client := clients.ProvideProvisioning()
	probe := httptest.NewRequest(http.MethodPost, webhookPath, nil)
	require.True(t, client.Test(context.Background(), &authn.Request{HTTPRequest: probe}), "provisioning client must claim the webhook URL before a signature is present")

	// Same admission stack as pkg/services/apiserver: the provisioning auth
	// client, then ReqSignedIn on /apis/*. That client returns an anonymous
	// identity and the context handler sets AllowAnonymous from it, so
	// ReqSignedIn does not reject the request.
	reached := false
	server := web.New()
	server.Use(func(c *web.Context) {
		reqCtx := &contextmodel.ReqContext{
			Context:      c,
			SignedInUser: &user.SignedInUser{},
			Logger:       log.New("webhook-disclosure-test"),
		}
		authReq := &authn.Request{HTTPRequest: c.Req}
		if client.Test(c.Req.Context(), authReq) {
			id, err := client.Authenticate(c.Req.Context(), authReq)
			require.NoError(t, err)
			require.True(t, id.IsIdentityType(claims.TypeAnonymous))
			reqCtx.SignedInUser = id.SignedInUser()
			reqCtx.IsSignedIn = !reqCtx.IsAnonymous
			reqCtx.AllowAnonymous = reqCtx.IsAnonymous
			c.Req = c.Req.WithContext(identity.WithRequester(c.Req.Context(), id))
		}
		c.Req = c.Req.WithContext(ctxkey.Set(c.Req.Context(), reqCtx))
	})
	server.Post(webhookPath, middleware.ReqSignedIn, func(c *contextmodel.ReqContext) {
		reached = true
		c.Resp.WriteHeader(http.StatusNoContent)
	})

	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, webhookPath, nil))
	if !reached {
		t.Fatalf("unsigned webhook POST never reached the connector: status %d body %s", rec.Code, rec.Body.String())
	}

	plain := func(healthy, disabled bool) *provisioningv0.Repository {
		repo := &provisioningv0.Repository{}
		repo.Name = repoName
		repo.Namespace = namespace
		repo.Spec.Type = provisioningv0.LocalRepositoryType
		repo.Status.Health.Healthy = healthy
		if disabled {
			repo.Spec.Webhook = &provisioningv0.WebhookConfig{Disabled: true}
		}
		return repo
	}
	live := func() *provisioningv0.Repository {
		repo := plain(true, false)
		repo.Spec.Type = provisioningv0.GitHubRepositoryType
		repo.Spec.GitHub = &provisioningv0.GitHubRepositoryConfig{Branch: "main"}
		repo.Status.Webhook = &provisioningv0.WebhookStatus{ID: 1, URL: "https://grafana.example/webhook"}
		return repo
	}

	cases := []disclosureCase{
		{name: "missing repository, webhooks not public", namespace: namespace, enabled: false},
		{name: "missing repository, webhooks public", namespace: namespace, enabled: true},
		{name: "missing repository in another organization namespace", namespace: otherNS, enabled: true},
		{name: "unhealthy repository, webhooks not public", namespace: namespace, enabled: false, obj: plain(false, false)},
		{name: "unhealthy repository, webhooks public", namespace: namespace, enabled: true, obj: plain(false, false)},
		{name: "healthy repository, webhooks not public", namespace: namespace, enabled: false, obj: plain(true, false)},
		{name: "healthy repository, webhook disabled", namespace: namespace, enabled: true, obj: plain(true, true)},
		{name: "healthy repository, webhooks unsupported", namespace: namespace, enabled: true, obj: plain(true, false)},
		{name: "healthy webhook repository, unsigned delivery", namespace: namespace, enabled: true, obj: live(), webhook: true},
		{name: "healthy webhook repository, webhooks not public", namespace: namespace, enabled: false, obj: live(), webhook: true},
		{name: "healthy webhook repository, empty signing secret", namespace: namespace, enabled: true, obj: live(), webhook: true, zeroSecret: true},
		{name: "repository exists but cannot be built", namespace: namespace, enabled: true, obj: plain(true, false), buildErr: errors.New("repository configuration could not be loaded")},
	}

	type fingerprint struct {
		code int
		body string
	}
	got := make([]fingerprint, 0, len(cases))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outcome := tc.unsignedResponse(t, client, probe, namespace, repoName)
			body := strings.ReplaceAll(outcome.body, tc.namespace, "NS")
			body = strings.ReplaceAll(body, repoName, "NAME")
			t.Logf("status %d body %s", outcome.code, body)
			got = append(got, fingerprint{code: outcome.code, body: body})
		})
	}

	require.NotEmpty(t, got)
	for i := range got {
		require.Equal(t, got[0], got[i], "unsigned webhook calls must be indistinguishable; case %d differed", i)
	}
}

type disclosureCase struct {
	name       string
	namespace  string
	enabled    bool
	obj        *provisioningv0.Repository
	webhook    bool
	zeroSecret bool
	buildErr   error
}

type httpOutcome struct {
	code int
	body string
}

func (tc disclosureCase) unsignedResponse(t *testing.T, client *clients.Provisioning, probe *http.Request, storedNamespace, repoName string) httpOutcome {
	t.Helper()

	store := &grafanarest.MockStorage{}
	store.Test(t)
	store.On("Get", mock.Anything, mock.Anything, mock.Anything).Return(
		func(ctx context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
			ns, ok := request.NamespaceFrom(ctx)
			if !ok || tc.obj == nil || ns != storedNamespace || name != repoName {
				return nil, apierrors.NewNotFound(provisioningv0.RepositoryResourceInfo.GroupResource(), name)
			}
			return tc.obj, nil
		},
	)

	builder := &provisioningapis.APIBuilder{}
	setUnexported(builder, "repoStore", grafanarest.Storage(store))
	setUnexported(builder, "repoFactory", repository.Factory(disclosureFactory{
		webhook:    tc.webhook,
		zeroSecret: tc.zeroSecret,
		buildErr:   tc.buildErr,
		t:          t,
	}))

	connector := NewWebhookConnector(tc.enabled, builder, nil, prometheus.NewRegistry(), nil)
	setUnexported(builder, "extras", []provisioningapis.Extra{NewWebhookExtra(connector)})

	ctx := request.WithNamespace(context.Background(), tc.namespace)
	id, err := client.Authenticate(ctx, &authn.Request{HTTPRequest: probe})
	require.NoError(t, err)
	ctx = identity.WithRequester(ctx, id)

	decision, reason, err := builder.GetAuthorizer().Authorize(ctx, authorizer.AttributesRecord{
		Verb:        "connect",
		APIGroup:    provisioningv0.GROUP,
		Resource:    provisioningv0.RepositoryResourceInfo.GetName(),
		Subresource: "webhook",
		Name:        repoName,
		Namespace:   tc.namespace,
	})
	require.NoError(t, err)
	if decision != authorizer.DecisionAllow {
		return httpOutcome{code: http.StatusForbidden, body: reason}
	}

	responder := &statusResponder{}
	handler, err := connector.Connect(ctx, repoName, nil, responder)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, probe.URL.Path, nil)
	req.Body = io.NopCloser(strings.NewReader(""))
	handler.ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx))
	require.Nil(t, responder.obj, "unsigned delivery must not be accepted")
	require.Error(t, responder.err)

	status := responsewriters.ErrorToAPIStatus(responder.err)
	raw, err := json.Marshal(status)
	require.NoError(t, err)
	return httpOutcome{code: int(status.Code), body: string(raw)}
}

// setUnexported writes a field the production constructor does not expose.
// The webhook package cannot host this test next to APIBuilder: that package
// already imports this one, so a test there cannot import the connector.
func setUnexported(target any, name string, value any) {
	field := reflect.ValueOf(target).Elem().FieldByName(name)
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
}

type disclosureFactory struct {
	webhook    bool
	zeroSecret bool
	buildErr   error
	t          *testing.T
}

func (f disclosureFactory) Types() []provisioningv0.RepositoryType { return nil }

func (f disclosureFactory) Build(_ context.Context, repo *provisioningv0.Repository) (repository.Repository, error) {
	if f.buildErr != nil {
		return nil, f.buildErr
	}
	if f.webhook {
		base := github.NewMockGithubRepository(f.t)
		base.On("Config").Return(repo)
		// Slug reads these only after the connector has already decided the
		// repository is a live webhook target. Earlier rejections never call them.
		base.On("Owner").Return("example").Maybe()
		base.On("Repo").Return("git-sync").Maybe()
		secret := common.RawSecureValue(placeholderWebhookSecret)
		if f.zeroSecret {
			secret = ""
		}
		return github.NewGithubWebhookRepository(base, "https://grafana.example/apis/webhook", secret), nil
	}
	return configOnlyRepository{cfg: repo}, nil
}

func (f disclosureFactory) Mutate(context.Context, runtime.Object, runtime.Object) error {
	return nil
}

func (f disclosureFactory) Validate(context.Context, runtime.Object) field.ErrorList {
	return nil
}

type configOnlyRepository struct {
	cfg *provisioningv0.Repository
}

func (c configOnlyRepository) Config() *provisioningv0.Repository { return c.cfg }

func (c configOnlyRepository) Test(context.Context) (*provisioningv0.TestResults, error) {
	return nil, nil
}

type statusResponder struct {
	err error
	obj runtime.Object
}

func (s *statusResponder) Object(_ int, obj runtime.Object) {
	s.obj = obj
}

func (s *statusResponder) Error(err error) {
	s.err = err
}

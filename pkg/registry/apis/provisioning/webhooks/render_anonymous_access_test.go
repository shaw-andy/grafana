package webhooks

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	claims "github.com/grafana/authlib/types"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/middleware"
	provisioningapi "github.com/grafana/grafana/pkg/registry/apis/provisioning"
	"github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/web"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	k8sauthorizer "k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/filters"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
)

// storedPreview is one dashboard screenshot Git Sync saved for a pull-request comment.
type storedPreview struct {
	namespace string
	repo      string
	blobID    string
	body      []byte
}

// previewBlobStore is the blob read the render handler performs. It follows
// resource.server.GetBlob: the caller must already be bound to the requested
// namespace, and the bytes returned are only those stored for that exact
// repository and blob id.
type previewBlobStore struct {
	resource.ResourceClient
	blobs []storedPreview
}

func (s *previewBlobStore) GetBlob(ctx context.Context, req *resourcepb.GetBlobRequest, _ ...grpc.CallOption) (*resourcepb.GetBlobResponse, error) {
	if req.Resource == nil {
		return &resourcepb.GetBlobResponse{Error: &resourcepb.ErrorResult{
			Message: "missing resource key",
			Code:    http.StatusBadRequest,
		}}, nil
	}
	if errRes := namespaceBoundToCaller(ctx, req.Resource.Namespace); errRes != nil {
		return &resourcepb.GetBlobResponse{Error: errRes}, nil
	}
	for _, blob := range s.blobs {
		if blob.namespace == req.Resource.Namespace &&
			blob.repo == req.Resource.Name &&
			req.Resource.Group == provisioning.GROUP &&
			req.Resource.Resource == provisioning.RepositoryResourceInfo.GroupResource().Resource &&
			blob.blobID == req.Uid {
			return &resourcepb.GetBlobResponse{
				ContentType: "image/png",
				Value:       append([]byte(nil), blob.body...),
			}, nil
		}
	}
	return &resourcepb.GetBlobResponse{Error: &resourcepb.ErrorResult{
		Message: "blob not found",
		Code:    http.StatusNotFound,
	}}, nil
}

// namespaceBoundToCaller is resource.requireUserNamespace.
func namespaceBoundToCaller(ctx context.Context, namespace string) *resourcepb.ErrorResult {
	user, ok := claims.AuthInfoFrom(ctx)
	if !ok || user == nil {
		return &resourcepb.ErrorResult{
			Message: "no user found in context",
			Code:    http.StatusUnauthorized,
		}
	}
	if !claims.NamespaceMatches(user.GetNamespace(), namespace) {
		return &resourcepb.ErrorResult{
			Message: "namespace mismatch",
			Code:    http.StatusForbidden,
		}
	}
	return nil
}

// namespaceFromUnsignedPath is apiserver.useNamespaceFromPath. Unsigned
// provisioning requests take the organization from the URL.
func namespaceFromUnsignedPath(path string, user *user.SignedInUser) {
	if strings.HasPrefix(path, "/apis/") && len(path) > 6 {
		parts := strings.Split(path[6:], "/")
		if len(parts) >= 4 && parts[2] == "namespaces" {
			ns, err := claims.ParseNamespace(parts[3])
			if err == nil {
				user.Namespace = ns.Value
				user.OrgID = ns.OrgID
			}
		}
	}
}

type denyAccess struct{}

func (denyAccess) Check(context.Context, claims.AuthInfo, claims.CheckRequest, string) (claims.CheckResponse, error) {
	return claims.CheckResponse{Allowed: false}, nil
}

type errorResponder struct {
	w http.ResponseWriter
}

func (r errorResponder) Object(statusCode int, _ runtime.Object) {
	r.w.WriteHeader(statusCode)
}

func (r errorResponder) Error(err error) {
	code := http.StatusInternalServerError
	if status, ok := err.(apierrors.APIStatus); ok && status.Status().Code != 0 {
		code = int(status.Status().Code)
	}
	http.Error(r.w, err.Error(), code)
}

func TestAnonymousGitSyncRenderURLDoesNotReturnScreenshot(t *testing.T) {
	secret := storedPreview{
		namespace: "org-2",
		repo:      "secret-repo",
		blobID:    "preview-secret",
		body:      []byte("GITSYNC-PREVIEW-SECRET-IMAGE"),
	}
	other := storedPreview{
		namespace: "default",
		repo:      "other-repo",
		blobID:    "preview-other",
		body:      []byte("GITSYNC-PREVIEW-OTHER-IMAGE"),
	}
	blobs := &previewBlobStore{blobs: []storedPreview{secret, other}}

	cfg := setting.NewCfg()
	// Git Sync is on unless an operator turns it off. See setting.Cfg.ProvisioningEnabled.
	cfg.ProvisioningEnabled = true
	reg := prometheus.NewRegistry()
	tracer := tracing.NewNoopTracerService()
	features := featuremgmt.WithFeatures()

	authnSvc := authnimpl.ProvideService(cfg, tracer, nil, &usagestats.NoopUsageStats{}, reg, nil)
	if cfg.ProvisioningEnabled {
		authnSvc.RegisterClient(clients.ProvideProvisioning())
	}
	authnSvc.RegisterPostAuthHook(sync.ProvideNamespaceSync(cfg).SyncNamespace, 150)
	authnSvc.RegisterPostAuthHook(sync.AccessClaimsHook, 160)

	ctxHandler := contexthandler.ProvideService(cfg, authnSvc, features)

	renders := map[string]*renderConnector{}
	extra := func(b *provisioningapi.APIBuilder) provisioningapi.Extra {
		render := NewRenderConnector(blobs, b)
		renders[b.GetGroupVersion().Version] = render
		webhook := NewWebhookConnector(true, b, nil, reg, nil)
		return NewWebhookExtraWithImages(render, webhook, func(context.Context, string) string { return "" }, nil)
	}

	versions := []string{provisioning.VERSION, "v1beta1"}
	chain := authorizer.NewGrafanaBuiltInSTAuthorizer()
	for _, version := range versions {
		builder, err := provisioningapi.NewAPIBuilder(
			schema.GroupVersion{Group: provisioning.GROUP, Version: version},
			version == provisioning.VERSION,
			true,
			nil,
			nil,
			features,
			blobs,
			nil,
			nil,
			&usagestats.NoopUsageStats{},
			denyAccess{},
			tracer,
			[]provisioningapi.ExtraBuilder{extra},
			nil,
			nil,
			nil,
			nil,
			nil,
			false,
			0,
			reg,
			nil,
			false,
			nil,
			false,
			repository.IncrementalSyncPolicy{},
			0,
		)
		require.NoError(t, err)
		chain.Register(builder.GetGroupVersion(), builder.GetAuthorizer())
	}

	infoFactory := &k8srequest.RequestInfoFactory{
		APIPrefixes:          sets.NewString("apis"),
		GrouplessAPIPrefixes: sets.NewString(),
	}

	m := web.New()
	m.UseMiddleware(ctxHandler.Middleware)
	m.Use(middleware.ReqSignedIn)
	m.Get("/apis/*", func(c *contextmodel.ReqContext) {
		req := c.Req
		if c.SignedInUser != nil && !c.IsSignedIn {
			namespaceFromUnsignedPath(req.URL.Path, c.SignedInUser)
			req = req.WithContext(identity.WithRequester(req.Context(), c.SignedInUser))
		}

		info, err := infoFactory.NewRequestInfo(req)
		require.NoError(t, err)
		ctx := k8srequest.WithRequestInfo(req.Context(), info)
		ctx = k8srequest.WithNamespace(ctx, info.Namespace)
		req = req.WithContext(ctx)

		attrs, err := filters.GetAuthorizerAttributes(ctx)
		require.NoError(t, err)
		decision, _, err := chain.Authorize(ctx, attrs)
		if err != nil && decision != k8sauthorizer.DecisionAllow {
			http.Error(c.Resp, err.Error(), http.StatusInternalServerError)
			return
		}
		// The apiserver serves the handler only after an allow decision.
		if decision != k8sauthorizer.DecisionAllow {
			c.Resp.WriteHeader(http.StatusForbidden)
			return
		}

		render := renders[info.APIVersion]
		if render == nil {
			c.Resp.WriteHeader(http.StatusNotFound)
			return
		}
		handler, err := render.Connect(ctx, info.Name, nil, errorResponder{w: c.Resp})
		require.NoError(t, err)
		handler.ServeHTTP(c.Resp, req)
	})

	// URLs Git Sync writes into the pull-request comment: namespace, repository, and blob id.
	requests := []string{
		"/apis/" + provisioning.APIVERSION + "/namespaces/org-2/repositories/secret-repo/render/preview-secret",
		"/apis/" + provisioning.GROUP + "/v1beta1/namespaces/org-2/repositories/secret-repo/render/preview-secret",
		"/apis/" + provisioning.APIVERSION + "/namespaces/default/repositories/other-repo/render/preview-other",
	}
	for _, path := range requests {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			m.ServeHTTP(rec, req)

			body, err := io.ReadAll(rec.Result().Body)
			require.NoError(t, err)
			require.NoError(t, rec.Result().Body.Close())
			// No session. The response must not contain either stored screenshot.
			require.Falsef(t, bytes.Contains(body, secret.body), "anonymous response included the org-2 screenshot, status=%d", rec.Code)
			require.Falsef(t, bytes.Contains(body, other.body), "anonymous response included the other screenshot, status=%d", rec.Code)
		})
	}
}

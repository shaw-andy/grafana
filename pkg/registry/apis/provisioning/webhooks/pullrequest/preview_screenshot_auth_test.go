package pullrequest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	claims "github.com/grafana/authlib/types"
	dashboard "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/rendering"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

const (
	previewAttackerPath = "dashboards/secret.json"
	previewAttackerRef  = "attacker-branch"
	previewRepoName     = "git-sync-repo"
	previewNamespace    = "stacks-123"
)

// previewRenderCapture is a stand-in for grafana-image-renderer v5.12.13.
// Grafana calls it with the renderKey and callback URL
// (pkg/services/rendering/http_mode.go). The renderer sets that key as the
// renderKey cookie and navigates to the URL
// (grafana-image-renderer v5.12.13 pkg/api/render.go:130-133 and
// pkg/service/browser.go:306-308). This handler records those two values and
// returns a PNG body so the caller stores a screenshot.
type previewRenderCapture struct {
	mu   sync.Mutex
	keys []string
	urls []string
}

func (c *previewRenderCapture) handler(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/version") {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"5.12.13"}`))
		return
	}
	c.mu.Lock()
	c.keys = append(c.keys, r.URL.Query().Get("renderKey"))
	c.urls = append(c.urls, r.URL.Query().Get("url"))
	c.mu.Unlock()
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write([]byte("png"))
}

func (c *previewRenderCapture) snapshot() ([]string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.keys...), append([]string(nil), c.urls...)
}

// startPreviewRenderingService builds the real rendering service, using JWT
// render keys so the test can read the key back after Render returns.
// placeholder-renderer-token is an obvious placeholder, not a real credential.
func startPreviewRenderingService(t *testing.T) (*rendering.RenderingService, *previewRenderCapture) {
	t.Helper()

	capture := &previewRenderCapture{}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	t.Cleanup(server.Close)

	dataPath := t.TempDir()
	cfg := setting.NewCfg()
	cfg.DataPath = dataPath
	cfg.ImagesDir = filepath.Join(dataPath, "png")
	cfg.CSVsDir = filepath.Join(dataPath, "csv")
	cfg.PDFsDir = filepath.Join(dataPath, "pdf")
	cfg.RendererServerUrl = server.URL
	cfg.RendererAuthToken = "placeholder-renderer-token"
	cfg.RendererRenderKeyLifeTime = 5 * time.Minute
	cfg.AppURL = "http://grafana.example/"

	svc, err := rendering.ProvideService(cfg, featuremgmt.WithFeatures(featuremgmt.FlagRenderAuthJWT), nil)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = svc.Run(ctx)
	}()
	require.Eventually(t, func() bool { return svc.Version() == "5.12.13" }, 5*time.Second, 10*time.Millisecond)
	return svc, capture
}

// previewRenderIdentityCanQueryDatasources reports whether the identity the
// image renderer authenticates as can run panel queries.
//
// TypeRenderService is granted datasources:query on every datasource
// (pkg/services/authz/rbac/user_permissions.go and getRendererPermissions in
// pkg/services/authz/rbac/service.go). Org roles Viewer, Editor, and Admin are
// granted datasources:query on every datasource when datasource permission
// enforcement is off, because fixed:datasources:reader is granted to Viewer
// and BuiltInRolesWithParents copies that grant to Editor and Admin
// (pkg/api/accesscontrol.go). Admin keeps that grant when enforcement is on.
// /api/ds/query allows the request when the action is present
// (pkg/api/api.go).
func previewRenderIdentityCanQueryDatasources(ident *authn.Identity) bool {
	if ident == nil {
		return true
	}
	if ident.GetIdentityType() == claims.TypeRenderService || ident.GetIsGrafanaAdmin() {
		return true
	}
	switch ident.GetOrgRole() {
	case org.RoleAdmin, org.RoleEditor, org.RoleViewer:
		return true
	default:
		return false
	}
}

func authenticatePreviewRenderKey(t *testing.T, svc *rendering.RenderingService, key string) (*rendering.RenderUser, *authn.Identity) {
	t.Helper()
	require.NotEmpty(t, key)

	user, ok := svc.GetRenderUser(context.Background(), key)
	require.True(t, ok, "render key issued to the image renderer must authenticate")

	req, err := http.NewRequest(http.MethodGet, "http://grafana.example/", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "renderKey", Value: key})

	ident, err := clients.ProvideRender(svc).Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	require.NoError(t, err)
	return user, ident
}

func assertPreviewRenderCannotQueryDatasources(t *testing.T, svc *rendering.RenderingService, keys []string) {
	t.Helper()
	for _, key := range keys {
		user, ident := authenticatePreviewRenderKey(t, svc, key)
		require.NotContains(t, []string{string(org.RoleAdmin), string(org.RoleEditor), string(org.RoleViewer)}, user.OrgRole,
			"render key org role %q can query datasources", user.OrgRole)
		require.False(t, previewRenderIdentityCanQueryDatasources(ident),
			"authenticated render identity type %s role %q can query datasources", ident.GetIdentityType(), ident.GetOrgRole())
	}
}

func TestPullRequestPreviewScreenshot_DoesNotQueryDatasources(t *testing.T) {
	svc, capture := startPreviewRenderingService(t)
	blobstore := NewMockBlobStoreClient(t)
	blobstore.On("PutBlob", mock.Anything, mock.Anything).Return(&resourcepb.PutBlobResponse{Uid: "11111111-1111-1111-1111-111111111111"}, nil)

	screenshotRenderer := NewScreenshotRenderer(svc, blobstore)
	ctx, _, err := identity.WithProvisioningIdentity(context.Background(), previewNamespace)
	require.NoError(t, err)
	require.True(t, screenshotRenderer.IsAvailable(ctx), "renderer must be available so the preview screenshot path runs")

	finfo := &repository.FileInfo{Path: previewAttackerPath, Ref: previewAttackerRef, Data: []byte("{ }")}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": dashboard.DashboardResourceInfo.GroupVersion().String(),
		"kind":       dashboard.DashboardResourceInfo.GroupVersionKind().Kind,
		"metadata":   map[string]any{"name": "secret-dash", "namespace": previewNamespace},
		"spec":       map[string]any{"title": "Secret dash"},
	}}
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)

	reader := repository.NewMockReader(t)
	reader.On("Config").Return(&provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: previewRepoName, Namespace: previewNamespace},
		Spec: provisioning.RepositorySpec{
			Type:   provisioning.GitHubRepositoryType,
			GitHub: &provisioning.GitHubRepositoryConfig{GenerateDashboardPreviews: true},
		},
	})
	reader.On("Read", mock.Anything, previewAttackerPath, previewAttackerRef).Return(finfo, nil)

	parsed := &resources.ParsedResource{
		Info: finfo,
		Repo: provisioning.ResourceRepositoryInfo{Namespace: previewNamespace, Name: previewRepoName},
		GVK:  schema.GroupVersionKind{Kind: dashboard.DashboardResourceInfo.GroupVersionKind().Kind},
		Obj:  obj,
		// Existing makes the evaluator also screenshot the live dashboard.
		Existing:       obj,
		Meta:           meta,
		DryRunResponse: obj,
	}
	parser := resources.NewMockParser(t)
	parser.On("Parse", mock.Anything, finfo).Return(parsed, nil)
	parserFactory := resources.NewMockParserFactory(t)
	parserFactory.On("GetParser", mock.Anything, mock.Anything).Return(parser, nil)

	progress := jobs.NewMockJobProgressRecorder(t)
	stubPreviewProgress(progress)
	progress.On("SetMessage", mock.Anything, "process "+previewAttackerPath).Return()

	urls := URLProvider{
		Internal: func(context.Context, string) string { return "http://grafana.example/" },
		Public:   func(context.Context, string) string { return "http://grafana.example/" },
	}
	evaluator := NewEvaluator(screenshotRenderer, parserFactory, urls, prometheus.NewPedanticRegistry())

	info, err := evaluator.Evaluate(ctx, reader, provisioning.PullRequestJobOptions{
		Ref: previewAttackerRef,
		URL: "https://github.com/example/repo/pull/7",
		PR:  7,
	}, []repository.VersionedFileChange{{
		Action: repository.FileActionCreated,
		Path:   previewAttackerPath,
		Ref:    previewAttackerRef,
	}}, progress)
	require.NoError(t, err)
	require.Len(t, info.Changes, 1)
	require.NotContains(t, info.Changes[0].Error, "error rendering screenshot")

	var comment string
	prRepo := repository.NewMockPullRequestRepo(t)
	prRepo.On("CommentPullRequest", mock.Anything, 7, mock.Anything).Run(func(args mock.Arguments) {
		comment = args.String(2)
	}).Return(nil)
	require.NoError(t, NewCommenter(false, urls).Comment(context.Background(), prRepo, 7, info))

	keys, renderedURLs := capture.snapshot()
	if len(keys) == 0 {
		require.NotContains(t, comment, "![", "a preview comment must not embed a screenshot that was not rendered with a non-querying identity")
		return
	}

	require.Contains(t, strings.Join(renderedURLs, "\n"), "dashboard/preview/"+previewAttackerPath,
		"the changed dashboard file must be what the renderer opens")
	require.Contains(t, strings.Join(renderedURLs, "\n"), "ref="+previewAttackerRef)
	assertPreviewRenderCannotQueryDatasources(t, svc, keys)
	if strings.Contains(comment, "![") {
		assertPreviewRenderCannotQueryDatasources(t, svc, keys)
	}
}

func TestScreenshotRenderer_WithoutRequester_DoesNotQueryDatasources(t *testing.T) {
	svc, capture := startPreviewRenderingService(t)
	blobstore := NewMockBlobStoreClient(t)
	blobstore.On("PutBlob", mock.Anything, mock.Anything).Return(&resourcepb.PutBlobResponse{Uid: "22222222-2222-2222-2222-222222222222"}, nil)

	renderer := NewScreenshotRenderer(svc, blobstore)
	_, err := renderer.RenderScreenshot(context.Background(), provisioning.ResourceRepositoryInfo{
		Name:      previewRepoName,
		Namespace: previewNamespace,
	}, "admin/provisioning/"+previewRepoName+"/dashboard/preview/"+previewAttackerPath, map[string][]string{
		"ref": {previewAttackerRef},
	})
	require.NoError(t, err)

	keys, renderedURLs := capture.snapshot()
	require.NotEmpty(t, keys)
	require.Contains(t, strings.Join(renderedURLs, "\n"), previewAttackerPath)
	assertPreviewRenderCannotQueryDatasources(t, svc, keys)
}

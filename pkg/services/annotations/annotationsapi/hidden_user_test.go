package annotationsapi

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	claims "github.com/grafana/authlib/types"
	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	annotationpkg "github.com/grafana/grafana/pkg/registry/apps/annotation"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

// The migration repository is what the annotation read API calls when the annotation
// app proxy is enabled. A viewer who can read annotations must not receive the login,
// email, user id, or user uid of an author listed in hidden_users. Server admins and
// the hidden user still do, and authors who are not hidden stay visible.
func TestMigrationRepositoryHidesHiddenUsers(t *testing.T) {
	const (
		hiddenLogin  = "srvadmin"
		hiddenEmail  = "srvadmin@example.com"
		hiddenUID    = "uid-srvadmin"
		visibleLogin = "editor-one"
		visibleEmail = "editor-one@example.com"
		visibleUID   = "uid-editor-one"

		hiddenText   = "hidden organization annotation"
		visibleText  = "visible organization annotation"
		hiddenAnnID  = int64(41)
		visibleAnnID = int64(42)
	)

	cfg := setting.NewCfg()
	cfg.HiddenUsers = map[string]struct{}{hiddenLogin: {}}
	cfg.AnnotationAppPlatform.APIMigrationPhase = setting.AnnotationAPIMigrationPhaseProxyAll

	sqlStore := db.NewTestStore(t, db.WithCfg(cfg))
	ctx := context.Background()
	userSvc := newUserService(t, ctx, sqlStore, cfg)
	userStore := userimpl.ProvideStore(legacysql.NewDatabaseProvider(sqlStore), cfg)

	hiddenID, err := userStore.Insert(ctx, &user.User{
		UID: hiddenUID, Login: hiddenLogin, Email: hiddenEmail, Name: "Server Admin",
		Created: time.Now(), Updated: time.Now(),
	})
	require.NoError(t, err)
	visibleID, err := userStore.Insert(ctx, &user.User{
		UID: visibleUID, Login: visibleLogin, Email: visibleEmail, Name: "Editor One",
		Created: time.Now(), Updated: time.Now(),
	})
	require.NoError(t, err)

	client := &annotationFixtureClient{byID: map[int64]*annotationV0.Annotation{
		hiddenAnnID:  newCreatedAnnotation(hiddenAnnID, hiddenText, claims.NewTypeID(claims.TypeUser, hiddenUID)),
		visibleAnnID: newCreatedAnnotation(visibleAnnID, visibleText, claims.NewTypeID(claims.TypeUser, visibleUID)),
	}}
	proxy := &MigrationProxy{client: client, userSvc: userSvc, logger: log.New("annotationsapi.test")}
	repo := NewMigrationRepository(&fakeLegacy{}, proxy, cfg, userSvc)

	viewer := &user.SignedInUser{UserID: 50, Login: "ordinary-viewer", OrgID: 1}
	serverAdmin := &user.SignedInUser{UserID: 51, Login: "grafana-server-admin", OrgID: 1, IsGrafanaAdmin: true}
	hiddenSelf := &user.SignedInUser{UserID: hiddenID, Login: hiddenLogin, OrgID: 1}

	t.Run("viewer list and get", func(t *testing.T) {
		listed := findAnnotations(t, repo, &annotations.ItemQuery{
			OrgID: 1, Type: "annotation", Limit: 100, SignedInUser: viewer,
		})
		hidden := annotationByText(t, listed, hiddenText)
		visible := annotationByText(t, listed, visibleText)
		assertAuthorCleared(t, hidden, hiddenID, hiddenUID)
		assertAuthorVisible(t, visible, visibleID, visibleUID, visibleLogin, visibleEmail)

		got := findAnnotations(t, repo, &annotations.ItemQuery{
			OrgID: 1, AnnotationID: hiddenAnnID, SignedInUser: viewer,
		})
		require.Len(t, got, 1)
		assertAuthorCleared(t, got[0], hiddenID, hiddenUID)
		require.Equal(t, hiddenText, got[0].Text)
		require.Equal(t, hiddenAnnID, got[0].ID)
	})

	t.Run("grafana admin and the hidden user still see the author", func(t *testing.T) {
		for _, reader := range []*user.SignedInUser{serverAdmin, hiddenSelf} {
			got := findAnnotations(t, repo, &annotations.ItemQuery{
				OrgID: 1, AnnotationID: hiddenAnnID, SignedInUser: reader,
			})
			require.Len(t, got, 1)
			assertAuthorVisible(t, got[0], hiddenID, hiddenUID, hiddenLogin, hiddenEmail)
		}
	})
}

func newUserService(t *testing.T, ctx context.Context, sqlStore db.DB, cfg *setting.Cfg) user.Service {
	t.Helper()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(ctx, legacysql.NewDatabaseProvider(sqlStore), cfgProvider)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaService)
	require.NoError(t, err)
	svc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sqlStore), orgService, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)
	return svc
}

func newCreatedAnnotation(id int64, text, createdBy string) *annotationV0.Annotation {
	anno := &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: text},
		Spec:       annotationV0.AnnotationSpec{Text: text, Time: 1_700_000_000_000},
	}
	annotationpkg.SetLegacyID(anno, id)
	anno.SetCreatedBy(createdBy)
	return anno
}

func findAnnotations(t *testing.T, repo annotations.Repository, query *annotations.ItemQuery) []*annotations.ItemDTO {
	t.Helper()
	items, err := repo.Find(context.Background(), query)
	require.NoError(t, err)
	return items
}

func annotationByText(t *testing.T, items []*annotations.ItemDTO, text string) *annotations.ItemDTO {
	t.Helper()
	for _, item := range items {
		if item != nil && item.Text == text {
			return item
		}
	}
	require.Failf(t, "annotation not found", "text %q", text)
	return nil
}

func assertAuthorCleared(t *testing.T, item *annotations.ItemDTO, authorID int64, authorUID string) {
	t.Helper()
	require.Empty(t, item.Login)
	require.Empty(t, item.Email)
	require.Empty(t, item.UserUID)
	require.NotEqual(t, authorID, item.UserID)
	require.NotEqual(t, authorUID, item.UserUID)
	require.Empty(t, item.AvatarURL)
}

func assertAuthorVisible(t *testing.T, item *annotations.ItemDTO, authorID int64, authorUID, login, email string) {
	t.Helper()
	require.Equal(t, authorID, item.UserID)
	require.Equal(t, authorUID, item.UserUID)
	require.Equal(t, login, item.Login)
	require.Equal(t, email, item.Email)
}

// annotationFixtureClient is the annotation API the migration proxy calls. It returns the
// annotations the new store would return after a create, including the createdBy type id
// the annotation API stamps from the author's uid. It does not copy login or email; the
// proxy under test does that from the user record.
type annotationFixtureClient struct {
	byID map[int64]*annotationV0.Annotation
}

func (c *annotationFixtureClient) GetByLegacyID(_ context.Context, _ int64, annotationID int64) (*annotationV0.Annotation, error) {
	anno, ok := c.byID[annotationID]
	if !ok {
		return nil, ErrNotFound
	}
	return anno, nil
}

func (c *annotationFixtureClient) Search(context.Context, int64, *annotations.ItemQuery) ([]*annotationV0.Annotation, error) {
	out := make([]*annotationV0.Annotation, 0, len(c.byID))
	for _, anno := range c.byID {
		out = append(out, anno)
	}
	return out, nil
}

func (c *annotationFixtureClient) Create(context.Context, int64, *annotationV0.Annotation) (*annotationV0.Annotation, error) {
	return nil, errors.New("unused")
}

func (c *annotationFixtureClient) Update(context.Context, int64, *annotationV0.Annotation) (*annotationV0.Annotation, error) {
	return nil, errors.New("unused")
}

func (c *annotationFixtureClient) Delete(context.Context, int64, string) error {
	return errors.New("unused")
}

func (c *annotationFixtureClient) ListTags(context.Context, int64, *annotations.TagsQuery) ([]annotationV0.GetTagsV0alpha1BodyTags, error) {
	return nil, errors.New("unused")
}

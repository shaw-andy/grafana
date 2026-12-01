package authinfoimpl

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	secretstest "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

// authInfoFixture is the login auth-info service on the default database cache.
type authInfoFixture struct {
	ctx     context.Context
	store   login.Store
	service *Service
}

func newAuthInfoFixture(t *testing.T) authInfoFixture {
	t.Helper()

	sqlStore := sqlstore.NewTestStore(t)
	secretsSvc := secretstest.NewFakeSecretsService()
	store, err := ProvideStore(context.Background(), legacysql.NewDatabaseProvider(sqlStore), secretsSvc)
	require.NoError(t, err)

	cache, err := remotecache.ProvideService(&setting.Cfg{
		RemoteCacheOptions: &setting.RemoteCacheSettings{Name: "database"},
	}, sqlStore, &usagestats.UsageStatsMock{}, secretsSvc)
	require.NoError(t, err)

	return authInfoFixture{
		ctx:     context.Background(),
		store:   store,
		service: ProvideService(store, cache, secretsSvc),
	}
}

func (f authInfoFixture) rememberExternalID(t *testing.T, userID int64, module, authID string) {
	t.Helper()

	require.NoError(t, f.service.SetAuthInfo(f.ctx, &login.SetAuthInfoCommand{
		UserId:     userID,
		UserUID:    strconv.FormatInt(userID, 10),
		AuthModule: module,
		AuthId:     authID,
	}))

	// Login looks the external id up with no Grafana user id. That read fills the cache.
	got, err := f.service.GetAuthInfo(f.ctx, &login.GetAuthInfoQuery{
		AuthModule: module,
		AuthId:     authID,
	})
	require.NoError(t, err)
	require.Equal(t, userID, got.UserId)
	require.Equal(t, authID, got.AuthId)
}

func (f authInfoFixture) requireExternalIDUnknown(t *testing.T, module, authID string) {
	t.Helper()

	_, err := f.store.GetAuthInfo(f.ctx, &login.GetAuthInfoQuery{
		AuthModule: module,
		AuthId:     authID,
	})
	require.ErrorIs(t, err, user.ErrUserNotFound)

	_, err = f.service.GetAuthInfo(f.ctx, &login.GetAuthInfoQuery{
		AuthModule: module,
		AuthId:     authID,
	})
	require.ErrorIs(t, err, user.ErrUserNotFound)
}

func TestGetAuthInfoReplacedExternalIDIsNotACacheHit(t *testing.T) {
	modules := []string{login.LDAPAuthModule, login.JWTModule, login.GithubAuthModule}
	for i, module := range modules {
		t.Run(module, func(t *testing.T) {
			f := newAuthInfoFixture(t)
			userID := int64(100 + i)
			const previousID = "previous-external-subject"
			const currentID = "current-external-subject"

			f.rememberExternalID(t, userID, module, previousID)
			require.NoError(t, f.service.UpdateAuthInfo(f.ctx, &login.UpdateAuthInfoCommand{
				UserId:     userID,
				AuthModule: module,
				AuthId:     currentID,
			}))

			current, err := f.store.GetAuthInfo(f.ctx, &login.GetAuthInfoQuery{
				UserId:     userID,
				AuthModule: module,
			})
			require.NoError(t, err)
			require.Equal(t, currentID, current.AuthId)

			f.requireExternalIDUnknown(t, module, previousID)
		})
	}
}

func TestGetAuthInfoDeletedExternalIDIsNotACacheHit(t *testing.T) {
	f := newAuthInfoFixture(t)
	const userID int64 = 42
	const previousID = "previous-external-subject"

	f.rememberExternalID(t, userID, login.LDAPAuthModule, previousID)
	require.NoError(t, f.service.DeleteUserAuthInfo(f.ctx, userID))
	f.requireExternalIDUnknown(t, login.LDAPAuthModule, previousID)
}

// accountUser returns the Grafana user for the id the auth-info row names, and
// refuses email or login lookup. The previous subject therefore reaches the
// account only through the external-id mapping.
type accountUser struct {
	*usertest.FakeUserService
	owner *user.User
}

func (s *accountUser) GetByID(_ context.Context, query *user.GetUserByIDQuery) (*user.User, error) {
	if query.ID != s.owner.ID {
		return nil, user.ErrUserNotFound
	}
	return s.owner, nil
}

func TestSyncUserHookPreviousExternalIDDoesNotReclaimAccount(t *testing.T) {
	modules := []string{login.LDAPAuthModule, login.JWTModule, login.GithubAuthModule}
	for i, module := range modules {
		t.Run(module, func(t *testing.T) {
			f := newAuthInfoFixture(t)
			owner := &user.User{
				ID:    int64(200 + i),
				UID:   strconv.FormatInt(int64(200+i), 10),
				Login: "current-owner",
				Email: "current-owner@example.com",
				Name:  "Current Owner",
			}
			const previousID = "previous-external-subject"
			const currentID = "current-external-subject"

			f.rememberExternalID(t, owner.ID, module, previousID)
			require.NoError(t, f.service.UpdateAuthInfo(f.ctx, &login.UpdateAuthInfoCommand{
				UserId:     owner.ID,
				AuthModule: module,
				AuthId:     currentID,
			}))

			previousLogin := "previous-subject"
			previousEmail := "previous-subject@example.com"
			identity := &authn.Identity{
				Login:           previousLogin,
				Email:           previousEmail,
				Name:            "Previous Subject",
				AuthenticatedBy: module,
				AuthID:          previousID,
				ClientParams: authn.ClientParams{
					SyncUser:    true,
					AllowSignUp: false,
					LookUpParams: login.UserLookupParams{
						Email: &previousEmail,
						Login: &previousLogin,
					},
				},
			}
			users := &accountUser{
				FakeUserService: &usertest.FakeUserService{
					GetByEmailFn: func(context.Context, *user.GetUserByEmailQuery) (*user.User, error) {
						return nil, user.ErrUserNotFound
					},
					GetByLoginFn: func(context.Context, *user.GetUserByLoginQuery) (*user.User, error) {
						return nil, user.ErrUserNotFound
					},
					UpdateFn: func(context.Context, *user.UpdateUserCommand) error {
						return nil
					},
				},
				owner: owner,
			}
			userSync := sync.ProvideUserSync(
				users,
				ProvideOSSUserProtectionService(),
				f.service,
				nil,
				tracing.InitializeTracerForTest(),
				featuremgmt.WithFeatures(),
				setting.NewCfg(),
				nil,
			)

			hookErr := userSync.SyncUserHook(f.ctx, identity, nil)

			stored, err := f.store.GetAuthInfo(f.ctx, &login.GetAuthInfoQuery{
				UserId:     owner.ID,
				AuthModule: module,
			})
			require.NoError(t, err)
			require.Equal(t, currentID, stored.AuthId)
			require.NotEqual(t, strconv.FormatInt(owner.ID, 10), identity.ID)
			require.Error(t, hookErr)
		})
	}
}

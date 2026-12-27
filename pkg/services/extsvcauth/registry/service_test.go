package registry

import (
	"context"
	"errors"
	"testing"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/services/extsvcauth"
	"github.com/grafana/grafana/pkg/services/extsvcauth/tests"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type TestEnv struct {
	r     *Registry
	saReg *tests.ExternalServiceRegistryMock
}

// Never lock in tests
type fakeServerLock struct{}

func (f *fakeServerLock) LockExecuteAndReleaseWithRetries(ctx context.Context, actionName string, timeConfig serverlock.LockTimeConfig, fn func(ctx context.Context), retryOpts ...serverlock.RetryOpt) error {
	fn(ctx)
	return nil
}

func setupTestEnv(t *testing.T) *TestEnv {
	env := TestEnv{}
	env.saReg = tests.NewExternalServiceRegistryMock(t)
	env.r = &Registry{
		enabled:         true,
		logger:          log.New("extsvcauth.registry.test"),
		saReg:           env.saReg,
		extSvcProviders: map[string]extsvcauth.AuthProvider{},
		serverLock:      &fakeServerLock{},
	}
	return &env
}

func TestRegistry_CleanUpOrphanedExternalServices(t *testing.T) {
	tests := []struct {
		name string
		init func(*TestEnv)
	}{
		{
			name: "should not clean up when every service registered",
			init: func(te *TestEnv) {
				// Have registered two services one requested a service account, the other requested to be an oauth client
				te.r.extSvcProviders = map[string]extsvcauth.AuthProvider{"sa-svc": extsvcauth.ServiceAccounts}

				// Also return the external service account attached to the OAuth Server
				te.saReg.On("GetExternalServiceNames", mock.Anything).Return([]string{"sa-svc"}, nil)
			},
		},
		{
			name: "should clean up an orphaned service account",
			init: func(te *TestEnv) {
				// Have registered two services one requested a service account, the other requested to be an oauth client
				te.r.extSvcProviders = map[string]extsvcauth.AuthProvider{"sa-svc": extsvcauth.ServiceAccounts}

				// Also return the external service account attached to the OAuth Server
				te.saReg.On("GetExternalServiceNames", mock.Anything).Return([]string{"sa-svc", "orphaned-sa-svc"}, nil)

				te.saReg.On("RemoveExternalService", mock.Anything, "orphaned-sa-svc").Return(nil)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := setupTestEnv(t)
			tt.init(env)

			err := env.r.CleanUpOrphanedExternalServices(context.Background())
			require.NoError(t, err)

			env.saReg.AssertExpectations(t)
		})
	}
}

func TestRegistry_CleanUpOrphanedExternalServices_ContinuesAfterError(t *testing.T) {
	env := setupTestEnv(t)
	env.saReg.On("GetExternalServiceNames", mock.Anything).Return([]string{"svc-a", "svc-b"}, nil)
	env.saReg.On("RemoveExternalService", mock.Anything, "svc-a").Return(errors.New("db error"))
	env.saReg.On("RemoveExternalService", mock.Anything, "svc-b").Return(errors.New("db error"))

	err := env.r.CleanUpOrphanedExternalServices(context.Background())
	require.Error(t, err)

	env.saReg.AssertExpectations(t)
}

func TestRegistry_Run(t *testing.T) {
	t.Run("should clean up services that did not register on startup", func(t *testing.T) {
		env := setupTestEnv(t)
		env.r.extSvcProviders = map[string]extsvcauth.AuthProvider{"sa-svc": extsvcauth.ServiceAccounts}
		env.saReg.On("GetExternalServiceNames", mock.Anything).Return([]string{"sa-svc", "removed-sa-svc"}, nil)
		env.saReg.On("RemoveExternalService", mock.Anything, "removed-sa-svc").Return(nil)

		require.False(t, env.r.IsDisabled())
		require.NoError(t, env.r.Run(context.Background()))

		env.saReg.AssertExpectations(t)
	})

	t.Run("should be disabled when the feature is disabled", func(t *testing.T) {
		env := setupTestEnv(t)
		env.r.enabled = false

		require.True(t, env.r.IsDisabled())
	})
}

func TestRegistry_HasExternalService(t *testing.T) {
	t.Run("should check the store for services not registered by this process", func(t *testing.T) {
		env := setupTestEnv(t)
		env.saReg.On("HasExternalService", mock.Anything, "sa-svc").Return(true, nil)

		has, err := env.r.HasExternalService(context.Background(), "sa-svc")
		require.NoError(t, err)
		require.True(t, has)
	})

	t.Run("should not report services missing from the store", func(t *testing.T) {
		env := setupTestEnv(t)
		env.r.extSvcProviders = map[string]extsvcauth.AuthProvider{"sa-svc": extsvcauth.ServiceAccounts}
		env.saReg.On("HasExternalService", mock.Anything, "sa-svc").Return(false, nil)

		has, err := env.r.HasExternalService(context.Background(), "sa-svc")
		require.NoError(t, err)
		require.False(t, has)
	})

	t.Run("should return false when the feature is disabled", func(t *testing.T) {
		env := setupTestEnv(t)
		env.r.enabled = false

		has, err := env.r.HasExternalService(context.Background(), "sa-svc")
		require.NoError(t, err)
		require.False(t, has)
	})
}

func TestRegistry_RemoveExternalService(t *testing.T) {
	t.Run("should remove a service registered by this process", func(t *testing.T) {
		env := setupTestEnv(t)
		env.r.extSvcProviders = map[string]extsvcauth.AuthProvider{"sa-svc": extsvcauth.ServiceAccounts}
		env.saReg.On("RemoveExternalService", mock.Anything, "sa-svc").Return(nil)

		require.NoError(t, env.r.RemoveExternalService(context.Background(), "sa-svc"))

		env.saReg.AssertExpectations(t)
		require.NotContains(t, env.r.extSvcProviders, "sa-svc")
	})

	t.Run("should remove a stored service that did not register in this process", func(t *testing.T) {
		env := setupTestEnv(t)
		env.saReg.On("HasExternalService", mock.Anything, "sa-svc").Return(true, nil)
		env.saReg.On("RemoveExternalService", mock.Anything, "sa-svc").Return(nil)

		require.NoError(t, env.r.RemoveExternalService(context.Background(), "sa-svc"))

		env.saReg.AssertExpectations(t)
	})

	t.Run("should do nothing when the service is not in store", func(t *testing.T) {
		env := setupTestEnv(t)
		env.saReg.On("HasExternalService", mock.Anything, "sa-svc").Return(false, nil)

		require.NoError(t, env.r.RemoveExternalService(context.Background(), "sa-svc"))

		env.saReg.AssertNotCalled(t, "RemoveExternalService", mock.Anything, mock.Anything)
	})

	t.Run("should return the error when the store lookup fails", func(t *testing.T) {
		env := setupTestEnv(t)
		env.saReg.On("HasExternalService", mock.Anything, "sa-svc").Return(false, errors.New("db error"))

		require.Error(t, env.r.RemoveExternalService(context.Background(), "sa-svc"))

		env.saReg.AssertNotCalled(t, "RemoveExternalService", mock.Anything, mock.Anything)
	})
}

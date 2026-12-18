package provisioning

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"k8s.io/client-go/rest"

	apisprovisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/connection"
	"github.com/grafana/grafana/apps/secret/pkg/decrypt"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/setting"
)

type nopDecryptService struct{}

func (nopDecryptService) Decrypt(context.Context, string, string, ...string) (map[string]decrypt.DecryptResult, error) {
	return map[string]decrypt.DecryptResult{}, nil
}

// The shipped provisioning section leaves repository_types empty. The operator
// then registers generic git, which is the repository type whose empty branch
// is resolved by listing refs.
func TestShippedDefaultsRegisterGenericGit(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	cfg := setting.NewCfg()
	require.NoError(t, cfg.Load(setting.CommandLineArgs{
		HomePath: repoRoot,
		Config:   filepath.Join(repoRoot, "conf", "defaults.ini"),
	}))
	require.True(t, cfg.ProvisioningEnabled)
	require.Empty(t, cfg.ProvisioningRepositoryTypes)

	controllerCfg := &ControllerConfig{
		Settings:       cfg,
		decryptService: nopDecryptService{},
		registry:       prometheus.NewRegistry(),
	}
	extras, err := controllerCfg.RepositoryExtras()
	require.NoError(t, err)

	var sawGit bool
	for _, extra := range extras {
		if extra.Type() == apisprovisioning.GitRepositoryType {
			sawGit = true
		}
	}
	require.True(t, sawGit)
}

func TestConnectionFactoryUsesConfiguredTypes(t *testing.T) {
	configuredType := apisprovisioning.ConnectionType("configured")
	extras := make([]connection.Extra, 0, 2)
	for _, connectionType := range []apisprovisioning.ConnectionType{
		apisprovisioning.GithubConnectionType,
		configuredType,
	} {
		extra := connection.NewMockExtra(t)
		extra.On("Type").Return(connectionType)
		extras = append(extras, extra)
	}

	cfg := ControllerConfig{
		Settings:         &setting.Cfg{ProvisioningConnectionTypes: []string{string(configuredType)}},
		connectionExtras: extras,
		tracer:           tracing.NewNoopTracerService(),
	}
	factory, err := cfg.ConnectionFactory()
	require.NoError(t, err)
	require.ElementsMatch(t, []apisprovisioning.ConnectionType{configuredType}, factory.Types())
}

func TestDefaultConnectionTypes(t *testing.T) {
	registeredTypes := []apisprovisioning.ConnectionType{
		apisprovisioning.GithubConnectionType,
		apisprovisioning.GithubEnterpriseConnectionType,
		apisprovisioning.GithubOAuthConnectionType,
		apisprovisioning.GithubEnterpriseOAuthConnectionType,
		apisprovisioning.BitbucketOAuthConnectionType,
		apisprovisioning.GitlabOAuthConnectionType,
	}
	extras := make([]connection.Extra, 0, len(registeredTypes))
	for _, connectionType := range registeredTypes {
		extra := connection.NewMockExtra(t)
		extra.On("Type").Return(connectionType)
		extras = append(extras, extra)
	}

	require.ElementsMatch(t, []string{"github", "githubEnterprise"}, defaultConnectionTypes(extras))
}

// roundTripperFunc lets a plain function stand in as an http.RoundTripper.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestWrapWithTracing verifies that the typed provisioning client's transport is wrapped
// with otelhttp so Job updates and Repository/Connection status patches propagate trace
// context, and that it composes with (rather than replaces) an existing WrapTransport such
// as the token-exchange wrapper.
func TestWrapWithTracing(t *testing.T) {
	t.Run("wraps a config without an existing transport wrapper", func(t *testing.T) {
		cfg := &rest.Config{}
		wrapWithTracing(cfg)
		require.NotNil(t, cfg.WrapTransport)

		base := roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, nil })
		_, ok := cfg.WrapTransport(base).(*otelhttp.Transport)
		require.True(t, ok, "expected the outermost transport to be an otelhttp.Transport")
	})

	t.Run("composes with an existing transport wrapper", func(t *testing.T) {
		inner := roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, nil })
		innerCalled := false
		cfg := &rest.Config{
			WrapTransport: func(http.RoundTripper) http.RoundTripper {
				innerCalled = true
				return inner
			},
		}

		wrapWithTracing(cfg)

		got := cfg.WrapTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, nil }))
		_, ok := got.(*otelhttp.Transport)
		require.True(t, ok, "otelhttp must remain the outermost transport")
		require.True(t, innerCalled, "the pre-existing transport wrapper must still be invoked")
	})
}

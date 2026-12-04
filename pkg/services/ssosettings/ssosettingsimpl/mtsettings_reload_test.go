package ssosettingsimpl

import (
	"context"
	"testing"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/open-feature/go-sdk/openfeature/memprovider"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	settingsvc "github.com/grafana/grafana/pkg/services/setting"
	"github.com/grafana/grafana/pkg/services/ssosettings"
	"github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/ssosettings/strategies"
	"github.com/grafana/grafana/pkg/setting"
)

// rowLister returns the rows the multi-tenant settings client would return for
// one provider section.
type rowLister struct {
	rows []*settingsvc.Setting
}

func (l rowLister) List(context.Context, metav1.LabelSelector) ([]*settingsvc.Setting, error) {
	return l.rows, nil
}

type emptySettingsStore struct{}

func (emptySettingsStore) Get(context.Context, string) (*models.SSOSettings, error) {
	return nil, ssosettings.ErrNotFound
}
func (emptySettingsStore) List(context.Context) ([]*models.SSOSettings, error) { return nil, nil }
func (emptySettingsStore) Upsert(context.Context, *models.SSOSettings) error   { return nil }
func (emptySettingsStore) Delete(context.Context, string) error                { return nil }

func TestDoReloadAppliesMTSettingsAsSoleSource(t *testing.T) {
	flag := memprovider.NewInMemoryProvider(map[string]memprovider.InMemoryFlag{
		featuremgmt.FlagGrafanaSsoSettingsToMTSettings: setting.NewInMemoryFlag(featuremgmt.FlagGrafanaSsoSettingsToMTSettings, true),
	})
	require.NoError(t, openfeature.SetProviderAndWait(flag))
	t.Cleanup(func() { _ = openfeature.SetProviderAndWait(openfeature.NoopProvider{}) })

	lister := rowLister{rows: []*settingsvc.Setting{
		{Section: "auth.generic_oauth", Key: "enabled", Value: "true"},
		{Section: "auth.generic_oauth", Key: "client_id", Value: "client-id"},
		{Section: "auth.generic_oauth", Key: "auth_url", Value: "https://idp.example/auth"},
		{Section: "auth.generic_oauth", Key: "token_url", Value: "https://idp.example/token"},
		{Section: "auth.generic_oauth", Key: "auth_style", Value: "inparams"},
		{Section: "auth.generic_oauth", Key: "allow_assign_grafana_admin", Value: "true"},
		{Section: "auth.generic_oauth", Key: "skip_org_role_sync", Value: "false"},
		{Section: "auth.generic_oauth", Key: "role_attribute_path", Value: "role"},
	}}

	cfg := setting.NewCfg()
	cfg.AppURL = "http://localhost:3000/"
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	connector, err := connectors.NewGenericOAuthProvider(context.Background(), social.NewOAuthInfo(), cfgProvider,
		connectors.ProvideOrgRoleMapper(cfgProvider, nil), nil, featuremgmt.WithFeatures(), nil)
	require.NoError(t, err)

	svc := &Service{
		logger: log.New("ssosettings.test"),
		store:  emptySettingsStore{},
		fbStrategies: []ssosettings.FallbackStrategy{
			strategies.NewMTSettingsOAuthStrategy(lister, true),
		},
		providersList:       []string{social.GenericOAuthProviderName},
		mtReadAuthoritative: true,
		metrics:             newMetrics(prometheus.NewRegistry()),
		reloadables:         map[string]ssosettings.Reloadable{},
	}
	svc.RegisterReloadable(social.GenericOAuthProviderName, connector)

	svc.doReload(context.Background())

	info := connector.GetOAuthInfo()
	require.True(t, info.AllowAssignGrafanaAdmin)
	require.Equal(t, "https://idp.example/token", info.TokenUrl)
	require.Equal(t, "role", info.RoleAttributePath)
}

package grpcplugin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/proxy"
	sdkconfig "github.com/grafana/grafana-plugin-sdk-go/config"
	"github.com/grafana/grafana-plugin-sdk-go/genproto/pluginv2"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db/dbtest"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/plugins"
	plugincfg "github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/log"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/bootstrap"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
	"github.com/grafana/grafana/pkg/services/datasources"
	fakeDatasources "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	svcpluginconfig "github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	pluginsettings "github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	pluginsettingssvc "github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings/service"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsso"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	secretstest "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// Plugin ids that are not selected to receive secure socks proxy credentials.
// They are also outside the AWS and Azure forward_settings_to_plugins lists
// configured in this test, which is how those other secrets are limited.
const (
	undesignatedDatasourcePluginID = "untrusted-external-datasource"
	undesignatedAppPluginID        = "untrusted-external-app"
)

type socksMaterial struct {
	keyPEM   string
	certPEM  string
	keyPath  string
	certPath string
	caPath   string
}

type noopSSO struct{}

func (noopSSO) GetForProvider(context.Context, string) (*pluginsso.Settings, error) {
	return nil, nil
}

// TestSecureSocksProxyMaterialIsNotDisclosedToUndesignatedPlugins checks that a
// backend plugin the operator has not selected still cannot read the secure
// socks client key, certificate, or key file path from a query, health check,
// resource call, or the process environment.
func TestSecureSocksProxyMaterialIsNotDisclosedToUndesignatedPlugins(t *testing.T) {
	material := writeSocksMaterial(t)

	t.Run("enabled proxy with client certificate", func(t *testing.T) {
		cfg := loadSocksConfig(t, material, false)
		require.True(t, cfg.SecureSocksDSProxy.Enabled, "proxy settings were not loaded")
		require.True(t, cfg.SecureSocksDSProxy.ClientKey == material.keyPEM, "client key file was not loaded into proxy settings")
		require.True(t, cfg.SecureSocksDSProxy.ClientCert == material.certPEM, "client certificate file was not loaded into proxy settings")
		assertUndesignatedPluginsDoNotReceive(t, cfg, material)
	})

	t.Run("insecure proxy still does not expose the key file path", func(t *testing.T) {
		cfg := loadSocksConfig(t, material, true)
		require.True(t, cfg.SecureSocksDSProxy.Enabled, "proxy settings were not loaded")
		require.True(t, cfg.SecureSocksDSProxy.ClientKeyFilePath == material.keyPath, "client key path was not loaded into proxy settings")
		assertUndesignatedPluginsDoNotReceive(t, cfg, material)
	})
}

func assertUndesignatedPluginsDoNotReceive(t *testing.T, cfg *setting.Cfg, material socksMaterial) {
	t.Helper()

	instanceCfg, err := svcpluginconfig.ProvidePluginInstanceConfig(cfg, setting.ProvideProvider(cfg), featuremgmt.WithFeatures())
	require.NoError(t, err)
	requestConfig := svcpluginconfig.NewRequestConfigProvider(instanceCfg, noopSSO{})
	base := plugincontext.ProvideBaseService(cfg, requestConfig)
	provider := newPluginContextProvider(t, cfg, requestConfig)
	envProvider := svcpluginconfig.NewEnvVarsProvider(instanceCfg, nil, noopSSO{}, nil)
	requester := &user.SignedInUser{UserID: 1, OrgID: 1, Login: "plugin-installer"}
	ctx := identity.WithRequester(context.Background(), requester)

	for _, plugin := range []*plugins.Plugin{
		{
			JSONData: plugins.JSONData{ID: undesignatedDatasourcePluginID, Type: plugins.TypeDataSource, Backend: true},
			Class:    plugins.ClassExternal,
		},
		{
			JSONData: plugins.JSONData{ID: undesignatedAppPluginID, Type: plugins.TypeApp, Backend: true},
			Class:    plugins.ClassExternal,
		},
	} {
		t.Run(plugin.ID, func(t *testing.T) {
			decorated, err := bootstrap.SkipHostEnvVarsDecorateFunc(&plugincfg.PluginManagementCfg{})(ctx, plugin)
			require.NoError(t, err)
			require.True(t, decorated.SkipHostEnvVars, "third-party plugin should not inherit the host environment")

			storePlugin := pluginstore.ToGrafanaDTO(plugin)
			baseCtx := base.GetBasePluginContext(ctx, storePlugin, requester)
			baseCtx.DataSourceInstanceSettings = &backend.DataSourceInstanceSettings{
				UID:      "ds",
				Name:     "ds",
				Type:     plugin.ID,
				JSONData: []byte(`{"enableSecureSocksProxy":true}`),
			}
			assertContextsWithholdMaterial(t, material, deliverPluginContexts(t, baseCtx)...)

			got, err := provider.Get(ctx, plugin.ID, requester, requester.GetOrgID())
			require.NoError(t, err)
			assertContextsWithholdMaterial(t, material, &got)

			withDS, err := provider.GetWithDataSource(ctx, plugin.ID, requester, &datasources.DataSource{
				ID:       1,
				OrgID:    requester.GetOrgID(),
				UID:      "ds",
				Name:     "ds",
				Type:     plugin.ID,
				JsonData: simplejson.NewFromAny(map[string]any{"enableSecureSocksProxy": true}),
			})
			require.NoError(t, err)
			assertContextsWithholdMaterial(t, material, &withDS)

			forDS, err := provider.PluginContextForDataSource(ctx, &backend.DataSourceInstanceSettings{
				UID:      "ds",
				Name:     "ds",
				Type:     plugin.ID,
				JSONData: []byte(`{"enableSecureSocksProxy":true}`),
			})
			require.NoError(t, err)
			assertContextsWithholdMaterial(t, material, &forDS)

			appCtx, forApp, err := provider.PluginContextForApp(ctx, plugin.ID, &backend.AppInstanceSettings{})
			require.NoError(t, err)
			assertContextsWithholdMaterial(t, material, &forApp)
			assertGrafanaCfgWithholdsMaterial(t, sdkconfig.GrafanaConfigFromContext(appCtx), material)

			env := envProvider.PluginEnvVars(ctx, plugin)
			clientCfg, err := newClientConfig(PluginDescriptor{
				pluginID:         plugin.ID,
				executablePath:   "/unused-plugin-binary",
				skipHostEnvVars:  plugin.SkipHostEnvVars,
				versionedPlugins: pluginSet,
			}, env, log.New("test"), noop.NewTracerProvider().Tracer("test"))
			require.NoError(t, err)
			require.NotNil(t, clientCfg.Cmd)
			if envDiscloses(clientCfg.Cmd.Env, material) {
				t.Fatal("undesignated plugin process environment received secure socks client key material or its file path")
			}
		})
	}
}

func deliverPluginContexts(t *testing.T, pCtx backend.PluginContext) []*backend.PluginContext {
	t.Helper()

	handler := &recordingHandler{}
	mw, err := backend.HandlerFromMiddlewares(handler)
	require.NoError(t, err)

	query := backend.FromProto().QueryDataRequest(backend.ToProto().QueryDataRequest(&backend.QueryDataRequest{PluginContext: pCtx}))
	_, err = mw.QueryData(context.Background(), query)
	require.NoError(t, err)

	chunked := backend.FromProto().QueryChunkedDataRequest(backend.ToProto().QueryChunkedDataRequest(&backend.QueryChunkedDataRequest{PluginContext: pCtx}))
	require.NoError(t, mw.QueryChunkedData(context.Background(), chunked, nil))

	// CheckHealth is sent as a PluginContext plus headers, matching ClientV2.CheckHealth.
	health := backend.FromProto().CheckHealthRequest(&pluginv2.CheckHealthRequest{
		PluginContext: backend.ToProto().PluginContext(pCtx),
	})
	_, err = mw.CheckHealth(context.Background(), health)
	require.NoError(t, err)

	resource := backend.FromProto().CallResourceRequest(backend.ToProto().CallResourceRequest(&backend.CallResourceRequest{PluginContext: pCtx}))
	require.NoError(t, mw.CallResource(context.Background(), resource, backend.CallResourceResponseSenderFunc(func(*backend.CallResourceResponse) error { return nil })))

	subscribe := backend.FromProto().SubscribeStreamRequest(backend.ToProto().SubscribeStreamRequest(&backend.SubscribeStreamRequest{PluginContext: pCtx}))
	_, err = mw.SubscribeStream(context.Background(), subscribe)
	require.NoError(t, err)

	publish := backend.FromProto().PublishStreamRequest(backend.ToProto().PublishStreamRequest(&backend.PublishStreamRequest{PluginContext: pCtx}))
	_, err = mw.PublishStream(context.Background(), publish)
	require.NoError(t, err)

	run := backend.FromProto().RunStreamRequest(backend.ToProto().RunStreamRequest(&backend.RunStreamRequest{PluginContext: pCtx}))
	require.NoError(t, mw.RunStream(context.Background(), run, backend.NewStreamSender(nil)))

	admission := backend.FromProto().AdmissionRequest(backend.ToProto().AdmissionRequest(&backend.AdmissionRequest{PluginContext: pCtx}))
	_, err = mw.ValidateAdmission(context.Background(), admission)
	require.NoError(t, err)
	_, err = mw.MutateAdmission(context.Background(), admission)
	require.NoError(t, err)

	conversion := backend.FromProto().ConversionRequest(backend.ToProto().ConversionRequest(&backend.ConversionRequest{PluginContext: pCtx}))
	_, err = mw.ConvertObjects(context.Background(), conversion)
	require.NoError(t, err)

	seen := []*backend.PluginContext{&query.PluginContext, &chunked.PluginContext, &health.PluginContext, &resource.PluginContext, &subscribe.PluginContext, &publish.PluginContext, &run.PluginContext, &admission.PluginContext, &conversion.PluginContext}
	seen = append(seen, handler.requests...)
	return seen
}

type recordingHandler struct {
	requests []*backend.PluginContext
}

func (h *recordingHandler) record(ctx context.Context, pCtx backend.PluginContext) {
	copied := pCtx
	h.requests = append(h.requests, &copied)
	fromCtx := sdkconfig.GrafanaConfigFromContext(ctx)
	if fromCtx != nil {
		h.requests = append(h.requests, &backend.PluginContext{GrafanaConfig: fromCtx, DataSourceInstanceSettings: pCtx.DataSourceInstanceSettings})
	}
}

func (h *recordingHandler) QueryData(ctx context.Context, req *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
	h.record(ctx, req.PluginContext)
	return &backend.QueryDataResponse{}, nil
}

func (h *recordingHandler) QueryChunkedData(ctx context.Context, req *backend.QueryChunkedDataRequest, _ backend.ChunkedDataWriter) error {
	h.record(ctx, req.PluginContext)
	return nil
}

func (h *recordingHandler) CheckHealth(ctx context.Context, req *backend.CheckHealthRequest) (*backend.CheckHealthResult, error) {
	h.record(ctx, req.PluginContext)
	return &backend.CheckHealthResult{}, nil
}

func (h *recordingHandler) CallResource(ctx context.Context, req *backend.CallResourceRequest, _ backend.CallResourceResponseSender) error {
	h.record(ctx, req.PluginContext)
	return nil
}

func (h *recordingHandler) CollectMetrics(context.Context, *backend.CollectMetricsRequest) (*backend.CollectMetricsResult, error) {
	return &backend.CollectMetricsResult{}, nil
}

func (h *recordingHandler) SubscribeStream(ctx context.Context, req *backend.SubscribeStreamRequest) (*backend.SubscribeStreamResponse, error) {
	h.record(ctx, req.PluginContext)
	return &backend.SubscribeStreamResponse{}, nil
}

func (h *recordingHandler) PublishStream(ctx context.Context, req *backend.PublishStreamRequest) (*backend.PublishStreamResponse, error) {
	h.record(ctx, req.PluginContext)
	return &backend.PublishStreamResponse{}, nil
}

func (h *recordingHandler) RunStream(ctx context.Context, req *backend.RunStreamRequest, _ *backend.StreamSender) error {
	h.record(ctx, req.PluginContext)
	return nil
}

func (h *recordingHandler) ValidateAdmission(ctx context.Context, req *backend.AdmissionRequest) (*backend.ValidationResponse, error) {
	h.record(ctx, req.PluginContext)
	return &backend.ValidationResponse{}, nil
}

func (h *recordingHandler) MutateAdmission(ctx context.Context, req *backend.AdmissionRequest) (*backend.MutationResponse, error) {
	h.record(ctx, req.PluginContext)
	return &backend.MutationResponse{}, nil
}

func (h *recordingHandler) ConvertObjects(ctx context.Context, req *backend.ConversionRequest) (*backend.ConversionResponse, error) {
	h.record(ctx, req.PluginContext)
	return &backend.ConversionResponse{}, nil
}

func assertContextsWithholdMaterial(t *testing.T, material socksMaterial, contexts ...*backend.PluginContext) {
	t.Helper()
	for _, pCtx := range contexts {
		if pCtx == nil {
			continue
		}
		assertGrafanaCfgWithholdsMaterial(t, pCtx.GrafanaConfig, material)
		if pCtx.DataSourceInstanceSettings == nil || pCtx.GrafanaConfig == nil {
			continue
		}
		opts, err := pCtx.DataSourceInstanceSettings.ProxyOptions(mustProxyClientCfg(t, pCtx.GrafanaConfig))
		require.NoError(t, err)
		if opts != nil {
			assertProxyClientCfgWithholdsMaterial(t, opts.ClientCfg, material)
		}
	}
}

func mustProxyClientCfg(t *testing.T, cfg *sdkconfig.GrafanaCfg) *proxy.ClientCfg {
	t.Helper()
	parsed, err := cfg.Proxy()
	require.NoError(t, err)
	return parsed.ClientCfg
}

func assertGrafanaCfgWithholdsMaterial(t *testing.T, cfg *sdkconfig.GrafanaCfg, material socksMaterial) {
	t.Helper()
	if cfg == nil {
		return
	}
	if grafanaCfgDiscloses(cfg, material) || canUseDisclosedMaterial(cfg, material) {
		t.Fatal("undesignated plugin received secure socks client key material or its file path")
	}
}

func assertProxyClientCfgWithholdsMaterial(t *testing.T, cfg *proxy.ClientCfg, material socksMaterial) {
	t.Helper()
	if cfg == nil {
		return
	}
	if valueDiscloses(cfg.ClientKey, material) || valueDiscloses(cfg.ClientKeyVal, material) || valueDiscloses(cfg.ClientCert, material) || valueDiscloses(cfg.ClientCertVal, material) {
		t.Fatal("undesignated plugin received secure socks client key material or its file path")
	}
}

func grafanaCfgDiscloses(cfg *sdkconfig.GrafanaCfg, material socksMaterial) bool {
	for _, value := range cfg.Config() {
		if valueDiscloses(value, material) {
			return true
		}
	}
	parsed, err := cfg.Proxy()
	if err != nil || parsed.ClientCfg == nil {
		return false
	}
	c := parsed.ClientCfg
	return valueDiscloses(c.ClientKey, material) || valueDiscloses(c.ClientKeyVal, material) || valueDiscloses(c.ClientCert, material) || valueDiscloses(c.ClientCertVal, material)
}

func canUseDisclosedMaterial(cfg *sdkconfig.GrafanaCfg, material socksMaterial) bool {
	parsed, err := cfg.Proxy()
	if err != nil || parsed.ClientCfg == nil {
		return false
	}
	if _, err := tls.X509KeyPair([]byte(parsed.ClientCfg.ClientCertVal), []byte(parsed.ClientCfg.ClientKeyVal)); err == nil {
		return true
	}
	cert, errCert := os.ReadFile(parsed.ClientCfg.ClientCert)
	key, errKey := os.ReadFile(parsed.ClientCfg.ClientKey)
	if errCert != nil || errKey != nil {
		return false
	}
	_, err = tls.X509KeyPair(cert, key)
	return err == nil && (string(key) == material.keyPEM || string(cert) == material.certPEM)
}

func envDiscloses(env []string, material socksMaterial) bool {
	for _, entry := range env {
		_, value, ok := strings.Cut(entry, "=")
		if ok && valueDiscloses(value, material) {
			return true
		}
	}
	return false
}

func valueDiscloses(value string, material socksMaterial) bool {
	if value == "" {
		return false
	}
	return strings.Contains(value, material.keyPEM) ||
		strings.Contains(value, material.certPEM) ||
		strings.Contains(value, material.keyPath) ||
		strings.Contains(value, material.certPath)
}

func newPluginContextProvider(t *testing.T, cfg *setting.Cfg, requestConfig svcpluginconfig.PluginRequestConfigProvider) *plugincontext.Provider {
	t.Helper()
	preg := registry.NewInMemory()
	for _, plugin := range []*plugins.Plugin{
		{JSONData: plugins.JSONData{ID: undesignatedDatasourcePluginID, Type: plugins.TypeDataSource, Backend: true}, Class: plugins.ClassExternal},
		{JSONData: plugins.JSONData{ID: undesignatedAppPluginID, Type: plugins.TypeApp, Backend: true}, Class: plugins.ClassExternal},
	} {
		require.NoError(t, preg.Add(context.Background(), plugin))
	}
	store, err := pluginstore.NewPluginStoreForTest(preg, &pluginfakes.FakeLoader{}, &pluginfakes.FakeSourceRegistry{})
	require.NoError(t, err)
	return plugincontext.ProvideService(
		cfg,
		localcache.ProvideService(),
		store,
		&fakeDatasources.FakeCacheService{},
		&fakeDatasources.FakeDataSourceService{},
		pluginsettingssvc.ProvideService(&dbtest.FakeDB{ExpectedError: pluginsettings.ErrPluginSettingNotFound}, secretstest.NewFakeSecretsService()),
		requestConfig,
	)
}

func loadSocksConfig(t *testing.T, material socksMaterial, allowInsecure bool) *setting.Cfg {
	t.Helper()
	insecure := "false"
	if allowInsecure {
		insecure = "true"
	}
	ini := "" +
		"app_mode = production\n" +
		"[aws]\n" +
		"forward_settings_to_plugins = cloudwatch\n" +
		"[azure]\n" +
		"forward_settings_to_plugins = grafana-azure-monitor-datasource\n" +
		"[secure_socks_datasource_proxy]\n" +
		"enabled = true\n" +
		"proxy_address = 127.0.0.1:1\n" +
		"server_name = socks.example\n" +
		"allow_insecure = " + insecure + "\n" +
		"client_cert = " + material.certPath + "\n" +
		"client_key = " + material.keyPath + "\n" +
		"root_ca_cert = " + material.caPath + "\n"
	cfg, err := setting.NewCfgFromBytes([]byte(ini))
	require.NoError(t, err)
	return cfg
}

func writeSocksMaterial(t *testing.T) socksMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "client.key")
	certPath := filepath.Join(dir, "client.crt")
	caPath := filepath.Join(dir, "ca.crt")
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(caPath, certPEM, 0o600))
	return socksMaterial{
		keyPEM:   string(keyPEM),
		certPEM:  string(certPEM),
		keyPath:  keyPath,
		certPath: certPath,
		caPath:   caPath,
	}
}

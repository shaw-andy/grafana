package service

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdkhttpclient "github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/pluginproxy"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// secretPlaceholder is an obvious stand-in for a datasource credential.
// Tests compare against this name; they must not embed a real secret.
const secretPlaceholder = "placeholder"

const secretUser = "ds-user"

// recordingProvider wraps transports the datasource service stores so a test
// can see whether a removed cache entry had its idle connections closed.
type recordingProvider struct {
	inner   httpclient.Provider
	mu      sync.Mutex
	created []*closeTrackingTripper
}

type closeTrackingTripper struct {
	http.RoundTripper
	closed atomic.Bool
}

func (c *closeTrackingTripper) CloseIdleConnections() {
	c.closed.Store(true)
}

func newRecordingProvider() *recordingProvider {
	return &recordingProvider{inner: httpclient.NewProvider()}
}

func (p *recordingProvider) New(opts ...sdkhttpclient.Options) (*http.Client, error) {
	return p.inner.New(opts...)
}

func (p *recordingProvider) GetTLSConfig(opts ...sdkhttpclient.Options) (*tls.Config, error) {
	return p.inner.GetTLSConfig(opts...)
}

func (p *recordingProvider) GetTransport(opts ...sdkhttpclient.Options) (http.RoundTripper, error) {
	rt, err := p.inner.GetTransport(opts...)
	if err != nil {
		return nil, err
	}
	wrapped := &closeTrackingTripper{RoundTripper: rt}
	p.mu.Lock()
	p.created = append(p.created, wrapped)
	p.mu.Unlock()
	return wrapped, nil
}

func (p *recordingProvider) last() *closeTrackingTripper {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.created) == 0 {
		return nil
	}
	return p.created[len(p.created)-1]
}

type blockingSecretsStore struct {
	secretskvs.SecretsKVStore
	blockNamespace string
	started        chan struct{}
	release        chan struct{}
	startOnce      sync.Once
	releaseOnce    sync.Once
}

func (b *blockingSecretsStore) Get(ctx context.Context, orgID int64, namespace, typ string) (string, bool, error) {
	if namespace == b.blockNamespace && typ == secretskvs.DataSourceSecretType {
		b.startOnce.Do(func() { close(b.started) })
		<-b.release
	}
	return b.SecretsKVStore.Get(ctx, orgID, namespace, typ)
}

func (b *blockingSecretsStore) unblock() {
	b.releaseOnce.Do(func() { close(b.release) })
}

func newTransportCacheService(t *testing.T, secretsStore secretskvs.SecretsKVStore) *Service {
	t.Helper()

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	if secretsStore == nil {
		secretsStore = secretskvs.NewSQLSecretsKVStore(sqlStore, secretsService, log.New("test.logger"))
	}
	permissions := acmock.NewMockedPermissionsService()
	permissions.On("DeleteResourcePermissions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	permissions.On("SetPermissions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil, nil).Maybe()
	features := featuremgmt.WithFeatures()
	retriever := ProvideDataSourceRetriever(sqlStore, features)
	svc, err := ProvideService(
		sqlStore,
		secretsService,
		secretsStore,
		&setting.Cfg{},
		features,
		acimpl.ProvideAccessControl(features),
		permissions,
		quotatest.New(false, nil),
		&pluginstore.FakePluginStore{},
		nil,
		nil,
		retriever,
	)
	require.NoError(t, err)
	return svc
}

func addProxyDataSource(t *testing.T, svc *Service, name, rawURL string, basicAuth bool) *datasources.DataSource {
	t.Helper()

	secure := map[string]string{"password": secretPlaceholder}
	cmd := &datasources.AddDataSourceCommand{
		OrgID:    1,
		Name:     name,
		Type:     datasources.DS_PROMETHEUS,
		Access:   datasources.DS_ACCESS_PROXY,
		URL:      rawURL,
		User:     secretUser,
		JsonData: nil,
	}
	if basicAuth {
		cmd.User = ""
		cmd.BasicAuth = true
		cmd.BasicAuthUser = secretUser
		secure = map[string]string{"basicAuthPassword": secretPlaceholder}
	}
	cmd.SecureJsonData = secure

	ds, err := svc.AddDataSource(context.Background(), cmd)
	require.NoError(t, err)
	require.NotZero(t, ds.ID)
	return ds
}

func credentialPresented(t *testing.T, rt http.RoundTripper, rawURL string) bool {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, rawURL+"/probe", nil)
	res, err := rt.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.Header.Get("X-Credential-Match") == "yes"
}

func newCredentialServer(t *testing.T) *httptest.Server {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if ok && user == secretUser && pass == secretPlaceholder {
			w.Header().Set("X-Credential-Match", "yes")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// proxyDatasourceRequest runs the handler body /api/datasources/proxy/uid/{uid}
// uses and returns the transport that handler stored.
func proxyDatasourceRequest(t *testing.T, svc *Service, ds *datasources.DataSource, provider *recordingProvider) *closeTrackingTripper {
	t.Helper()

	provider.mu.Lock()
	before := len(provider.created)
	provider.mu.Unlock()

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/datasources/proxy/uid/"+ds.UID+"/", nil)
	req = req.WithContext(identity.WithRequester(req.Context(), &user.SignedInUser{
		UserID:  1,
		OrgID:   ds.OrgID,
		OrgRole: org.RoleAdmin,
		Login:   "org-admin",
	}))
	loader, err := pluginproxy.NewDataSourceLoader(ds, svc)
	require.NoError(t, err)

	proxy, err := pluginproxy.NewDataSourceProxy(
		loader,
		nil,
		pluginproxy.HTTPContext{Req: req, Resp: recorder},
		"",
		&pluginproxy.DataSourceProxySettings{},
		provider,
		&oauthtoken.Service{},
		tracing.InitializeTracerForTest(),
		featuremgmt.WithFeatures(),
	)
	require.NoError(t, err)
	proxy.HandleRequest()
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("proxy status = %d, body = %s", recorder.Code, recorder.Body.String())
	}

	provider.mu.Lock()
	defer provider.mu.Unlock()
	require.Greater(t, len(provider.created), before, "proxy handler did not build a transport")
	return provider.created[len(provider.created)-1]
}

func orgDatasourceCount(t *testing.T, svc *Service) int64 {
	t.Helper()

	usage, err := svc.Usage(context.Background(), &quota.ScopeParameters{OrgID: 1})
	require.NoError(t, err)
	tag, err := quota.NewTag(datasources.QuotaTargetSrv, datasources.QuotaTarget, quota.OrgScope)
	require.NoError(t, err)
	count, ok := usage.Get(tag)
	require.True(t, ok)
	return count
}

// TestIntegrationDatasourceTransportCache_DeletedProxyTransportIsEvicted is the
// attack path: an organization administrator creates a proxy datasource, calls
// its proxy route, and deletes it. The process-wide transport map must not keep
// that id, and the removed transport must drop idle connections. The transport
// served for the same id afterwards must not present the deleted credential.
func TestIntegrationDatasourceTransportCache_DeletedProxyTransportIsEvicted(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	for _, tc := range []struct {
		name      string
		basicAuth bool
	}{
		{name: "basic auth password", basicAuth: true},
		{name: "user password", basicAuth: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newTransportCacheService(t, nil)
			provider := newRecordingProvider()
			upstream := newCredentialServer(t)
			ds := addProxyDataSource(t, svc, "prom-"+tc.name, upstream.URL, tc.basicAuth)

			stored := proxyDatasourceRequest(t, svc, ds, provider)
			require.True(t, credentialPresented(t, stored, upstream.URL), "proxy transport was not built with the decrypted credential")

			// Delete by UID and name, with no numeric id, matching DELETE /api/datasources/uid/{uid}.
			err := svc.DeleteDataSource(context.Background(), &datasources.DeleteDataSourceCommand{
				UID:   ds.UID,
				Name:  ds.Name,
				OrgID: ds.OrgID,
			})
			require.NoError(t, err)
			require.Zero(t, orgDatasourceCount(t, svc), "deleting the datasource frees its quota slot")

			_, retained := svc.ptc.cache[ds.ID]
			require.False(t, retained, "transport for a deleted datasource id is still cached")
			require.True(t, stored.closed.Load(), "removed transport did not close idle connections")

			rebuilt, err := svc.GetHTTPTransport(context.Background(), ds, provider)
			require.NoError(t, err)
			require.NotSame(t, stored, rebuilt)
			require.False(t, credentialPresented(t, rebuilt, upstream.URL), "transport served after delete still presents the deleted credential")
		})
	}
}

// TestIntegrationDatasourceTransportCache_EveryDeleteDropsTheEntry covers the
// other delete operations that share DeleteDataSource: by numeric id, by name,
// and provisioning (which skips the deletion event). Repeating them must not
// accumulate transports after each datasource is gone.
func TestIntegrationDatasourceTransportCache_EveryDeleteDropsTheEntry(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	svc := newTransportCacheService(t, nil)
	provider := newRecordingProvider()
	upstream := newCredentialServer(t)

	type deleteFn func(ds *datasources.DataSource) *datasources.DeleteDataSourceCommand
	cases := []deleteFn{
		func(ds *datasources.DataSource) *datasources.DeleteDataSourceCommand {
			return &datasources.DeleteDataSourceCommand{ID: ds.ID, Name: ds.Name, OrgID: ds.OrgID}
		},
		func(ds *datasources.DataSource) *datasources.DeleteDataSourceCommand {
			return &datasources.DeleteDataSourceCommand{Name: ds.Name, UID: ds.UID, OrgID: ds.OrgID}
		},
		func(ds *datasources.DataSource) *datasources.DeleteDataSourceCommand {
			return &datasources.DeleteDataSourceCommand{Name: ds.Name, UID: ds.UID, OrgID: ds.OrgID, SkipPublish: true}
		},
	}

	var ids []int64
	for i, deleteCmd := range cases {
		ds := addProxyDataSource(t, svc, "cycle-"+string(rune('a'+i)), upstream.URL, true)
		ids = append(ids, ds.ID)
		_ = proxyDatasourceRequest(t, svc, ds, provider)
		require.NoError(t, svc.DeleteDataSource(context.Background(), deleteCmd(ds)))
	}

	require.Zero(t, orgDatasourceCount(t, svc))
	require.Empty(t, svc.ptc.cache, "deleted datasource ids are still in the transport cache: %v", ids)
	for _, id := range ids {
		_, retained := svc.ptc.cache[id]
		require.False(t, retained, "datasource id %d stayed cached after delete", id)
	}
	for _, stored := range provider.created {
		require.True(t, stored.closed.Load(), "a transport removed by delete did not close idle connections")
	}
}

// TestIntegrationDatasourceTransportCache_ReplacedTransportIsClosed covers an
// update of a datasource that is already cached. The previous transport is no
// longer the cached one and must have its idle connections closed, leaving a
// single entry for that id.
func TestIntegrationDatasourceTransportCache_ReplacedTransportIsClosed(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	svc := newTransportCacheService(t, nil)
	provider := newRecordingProvider()
	upstream := newCredentialServer(t)
	ds := addProxyDataSource(t, svc, "prom-update", upstream.URL, true)
	_ = proxyDatasourceRequest(t, svc, ds, provider)
	previous := provider.last()

	updated, err := svc.UpdateDataSource(context.Background(), &datasources.UpdateDataSourceCommand{
		ID:            ds.ID,
		UID:           ds.UID,
		OrgID:         ds.OrgID,
		Name:          ds.Name,
		Type:          ds.Type,
		Access:        ds.Access,
		URL:           ds.URL,
		BasicAuth:     true,
		BasicAuthUser: secretUser,
		SecureJsonData: map[string]string{
			"basicAuthPassword": secretPlaceholder,
		},
	})
	require.NoError(t, err)
	require.False(t, updated.Updated.Equal(ds.Updated))

	rebuilt, err := svc.GetHTTPTransport(context.Background(), updated, provider)
	require.NoError(t, err)
	require.NotSame(t, previous, rebuilt)
	require.True(t, previous.closed.Load(), "transport replaced after update did not close idle connections")
	require.Len(t, svc.ptc.cache, 1)
	require.Same(t, rebuilt, svc.ptc.cache[ds.ID].roundTripper)
}

// TestIntegrationDatasourceTransportCache_CacheHitDoesNotWaitOnDecrypt fails
// while building or decrypting a transport holds the process-wide cache lock.
// A lookup of an entry that is already cached must return while another id is
// still decrypting.
func TestIntegrationDatasourceTransportCache_CacheHitDoesNotWaitOnDecrypt(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	inner := secretskvs.NewSQLSecretsKVStore(sqlStore, secretsService, log.New("test.logger"))
	blocker := &blockingSecretsStore{
		SecretsKVStore: inner,
		blockNamespace: "slow-ds",
		started:        make(chan struct{}),
		release:        make(chan struct{}),
	}
	permissions := acmock.NewMockedPermissionsService()
	permissions.On("DeleteResourcePermissions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	permissions.On("SetPermissions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil, nil).Maybe()
	features := featuremgmt.WithFeatures()
	retriever := ProvideDataSourceRetriever(sqlStore, features)
	svc, err := ProvideService(
		sqlStore,
		secretsService,
		blocker,
		&setting.Cfg{},
		features,
		acimpl.ProvideAccessControl(features),
		permissions,
		quotatest.New(false, nil),
		&pluginstore.FakePluginStore{},
		nil,
		nil,
		retriever,
	)
	require.NoError(t, err)

	upstream := newCredentialServer(t)
	keep := addProxyDataSource(t, svc, "keep-ds", upstream.URL, true)
	slow := addProxyDataSource(t, svc, "slow-ds", upstream.URL, true)
	provider := newRecordingProvider()

	_, err = svc.GetHTTPTransport(context.Background(), keep, provider)
	require.NoError(t, err)

	slowDone := make(chan error, 1)
	go func() {
		_, slowErr := svc.GetHTTPTransport(context.Background(), slow, provider)
		slowDone <- slowErr
	}()

	select {
	case <-blocker.started:
	case <-time.After(5 * time.Second):
		blocker.unblock()
		t.Fatal("decrypt of the uncached datasource did not start")
	}

	hitDone := make(chan error, 1)
	go func() {
		_, hitErr := svc.GetHTTPTransport(context.Background(), keep, provider)
		hitDone <- hitErr
	}()

	select {
	case hitErr := <-hitDone:
		require.NoError(t, hitErr)
	case <-time.After(time.Second):
		blocker.unblock()
		t.Fatal("reading a cached transport blocked while another datasource was decrypted")
	}

	blocker.unblock()
	select {
	case slowErr := <-slowDone:
		require.NoError(t, slowErr)
	case <-time.After(5 * time.Second):
		t.Fatal("uncached transport build did not finish after decrypt was released")
	}
}

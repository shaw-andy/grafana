package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-azure-sdk-go/v2/azcredentials"
	"github.com/grafana/grafana-azure-sdk-go/v2/azhttpclient"
	"github.com/grafana/grafana-azure-sdk-go/v2/azsettings"
	"github.com/grafana/grafana-azure-sdk-go/v2/azusercontext"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana-plugin-sdk-go/config"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/kinds/dataquery"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
)

// These tests exercise the subscription display-name lookup that follows a
// metrics query. Current-user authentication obtains a different Azure token
// for each Grafana user from the request context. Overlapping lookups for the
// same subscription must keep each user's token, display name, and Azure
// error body on that user.

const (
	sharedSubscriptionID = "sub-shared"
	armScope             = "https://management.azure.com/.default"
	placeholderClientID  = "placeholder-client-id"
	placeholderSecret    = "placeholder-client-secret"
)

const legacyMetricsBody = `{"value":[{"name":{"value":"Percentage CPU","localizedValue":"Percentage CPU"},"unit":"Percent","timeseries":[{"data":[{"timeStamp":"2024-01-01T00:00:00Z","average":1}]}]}]}`

type tokenGrant int

const (
	tokenGrantUsername tokenGrant = iota
	tokenGrantOnBehalfOf
)

type callerResult struct {
	// displayName is returned for a successful subscription lookup.
	displayName string
	// denyBody is the raw Azure error body returned instead of a display name.
	denyBody string
}

func TestUserScopedSubscriptionLookupNotSharedAcrossUsers(t *testing.T) {
	aliceOK := callerResult{displayName: "display-name-for-alice"}
	bobOK := callerResult{displayName: "display-name-for-bob"}
	aliceDenied := callerResult{denyBody: `{"error":{"code":"AuthorizationFailed","message":"principal-placeholder-alice does not have authorization to perform action Microsoft.Resources/subscriptions/read"}}`}

	t.Run("legacy current user keeps each display name", func(t *testing.T) {
		runOverlappingLookup(t, overlapSpec{
			grant: tokenGrantUsername,
			path:  lookupLegacy,
			alice: aliceOK,
			bob:   bobOK,
		})
	})

	t.Run("legacy current user keeps each denial body", func(t *testing.T) {
		runOverlappingLookup(t, overlapSpec{
			grant: tokenGrantUsername,
			path:  lookupLegacy,
			alice: aliceDenied,
			bob:   bobOK,
		})
	})

	t.Run("legacy current user on-behalf-of keeps each display name", func(t *testing.T) {
		runOverlappingLookup(t, overlapSpec{
			grant: tokenGrantOnBehalfOf,
			path:  lookupLegacy,
			alice: aliceOK,
			bob:   bobOK,
		})
	})

	t.Run("batch current user keeps each display name", func(t *testing.T) {
		runOverlappingLookup(t, overlapSpec{
			grant: tokenGrantUsername,
			path:  lookupBatch,
			alice: aliceOK,
			bob:   bobOK,
		})
	})

	t.Run("batch fallback current user keeps each display name", func(t *testing.T) {
		runOverlappingLookup(t, overlapSpec{
			grant: tokenGrantUsername,
			path:  lookupBatchFallback,
			alice: aliceOK,
			bob:   bobOK,
		})
	})
}

type lookupPath int

const (
	lookupLegacy lookupPath = iota
	lookupBatch
	lookupBatchFallback
)

type overlapSpec struct {
	grant tokenGrant
	path  lookupPath
	alice callerResult
	bob   callerResult
}

func runOverlappingLookup(t *testing.T, spec overlapSpec) {
	t.Helper()

	aliceLogin := loginFor(t, "alice")
	bobLogin := loginFor(t, "bob")

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		login, err := loginFromTokenRequest(r, spec.grant)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeToken(w, login)
	}))
	t.Cleanup(tokenSrv.Close)

	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseLookups := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseLookups)

	gate := &subscriptionGate{release: release, started: make(chan struct{})}
	resourceID := "/subscriptions/" + sharedSubscriptionID + "/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm1"
	armBody := loadARMMetricsBody(t)

	armSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "metrics:getBatch"):
			if spec.path == lookupBatchFallback {
				http.Error(w, `{"error":{"code":"TooManyRequests"}}`, http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(batchSuccessResponse([]string{resourceID}, 1))
		case strings.HasSuffix(r.URL.Path, "/batch"):
			writeARMBatch(w, r, armBody)
		case r.Method == http.MethodGet && r.URL.Path == "/subscriptions/"+sharedSubscriptionID:
			gate.serve(w, r, spec, aliceLogin, bobLogin)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(legacyMetricsBody))
		}
	}))
	t.Cleanup(armSrv.Close)

	client := newCurrentUserClient(t, tokenSrv.URL, spec.grant)
	ds := &AzureMonitorDatasource{Logger: backend.NewLoggerWith("logger", t.Name())}
	dsInfo := types.DatasourceInfo{
		Credentials:  &azcredentials.AadCurrentUserCredentials{},
		DatasourceID: 11,
		OrgID:        1,
		Routes: map[string]types.AzRoute{
			types.RouteAzureMonitor: {URL: armSrv.URL},
			types.RouteAzurePortal:  {URL: "https://portal.example.invalid"},
		},
	}
	query := metricsQuery(sharedSubscriptionID, spec.path != lookupLegacy)
	ctxAlice := userQueryContext(tokenSrv.URL, aliceLogin, spec.grant)
	ctxBob := userQueryContext(tokenSrv.URL, bobLogin, spec.grant)

	if spec.path != lookupLegacy {
		stubBatchFlag(t, true)
		batchClient := &http.Client{Transport: &redirectTransport{target: mustParseURL(armSrv.URL)}}
		dsInfo.Settings.BatchAPIEnabled = true
		dsInfo.Routes[types.RouteAzureMonitorBatchMetrics] = types.AzRoute{URL: armSrv.URL}
		dsInfo.Services = map[string]types.DatasourceService{
			types.RouteAzureMonitorBatchMetrics: {URL: armSrv.URL, HTTPClient: batchClient},
		}
	}

	// Alice's lookup is held in flight before Bob starts, so Bob joins that
	// lookup instead of racing ahead and finishing his own. Releasing as soon
	// as Bob is started would let his call miss Alice's and hide a shared result.
	var respAlice, respBob *backend.QueryDataResponse
	var errAlice, errBob error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		respAlice, errAlice = ds.ExecuteTimeSeriesQuery(ctxAlice, []backend.DataQuery{query}, dsInfo, client, armSrv.URL, false)
	}()
	select {
	case <-gate.started:
	case <-time.After(5 * time.Second):
		releaseLookups()
	}
	go func() {
		defer wg.Done()
		respBob, errBob = ds.ExecuteTimeSeriesQuery(ctxBob, []backend.DataQuery{query}, dsInfo, client, armSrv.URL, false)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for gate.hits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	releaseLookups()
	wg.Wait()
	require.NoError(t, errAlice)
	require.NoError(t, errBob)

	assertCallerResult(t, respAlice.Responses["A"], spec.alice, spec.bob)
	assertCallerResult(t, respBob.Responses["A"], spec.bob, spec.alice)
	require.ElementsMatch(t,
		[]string{bearerFor(aliceLogin), bearerFor(bobLogin)},
		gate.authorizations(),
		"each overlapping user must look the subscription up with their own Azure token",
	)
}

type subscriptionGate struct {
	release chan struct{}
	hits    atomic.Int64
	started chan struct{}
	once    sync.Once

	mu    sync.Mutex
	auths []string
}

func (g *subscriptionGate) serve(w http.ResponseWriter, r *http.Request, spec overlapSpec, aliceLogin, bobLogin string) {
	auth := r.Header.Get("Authorization")
	g.mu.Lock()
	g.auths = append(g.auths, auth)
	g.mu.Unlock()
	if g.hits.Add(1) == 1 {
		g.once.Do(func() { close(g.started) })
	}
	<-g.release

	login := strings.TrimPrefix(auth, "Bearer placeholder-access-token-")
	var result callerResult
	switch login {
	case aliceLogin:
		result = spec.alice
	case bobLogin:
		result = spec.bob
	default:
		http.Error(w, `{"error":{"code":"Unauthorized","message":"unknown caller"}}`, http.StatusUnauthorized)
		return
	}
	if result.denyBody != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(result.denyBody))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"displayName":%q}`, result.displayName)
}

func (g *subscriptionGate) authorizations() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, len(g.auths))
	copy(out, g.auths)
	return out
}

func assertCallerResult(t *testing.T, dr backend.DataResponse, want, other callerResult) {
	t.Helper()
	if want.denyBody != "" {
		require.Error(t, dr.Error)
		require.Contains(t, dr.Error.Error(), want.denyBody)
		if other.displayName != "" {
			require.NotContains(t, dr.Error.Error(), other.displayName)
		}
		if other.denyBody != "" {
			require.NotContains(t, dr.Error.Error(), other.denyBody)
		}
		return
	}
	require.NoError(t, dr.Error)
	require.Equal(t, want.displayName, legendName(t, dr))
	if other.denyBody != "" {
		require.NotContains(t, legendName(t, dr), other.denyBody)
	}
}

func legendName(t *testing.T, dr backend.DataResponse) string {
	t.Helper()
	require.NotEmpty(t, dr.Frames)
	require.GreaterOrEqual(t, len(dr.Frames[0].Fields), 2)
	require.NotNil(t, dr.Frames[0].Fields[1].Config)
	return dr.Frames[0].Fields[1].Config.DisplayName
}

func newCurrentUserClient(t *testing.T, tokenURL string, grant tokenGrant) *http.Client {
	t.Helper()
	settings := &azsettings.AzureSettings{
		UserIdentityEnabled: true,
		UserIdentityTokenEndpoint: &azsettings.TokenEndpointSettings{
			TokenUrl:             tokenURL,
			ClientAuthentication: "client_secret_post",
			ClientId:             placeholderClientID,
			ClientSecret:         placeholderSecret,
			UsernameAssertion:    grant == tokenGrantUsername,
		},
	}
	authOpts := azhttpclient.NewAuthOptions(settings)
	authOpts.AllowUserIdentity()
	authOpts.AddRateLimitSession(true)
	authOpts.Scopes([]string{armScope})

	var clientOpts httpclient.Options
	azhttpclient.AddAzureAuthentication(&clientOpts, authOpts, &azcredentials.AadCurrentUserCredentials{})
	client, err := httpclient.NewProvider().New(clientOpts)
	require.NoError(t, err)
	return client
}

func userQueryContext(tokenURL, login string, grant tokenGrant) context.Context {
	cfg := map[string]string{
		azsettings.UserIdentityEnabled:                    "true",
		azsettings.UserIdentityTokenURL:                   tokenURL,
		azsettings.UserIdentityClientAuthentication:       "client_secret_post",
		azsettings.UserIdentityClientID:                   placeholderClientID,
		azsettings.UserIdentityClientSecret:               placeholderSecret,
		azsettings.UserIdentityFallbackCredentialsEnabled: "false",
	}
	if grant == tokenGrantUsername {
		cfg[azsettings.UserIdentityAssertion] = "username"
	}
	ctx := config.WithGrafanaConfig(context.Background(), config.NewGrafanaCfg(cfg))
	headers := map[string]string{}
	if grant == tokenGrantOnBehalfOf {
		headers["X-ID-Token"] = "placeholder-id-token-" + login
	}
	return azusercontext.WithUserFromQueryReq(ctx, &backend.QueryDataRequest{
		PluginContext: backend.PluginContext{User: &backend.User{Login: login}},
		Headers:       headers,
	})
}

func loginFromTokenRequest(r *http.Request, grant tokenGrant) (string, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return "", err
	}
	form, err := parseForm(string(body))
	if err != nil {
		return "", err
	}
	switch grant {
	case tokenGrantUsername:
		if form["grant_type"] != "username" {
			return "", fmt.Errorf("expected username grant, got %q", form["grant_type"])
		}
		if form["username"] == "" {
			return "", fmt.Errorf("username grant missing username")
		}
		return form["username"], nil
	case tokenGrantOnBehalfOf:
		if form["grant_type"] != "urn:ietf:params:oauth:grant-type:jwt-bearer" || form["requested_token_use"] != "on_behalf_of" {
			return "", fmt.Errorf("expected on-behalf-of grant, got grant_type %q requested_token_use %q", form["grant_type"], form["requested_token_use"])
		}
		login, ok := strings.CutPrefix(form["assertion"], "placeholder-id-token-")
		if !ok || login == "" {
			return "", fmt.Errorf("on-behalf-of assertion was not issued for a test user")
		}
		return login, nil
	default:
		return "", fmt.Errorf("unknown token grant %d", grant)
	}
}

func parseForm(body string) (map[string]string, error) {
	values, err := httpRequestValues(body)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(values))
	for key, vals := range values {
		if len(vals) > 0 {
			out[key] = vals[0]
		}
	}
	return out, nil
}

func writeToken(w http.ResponseWriter, login string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "placeholder-access-token-" + login,
		"expires_in":   3600,
	})
}

func bearerFor(login string) string {
	return "Bearer placeholder-access-token-" + login
}

func loginFor(t *testing.T, who string) string {
	t.Helper()
	name := strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
	return name + "-" + who
}

func metricsQuery(subscription string, batch bool) backend.DataQuery {
	alias := "{{subscription}}"
	namespace := "Microsoft.Compute/virtualMachines"
	metric := "Percentage CPU"
	aggregation := "Average"
	grain := "PT1M"
	region := "eastus"
	group := "rg"
	name := "vm1"
	model := dataquery.AzureMonitorQuery{
		Subscription: &subscription,
		AzureMonitor: &dataquery.AzureMetricQuery{
			MetricNamespace: &namespace,
			MetricName:      &metric,
			Aggregation:     &aggregation,
			TimeGrain:       &grain,
			Region:          &region,
			Alias:           &alias,
		},
	}
	if batch {
		model.AzureMonitor.Resources = []dataquery.AzureMonitorResource{{
			Subscription:  &subscription,
			ResourceGroup: &group,
			ResourceName:  &name,
			Region:        &region,
		}}
	} else {
		model.AzureMonitor.ResourceGroup = &group
		model.AzureMonitor.ResourceName = &name
	}
	raw, err := json.Marshal(model)
	if err != nil {
		panic(err)
	}
	return backend.DataQuery{
		RefID:     "A",
		QueryType: "Azure Monitor",
		JSON:      raw,
		TimeRange: backend.TimeRange{
			From: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
			To:   time.Date(2024, 1, 1, 1, 0, 0, 0, time.UTC),
		},
	}
}

func writeARMBatch(w http.ResponseWriter, r *http.Request, content []byte) {
	var body struct {
		Requests []struct {
			Name string `json:"name"`
		} `json:"requests"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	type sub struct {
		Name           string          `json:"name"`
		HTTPStatusCode int             `json:"httpStatusCode"`
		Content        json.RawMessage `json:"content"`
	}
	out := struct {
		Responses []sub `json:"responses"`
	}{}
	for _, req := range body.Requests {
		out.Responses = append(out.Responses, sub{Name: req.Name, HTTPStatusCode: 200, Content: content})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func loadARMMetricsBody(t *testing.T) []byte {
	t.Helper()
	payload := loadTestFile(t, "azuremonitor/1-azure-monitor-response-avg.json")
	body, err := json.Marshal(payload)
	require.NoError(t, err)
	return body
}

func httpRequestValues(body string) (map[string][]string, error) {
	req, err := http.NewRequest(http.MethodPost, "http://token.example.invalid", strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		return nil, err
	}
	return req.Form, nil
}

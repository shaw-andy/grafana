package loganalytics

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-azure-sdk-go/v2/azcredentials"
	"github.com/grafana/grafana-azure-sdk-go/v2/azhttpclient"
	"github.com/grafana/grafana-azure-sdk-go/v2/azsettings"
	"github.com/grafana/grafana-azure-sdk-go/v2/aztokenprovider"
	"github.com/grafana/grafana-azure-sdk-go/v2/azusercontext"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana-plugin-sdk-go/backend/log"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/kinds/dataquery"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
)

// placeholderAzureAccessToken stands in for the Azure AD access token the
// datasource client would attach. It is not a real credential.
const placeholderAzureAccessToken = "placeholder-azure-access-token"

// placeholderClientSecret stands in for the datasource client secret. The test
// token provider does not send it.
const placeholderClientSecret = "placeholder-client-secret"

type placeholderTokenProvider struct{}

func (placeholderTokenProvider) GetAccessToken(context.Context, []string) (string, error) {
	return placeholderAzureAccessToken, nil
}

// TestAzureTraceCorrelationRejectsResourceHostOverride fails while a traces
// query can steer the Application Insights correlation request, including the
// datasource access token, to a host taken from the resource id.
func TestAzureTraceCorrelationRejectsResourceHostOverride(t *testing.T) {
	cloud, err := (&azsettings.AzureSettings{}).GetCloud(azsettings.AzurePublic)
	if err != nil {
		t.Fatalf("public cloud settings: %v", err)
	}
	armURL := cloud.Properties["resourceManager"]

	cases := []struct {
		name     string
		resource func(host string) string
	}{
		{
			name: "resource begins with at-sign",
			resource: func(host string) string {
				return "@" + host + "/x"
			},
		},
		{
			name: "resource carries userinfo",
			resource: func(host string) string {
				return "user:placeholder@" + host + "/x"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var requests int
			var tokenAttached bool

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests++
				if r.Header.Get("Authorization") == "Bearer "+placeholderAzureAccessToken {
					tokenAttached = true
				}
				mu.Unlock()
				http.NotFound(w, r)
			}))
			srv.EnableHTTP2 = false
			srv.StartTLS()
			t.Cleanup(srv.Close)

			host := srv.Listener.Addr().String()
			client := azureMonitorClient(t, armURL, srv.Certificate())

			dsInfo := types.DatasourceInfo{
				Credentials: &azcredentials.AzureClientSecretCredentials{
					AzureCloud:   azsettings.AzurePublic,
					TenantId:     "placeholder-tenant",
					ClientId:     "placeholder-client",
					ClientSecret: placeholderClientSecret,
				},
				Services: map[string]types.DatasourceService{
					"Azure Monitor": {
						URL:        armURL,
						HTTPClient: client,
						Logger:     log.NewNullLogger(),
					},
				},
			}

			operationID := "operation-1"
			body, err := json.Marshal(map[string]any{
				"queryType": string(dataquery.AzureQueryTypeAzureTraces),
				"azureTraces": map[string]any{
					"resources":    []string{tc.resource(host)},
					"operationId":  operationID,
					"resultFormat": string(dataquery.ResultFormatTable),
					"traceTypes":   []string{"trace"},
				},
			})
			if err != nil {
				t.Fatalf("marshal query: %v", err)
			}

			ctx := azusercontext.WithUserFromQueryReq(context.Background(), &backend.QueryDataRequest{
				PluginContext: backend.PluginContext{
					User: &backend.User{Login: "viewer"},
				},
			})

			ds := &AzureLogAnalyticsDatasource{Logger: log.NewNullLogger()}
			resp, err := ds.ExecuteTimeSeriesQuery(ctx, []backend.DataQuery{{
				RefID:     "A",
				QueryType: string(dataquery.AzureQueryTypeAzureTraces),
				TimeRange: backend.TimeRange{From: time.Now().Add(-time.Hour), To: time.Now()},
				JSON:      body,
			}}, dsInfo, &http.Client{Timeout: time.Second}, "https://api.loganalytics.io", false)
			if err != nil {
				t.Fatalf("query returned a top-level error: %v", err)
			}

			mu.Lock()
			gotRequests := requests
			gotToken := tokenAttached
			mu.Unlock()

			if gotRequests != 0 || gotToken {
				t.Fatalf("correlation request reached the resource host with the datasource access token attached=%v requests=%d", gotToken, gotRequests)
			}

			queryResp, ok := resp.Responses["A"]
			if !ok || queryResp.Error == nil {
				t.Fatal("expected the traces query to be rejected")
			}
		})
	}
}

func azureMonitorClient(t *testing.T, armURL string, cert *x509.Certificate) *http.Client {
	t.Helper()

	settings := &backend.DataSourceInstanceSettings{}
	clientOpts, err := settings.HTTPClientOptions(context.Background())
	if err != nil {
		t.Fatalf("http client options: %v", err)
	}

	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	clientOpts.TLS = &httpclient.TLSOptions{CACertificate: string(pemCert)}
	clientOpts.ConfigureTransport = func(_ httpclient.Options, transport *http.Transport) {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		transport.Proxy = nil
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, splitErr := net.SplitHostPort(addr)
			if splitErr != nil || host != "127.0.0.1" {
				return nil, fmt.Errorf("refusing dial to %s", addr)
			}
			return dialer.DialContext(ctx, network, addr)
		}
	}

	for header, value := range map[string]string{"x-ms-app": "Grafana"} {
		clientOpts.Header.Add(header, value)
	}

	azureSettings := &azsettings.AzureSettings{}
	authOpts := azhttpclient.NewAuthOptions(azureSettings)
	authOpts.AllowUserIdentity()
	authOpts.AddRateLimitSession(true)
	authOpts.Scopes([]string{armURL + "/.default"})
	authOpts.AddTokenProvider(azcredentials.AzureAuthClientSecret, func(*azsettings.AzureSettings, azcredentials.AzureCredentials) (aztokenprovider.AzureTokenProvider, error) {
		return placeholderTokenProvider{}, nil
	})
	azhttpclient.AddAzureAuthentication(&clientOpts, authOpts, &azcredentials.AzureClientSecretCredentials{
		AzureCloud:   azsettings.AzurePublic,
		TenantId:     "placeholder-tenant",
		ClientId:     "placeholder-client",
		ClientSecret: placeholderClientSecret,
	})

	provider := httpclient.NewProvider(httpclient.ProviderOptions{Timeout: &httpclient.DefaultTimeoutOptions})
	client, err := provider.New(clientOpts)
	if err != nil {
		t.Fatalf("azure monitor client: %v", err)
	}
	return client
}

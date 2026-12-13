package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	sdkresource "github.com/grafana/grafana-app-sdk/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

func TestGetQuota(t *testing.T) {
	t.Run("will return error when resource param is missing", func(t *testing.T) {
		clientMock := newMockQuotasClient(t)
		handler := NewQuotasHandler(&QuotasAppConfig{
			ResourceClient: clientMock,
		})
		url, err := url.Parse("http://localhost:3000/apis/quotas.grafana.app/v0alpha1/namespaces/stacks-1/usage?group=dashboard.grafana.app")
		require.NoError(t, err)
		req := &app.CustomRouteRequest{
			URL:    url,
			Method: "GET",
		}
		recorder := &httptest.ResponseRecorder{}
		err = handler.GetQuota(context.Background(), recorder, req)
		require.Error(t, err)
	})

	t.Run("will return error when group param is missing", func(t *testing.T) {
		clientMock := newMockQuotasClient(t)
		handler := NewQuotasHandler(&QuotasAppConfig{
			ResourceClient: clientMock,
		})
		url, err := url.Parse("http://localhost:3000/apis/quotas.grafana.app/v0alpha1/namespaces/stacks-1/usage?resource=dashboards")
		require.NoError(t, err)
		req := &app.CustomRouteRequest{
			URL:    url,
			Method: "GET",
		}
		recorder := &httptest.ResponseRecorder{}
		err = handler.GetQuota(context.Background(), recorder, req)
		require.Error(t, err)
	})

	t.Run("will return quotas response when params are valid", func(t *testing.T) {
		clientMock := newMockQuotasClient(t)
		clientMock.On("GetQuotaUsage", mock.Anything, mock.Anything, mock.Anything).Return(&resourcepb.QuotaUsageResponse{
			Error: nil,
			Usage: 1,
			Limit: 2,
		}, nil)
		access := &recordingAccessClient{allowed: true}
		handler := NewQuotasHandler(&QuotasAppConfig{
			ResourceClient: clientMock,
			AccessClient:   access,
		})
		recorder := &httptest.ResponseRecorder{}
		err := handler.GetQuota(withCaller(), recorder, usageRequest(t, "dashboard.grafana.app", "dashboards"))
		require.NoError(t, err)

		require.Equal(t, 200, recorder.Code)
		require.Equal(t, []authlib.CheckRequest{{
			Verb:      "list",
			Group:     "dashboard.grafana.app",
			Resource:  "dashboards",
			Namespace: "stacks-1",
		}}, access.requests)
	})

	t.Run("refuses kinds the caller cannot list without asking storage", func(t *testing.T) {
		kinds := [][2]string{
			{"secret.grafana.app", "securevalues"},
			{"advisor.grafana.app", "checks"},
			{"provisioning.grafana.app", "repositories"},
			{"dashboard.grafana.app", "dashboards"},
		}
		for _, kind := range kinds {
			clientMock := newMockQuotasClient(t)
			handler := NewQuotasHandler(&QuotasAppConfig{
				ResourceClient: clientMock,
				AccessClient:   &recordingAccessClient{allowed: false},
			})
			err := handler.GetQuota(withCaller(), &httptest.ResponseRecorder{}, usageRequest(t, kind[0], kind[1]))
			require.True(t, apierrors.IsForbidden(err), "%s/%s: %v", kind[0], kind[1], err)
			clientMock.AssertNotCalled(t, "GetQuotaUsage", mock.Anything, mock.Anything, mock.Anything)
		}
	})

	t.Run("refuses when the access check fails", func(t *testing.T) {
		clientMock := newMockQuotasClient(t)
		handler := NewQuotasHandler(&QuotasAppConfig{
			ResourceClient: clientMock,
			AccessClient:   &recordingAccessClient{err: context.DeadlineExceeded},
		})
		err := handler.GetQuota(withCaller(), &httptest.ResponseRecorder{}, usageRequest(t, "secret.grafana.app", "securevalues"))
		require.True(t, apierrors.IsForbidden(err), "%v", err)
	})

	t.Run("refuses when no access client is configured", func(t *testing.T) {
		clientMock := newMockQuotasClient(t)
		handler := NewQuotasHandler(&QuotasAppConfig{ResourceClient: clientMock})
		err := handler.GetQuota(withCaller(), &httptest.ResponseRecorder{}, usageRequest(t, "dashboard.grafana.app", "dashboards"))
		require.True(t, apierrors.IsForbidden(err), "%v", err)
	})

	t.Run("refuses requests without an identity", func(t *testing.T) {
		clientMock := newMockQuotasClient(t)
		handler := NewQuotasHandler(&QuotasAppConfig{
			ResourceClient: clientMock,
			AccessClient:   &recordingAccessClient{allowed: true},
		})
		err := handler.GetQuota(context.Background(), &httptest.ResponseRecorder{}, usageRequest(t, "dashboard.grafana.app", "dashboards"))
		require.True(t, apierrors.IsUnauthorized(err), "%v", err)
	})

	t.Run("refuses empty group or resource", func(t *testing.T) {
		clientMock := newMockQuotasClient(t)
		handler := NewQuotasHandler(&QuotasAppConfig{
			ResourceClient: clientMock,
			AccessClient:   &recordingAccessClient{allowed: true},
		})
		err := handler.GetQuota(withCaller(), &httptest.ResponseRecorder{}, usageRequest(t, "", "dashboards"))
		require.True(t, apierrors.IsBadRequest(err), "%v", err)
	})

	t.Run("returns the storage error instead of a zero usage", func(t *testing.T) {
		clientMock := newMockQuotasClient(t)
		clientMock.On("GetQuotaUsage", mock.Anything, mock.Anything, mock.Anything).Return(&resourcepb.QuotaUsageResponse{
			Error: &resourcepb.ErrorResult{Code: http.StatusForbidden, Message: "not allowed"},
		}, nil)
		handler := NewQuotasHandler(&QuotasAppConfig{
			ResourceClient: clientMock,
			AccessClient:   &recordingAccessClient{allowed: true},
		})
		recorder := httptest.NewRecorder()
		err := handler.GetQuota(withCaller(), recorder, usageRequest(t, "dashboard.grafana.app", "dashboards"))
		require.True(t, apierrors.IsForbidden(err), "%v", err)
		require.Empty(t, recorder.Body.Bytes())
	})
}

func usageRequest(t *testing.T, group, res string) *app.CustomRouteRequest {
	t.Helper()
	query := url.Values{"group": {group}, "resource": {res}}
	u, err := url.Parse("http://localhost:3000/apis/quotas.grafana.app/v0alpha1/namespaces/stacks-1/usage?" + query.Encode())
	require.NoError(t, err)
	return &app.CustomRouteRequest{
		URL:    u,
		Method: "GET",
		ResourceIdentifier: sdkresource.FullIdentifier{
			Namespace: "stacks-1",
			Group:     "quotas.grafana.app",
			Version:   "v0alpha1",
		},
	}
}

// testCaller only carries the identity through the context; the access
// client under test never reads it.
type testCaller struct {
	authlib.AuthInfo
}

func withCaller() context.Context {
	return authlib.WithAuthInfo(context.Background(), testCaller{})
}

type recordingAccessClient struct {
	authlib.AccessClient
	allowed  bool
	err      error
	requests []authlib.CheckRequest
}

func (c *recordingAccessClient) Check(_ context.Context, _ authlib.AuthInfo, req authlib.CheckRequest, _ string) (authlib.CheckResponse, error) {
	c.requests = append(c.requests, req)
	return authlib.CheckResponse{Allowed: c.allowed}, c.err
}

type mockQuotasClient struct {
	mock.Mock
}

func newMockQuotasClient(t *testing.T) *mockQuotasClient {
	m := &mockQuotasClient{}
	m.Test(t)
	t.Cleanup(func() { m.AssertExpectations(t) })
	return m
}

func (m *mockQuotasClient) GetQuotaUsage(ctx context.Context, in *resourcepb.QuotaUsageRequest, opts ...grpc.CallOption) (*resourcepb.QuotaUsageResponse, error) {
	args := m.Called(ctx, in, opts)
	return args.Get(0).(*resourcepb.QuotaUsageResponse), args.Error(1)
}

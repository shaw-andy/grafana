package correlations

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	fakedatasources "github.com/grafana/grafana/pkg/services/datasources/fakes"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

const lockedExternalURL = "https://locked.example/hook"

// TestIntegrationHTTPCreateWithClientProvisionedFlagStaysEditable is the spec for
// the create endpoints: a caller who can already write a datasource must not be
// able to persist provisioned=true. The flag is what makes update and delete
// return the provisioning read-only error for every later caller.
func TestIntegrationHTTPCreateWithClientProvisionedFlagStaysEditable(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	const orgID int64 = 1

	sqlStore := db.NewTestStore(t)
	datasourceStore := datasourceservice.CreateStore(sqlStore, log.NewNopLogger())
	addDatasource := func(uid string) *datasources.DataSource {
		t.Helper()
		datasource, err := datasourceStore.AddDataSource(ctx, &datasources.AddDataSourceCommand{
			OrgID: orgID,
			Name:  uid,
			UID:   uid,
			Type:  "loki",
		})
		require.NoError(t, err)
		return datasource
	}

	source := addDatasource("source")
	target := addDatasource("target")
	service := &CorrelationsService{
		SQLStore:     sqlStore,
		QuotaService: quotatest.New(false, nil),
		DataSourceService: &fakedatasources.FakeDataSourceService{
			DataSources: []*datasources.DataSource{source, target},
		},
	}

	writer := &user.SignedInUser{UserID: 20, OrgID: orgID, OrgRole: identity.RoleEditor, Login: "editor"}
	admin := &user.SignedInUser{UserID: 1, OrgID: orgID, OrgRole: identity.RoleAdmin, Login: "admin"}

	sibling := postCorrelation(t, service, writer, source.UID, []byte(`{
		"type": "query",
		"targetUID": "target",
		"label": "sibling",
		"config": {"field": "traceID", "target": {"query": "sibling"}}
	}`))
	require.False(t, sibling.Provisioned)

	locked := postCorrelation(t, service, writer, source.UID, []byte(`{
		"type": "external",
		"label": "locked",
		"provisioned": true,
		"config": {"field": "message", "target": {"url": "`+lockedExternalURL+`"}}
	}`))

	stored := readCorrelation(t, service, orgID, source.UID, locked.UID)
	t.Run("client provisioned flag is not stored", func(t *testing.T) {
		require.Equal(t, lockedExternalURL, stored.Config.Target["url"])
		require.False(t, stored.Provisioned, "POST body provisioned=true was written onto the correlation row")
	})

	t.Run("organization admin can update the correlation", func(t *testing.T) {
		resp := service.updateHandler(correlationRequest(t, http.MethodPatch, admin, map[string]string{
			":uid":            source.UID,
			":correlationUID": locked.UID,
		}, []byte(`{"label": "renamed by admin"}`)))
		require.Equalf(t, http.StatusOK, resp.Status(), "body: %s", resp.Body())
	})

	queryLocked := postCorrelation(t, service, writer, source.UID, []byte(`{
		"type": "query",
		"targetUID": "target",
		"label": "query-locked",
		"provisioned": true,
		"config": {"field": "traceID", "target": {"query": "locked-query"}}
	}`))
	queryStored := readCorrelation(t, service, orgID, source.UID, queryLocked.UID)
	t.Run("query correlation also ignores the client provisioned flag", func(t *testing.T) {
		require.False(t, queryStored.Provisioned)
		require.NotNil(t, queryStored.TargetUID)
		require.Equal(t, target.UID, *queryStored.TargetUID)
	})

	t.Run("organization admin can delete the correlation without deleting the datasource", func(t *testing.T) {
		resp := service.deleteHandler(correlationRequest(t, http.MethodDelete, admin, map[string]string{
			":uid":            source.UID,
			":correlationUID": locked.UID,
		}, nil))
		require.Equalf(t, http.StatusOK, resp.Status(), "body: %s", resp.Body())

		_, err := service.GetCorrelation(ctx, GetCorrelationQuery{
			UID:       locked.UID,
			SourceUID: source.UID,
			OrgId:     orgID,
		})
		require.ErrorIs(t, err, ErrCorrelationNotFound)

		remaining, err := service.GetCorrelationsBySourceUID(ctx, GetCorrelationsBySourceUIDQuery{
			SourceUID: source.UID,
			OrgId:     orgID,
		})
		require.NoError(t, err)
		remainingUIDs := make([]string, 0, len(remaining))
		for _, correlation := range remaining {
			remainingUIDs = append(remainingUIDs, correlation.UID)
		}
		require.NotContains(t, remainingUIDs, locked.UID)
		require.Contains(t, remainingUIDs, sibling.UID)
		require.Contains(t, remainingUIDs, queryLocked.UID)

		var datasourcesLeft int64
		err = sqlStore.WithDbSession(ctx, func(session *db.Session) error {
			var countErr error
			datasourcesLeft, countErr = session.Table("data_source").Where("uid = ? AND org_id = ?", source.UID, orgID).Count()
			return countErr
		})
		require.NoError(t, err)
		require.Equal(t, int64(1), datasourcesLeft)
	})
}

// TestIntegrationProvisioningLoaderCanStillMarkCorrelationReadOnly keeps the
// intended path: the provisioning loader calls the store with Provisioned set,
// and the HTTP update and delete handlers keep rejecting that row.
func TestIntegrationProvisioningLoaderCanStillMarkCorrelationReadOnly(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	const orgID int64 = 1

	sqlStore := db.NewTestStore(t)
	datasourceStore := datasourceservice.CreateStore(sqlStore, log.NewNopLogger())
	source, err := datasourceStore.AddDataSource(ctx, &datasources.AddDataSourceCommand{
		OrgID: orgID,
		Name:  "provisioned-source",
		UID:   "provisioned-source",
		Type:  "loki",
	})
	require.NoError(t, err)

	service := &CorrelationsService{
		SQLStore:     sqlStore,
		QuotaService: quotatest.New(false, nil),
		DataSourceService: &fakedatasources.FakeDataSourceService{
			DataSources: []*datasources.DataSource{source},
		},
	}

	created, err := service.CreateCorrelation(ctx, CreateCorrelationCommand{
		SourceUID:   source.UID,
		OrgId:       orgID,
		Label:       "from provisioning",
		Type:        external,
		Provisioned: true,
		Config: CorrelationConfig{
			Field:  "message",
			Target: map[string]any{"url": "https://provisioned.example/hook"},
		},
	})
	require.NoError(t, err)
	require.True(t, created.Provisioned)

	admin := &user.SignedInUser{UserID: 1, OrgID: orgID, OrgRole: identity.RoleAdmin, Login: "admin"}
	updateResp := service.updateHandler(correlationRequest(t, http.MethodPatch, admin, map[string]string{
		":uid":            source.UID,
		":correlationUID": created.UID,
	}, []byte(`{"label": "admin edit"}`)))
	require.Equalf(t, http.StatusForbidden, updateResp.Status(), "body: %s", updateResp.Body())
	require.Contains(t, string(updateResp.Body()), "Correlation can only be edited via provisioning")

	deleteResp := service.deleteHandler(correlationRequest(t, http.MethodDelete, admin, map[string]string{
		":uid":            source.UID,
		":correlationUID": created.UID,
	}, nil))
	require.Equalf(t, http.StatusForbidden, deleteResp.Status(), "body: %s", deleteResp.Body())
	require.Contains(t, string(deleteResp.Body()), "Correlation can only be edited via provisioning")

	stored := readCorrelation(t, service, orgID, source.UID, created.UID)
	require.True(t, stored.Provisioned)
	require.Equal(t, "from provisioning", stored.Label)
	require.Equal(t, "https://provisioned.example/hook", stored.Config.Target["url"])
}

// TestK8sHTTPCreateWithClientProvisionedFlagIsNotManaged covers the same create
// bug on CorrelationsK8sService. The handler is registered when kubernetes
// correlations are enabled. Update and delete on that service do not consult
// the flag themselves; this test only requires the HTTP create to stop marking
// the stored object as managed.
func TestK8sHTTPCreateWithClientProvisionedFlagIsNotManaged(t *testing.T) {
	const orgID int64 = 1
	source := &datasources.DataSource{UID: "source", OrgID: orgID, Type: "loki", Name: "source"}
	recorder := &recordingK8sHandler{}
	service := &CorrelationsK8sService{
		DataSourceService: &fakedatasources.FakeDataSourceService{
			DataSources: []*datasources.DataSource{source},
		},
		k8sClient: recorder,
	}
	writer := &user.SignedInUser{UserID: 20, OrgID: orgID, OrgRole: identity.RoleEditor, Login: "editor"}

	resp := service.createHandler(correlationRequest(t, http.MethodPost, writer, map[string]string{
		":uid": source.UID,
	}, []byte(`{
		"type": "external",
		"label": "locked",
		"provisioned": true,
		"config": {"field": "message", "target": {"url": "`+lockedExternalURL+`"}}
	}`)))
	require.Equalf(t, http.StatusOK, resp.Status(), "body: %s", resp.Body())

	var body CreateCorrelationResponseBody
	require.NoError(t, json.Unmarshal(resp.Body(), &body))
	require.Equal(t, lockedExternalURL, body.Result.Config.Target["url"])

	t.Run("response is not provisioned", func(t *testing.T) {
		require.False(t, body.Result.Provisioned)
	})
	t.Run("stored object is not managed", func(t *testing.T) {
		require.NotNil(t, recorder.created)
		require.NotContains(t, recorder.created.GetAnnotations(), utils.AnnoKeyManagerKind)
		require.Equal(t, "loki.source.false", recorder.created.GetLabels()["correlations.grafana.app/sourceDSProv-ref"])
	})
}

func postCorrelation(t *testing.T, service *CorrelationsService, usr *user.SignedInUser, sourceUID string, body []byte) Correlation {
	t.Helper()
	resp := service.createHandler(correlationRequest(t, http.MethodPost, usr, map[string]string{
		":uid": sourceUID,
	}, body))
	require.Equalf(t, http.StatusOK, resp.Status(), "body: %s", resp.Body())

	var created CreateCorrelationResponseBody
	require.NoError(t, json.Unmarshal(resp.Body(), &created))
	return created.Result
}

func readCorrelation(t *testing.T, service *CorrelationsService, orgID int64, sourceUID, uid string) Correlation {
	t.Helper()
	stored, err := service.GetCorrelation(context.Background(), GetCorrelationQuery{
		UID:       uid,
		SourceUID: sourceUID,
		OrgId:     orgID,
	})
	require.NoError(t, err)
	return stored
}

func correlationRequest(t *testing.T, method string, usr *user.SignedInUser, params map[string]string, body []byte) *contextmodel.ReqContext {
	t.Helper()
	req := httptest.NewRequest(method, "/api/datasources/uid/"+params[":uid"]+"/correlations", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = web.SetURLParams(req, params)
	return &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: usr,
		IsSignedIn:   true,
		Logger:       log.NewNopLogger(),
	}
}

// recordingK8sHandler records the object the create handler hands to the
// apiserver client and echoes it back. The other methods are unused by create.
type recordingK8sHandler struct {
	created *unstructured.Unstructured
}

func (r *recordingK8sHandler) GetNamespace(orgID int64) string { return "" }

func (r *recordingK8sHandler) Get(ctx context.Context, name string, orgID int64, options v1.GetOptions, subresource ...string) (*unstructured.Unstructured, error) {
	return nil, nil
}

func (r *recordingK8sHandler) Create(ctx context.Context, obj *unstructured.Unstructured, orgID int64, opts v1.CreateOptions) (*unstructured.Unstructured, error) {
	copied := obj.DeepCopy()
	r.created = copied
	return copied, nil
}

func (r *recordingK8sHandler) Update(ctx context.Context, obj *unstructured.Unstructured, orgID int64, opts v1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, nil
}

func (r *recordingK8sHandler) Patch(ctx context.Context, name string, pt types.PatchType, data []byte, orgID int64, opts v1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, nil
}

func (r *recordingK8sHandler) Delete(ctx context.Context, name string, orgID int64, options v1.DeleteOptions) error {
	return nil
}

func (r *recordingK8sHandler) DeleteCollection(ctx context.Context, orgID int64, listOptions v1.ListOptions) error {
	return nil
}

func (r *recordingK8sHandler) List(ctx context.Context, orgID int64, options v1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, nil
}

func (r *recordingK8sHandler) Search(ctx context.Context, orgID int64, in *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return nil, nil
}

func (r *recordingK8sHandler) GetStats(ctx context.Context, orgID int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, nil
}

func (r *recordingK8sHandler) GetUsersFromMeta(ctx context.Context, usersMeta []string) (map[string]*user.User, error) {
	return nil, nil
}

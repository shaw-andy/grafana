package correlations

import (
	"context"
	"math"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metainternalversionscheme "k8s.io/apimachinery/pkg/apis/meta/internalversion/scheme"
	metainternalversionvalidation "k8s.io/apimachinery/pkg/apis/meta/internalversion/validation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	claims "github.com/grafana/authlib/types"
	correlationsV0 "github.com/grafana/grafana/apps/correlations/pkg/apis/correlation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/correlations"
	"github.com/grafana/grafana/pkg/services/datasources"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/util"
)

// correlationPageCap is the maximum page the correlations HTTP handler accepts.
// The Kubernetes list must use the same cap, including when the caller omits a
// limit or repeats one through a continue token.
const correlationPageCap int64 = 1000

// maxQueriedRows is correlationPageCap plus the extra row the list reads to
// decide whether another page exists. A query above this loads an oversized page.
const maxQueriedRows = correlationPageCap + 1

const (
	savedQueryMarker    = "rate(http_requests_total[5m])"
	otherOrgQueryMarker = "org-two-only-query"
	sourceLabelKey      = "correlations.grafana.app/sourceDS-ref"
)

func TestCorrelationListPageSizeIsCapped(t *testing.T) {
	env := newCorrelationListEnv(t, 1001)

	t.Run("viewer list with explicit limit above the HTTP cap is rejected before the query", func(t *testing.T) {
		decision := env.authorizeList(t)
		require.Equal(t, authorizer.DecisionAllow, decision)

		env.recorder.limits = nil
		opts := listOptionsFromQuery(t, "limit=100000")
		obj, err := env.storage.List(env.ctx, opts)
		require.Error(t, err)
		env.recorder.assertWithinCap(t)
		assertNoOversizedPage(t, obj)
	})

	t.Run("omitted limit does not load the uncapped default page", func(t *testing.T) {
		env.recorder.limits = nil
		opts := listOptionsFromQuery(t, "")
		require.Zero(t, opts.Limit)

		obj, err := env.storage.List(env.ctx, opts)
		require.NoError(t, err)
		env.recorder.assertWithinCap(t)
		items := savedQueries(t, obj)
		require.NotEmpty(t, items)
		require.LessOrEqual(t, int64(len(items)), correlationPageCap)
		require.NotContains(t, items, otherOrgQueryMarker)
		require.Contains(t, items, savedQueryMarker)
	})

	t.Run("negative limit is treated as an omitted limit", func(t *testing.T) {
		env.recorder.limits = nil
		obj, err := env.storage.List(env.ctx, &internalversion.ListOptions{Limit: -1})
		require.NoError(t, err)
		env.recorder.assertWithinCap(t)
		items := savedQueries(t, obj)
		require.NotEmpty(t, items)
		require.LessOrEqual(t, int64(len(items)), correlationPageCap)
	})

	t.Run("continue token cannot raise the page size", func(t *testing.T) {
		env.recorder.limits = nil
		token := encodeContinueToken(0, 5000)
		opts := listOptionsFromQuery(t, "limit=5000&continue="+url.QueryEscape(token))
		require.Equal(t, int64(5000), opts.Limit)
		require.Equal(t, token, opts.Continue)

		obj, err := env.storage.List(env.ctx, opts)
		require.Error(t, err)
		env.recorder.assertWithinCap(t)
		assertNoOversizedPage(t, obj)
	})

	t.Run("label selector does not bypass the page cap", func(t *testing.T) {
		env.recorder.limits = nil
		requirement, err := labels.NewRequirement(sourceLabelKey, selection.Equals, []string{"prometheus.src"})
		require.NoError(t, err)
		opts := listOptionsFromQuery(t, "limit=5000")
		opts.LabelSelector = labels.NewSelector().Add(*requirement)

		obj, err := env.storage.List(env.ctx, opts)
		require.Error(t, err)
		env.recorder.assertWithinCap(t)
		assertNoOversizedPage(t, obj)
	})

	t.Run("limit at the HTTP cap returns one page of saved queries", func(t *testing.T) {
		env.recorder.limits = nil
		opts := listOptionsFromQuery(t, "limit=1000")
		obj, err := env.storage.List(env.ctx, opts)
		require.NoError(t, err)
		env.recorder.assertWithinCap(t)
		require.NotEmpty(t, env.recorder.limits)
		items := savedQueries(t, obj)
		require.NotEmpty(t, items)
		require.LessOrEqual(t, int64(len(items)), correlationPageCap)
		require.Contains(t, items, savedQueryMarker)
		require.NotContains(t, items, otherOrgQueryMarker)
	})

	t.Run("maximum int64 limit is rejected before the query", func(t *testing.T) {
		env.recorder.limits = nil
		obj, err := env.storage.List(env.ctx, &internalversion.ListOptions{Limit: math.MaxInt64})
		require.Error(t, err)
		env.recorder.assertWithinCap(t)
		assertNoOversizedPage(t, obj)
	})
}

// listOptionsFromQuery decodes a list query the way the apiserver list route does:
// url values become internal ListOptions, then the same defaulting and validation run.
// That validation does not cap Limit.
func listOptionsFromQuery(t *testing.T, rawQuery string) *internalversion.ListOptions {
	t.Helper()
	values, err := url.ParseQuery(rawQuery)
	require.NoError(t, err)

	opts := &internalversion.ListOptions{}
	require.NoError(t, metainternalversionscheme.ParameterCodec.DecodeParameters(values, metav1.SchemeGroupVersion, opts))
	internalversion.SetListOptionsDefaults(opts, true)
	require.Empty(t, metainternalversionvalidation.ValidateListOptions(opts, true))
	return opts
}

type correlationListEnv struct {
	ctx      context.Context
	storage  *legacyStorage
	recorder *recordingCorrelations
	authz    authorizer.Authorizer
	viewer   identity.Requester
	ns       string
}

func newCorrelationListEnv(t *testing.T, rows int) *correlationListEnv {
	t.Helper()
	ctx := context.Background()
	sqlStore := db.NewTestStore(t)
	datasourceStore := datasourceservice.CreateStore(sqlStore, log.NewNopLogger())

	const orgID int64 = 1
	const otherOrgID int64 = 2
	ns := claims.OrgNamespaceFormatter(orgID)

	addDatasource := func(org int64, uid, name, dsType string) {
		t.Helper()
		_, err := datasourceStore.AddDataSource(ctx, &datasources.AddDataSourceCommand{
			OrgID: org,
			Name:  name,
			UID:   uid,
			Type:  dsType,
		})
		require.NoError(t, err)
	}
	addDatasource(orgID, "src", "src", "prometheus")
	addDatasource(orgID, "dst", "dst", "prometheus")
	addDatasource(otherOrgID, "src", "src-other", "prometheus")
	addDatasource(otherOrgID, "dst", "dst-other", "prometheus")

	target := "dst"
	err := sqlStore.WithTransactionalDbSession(ctx, func(sess *db.Session) error {
		for i := 0; i < rows; i++ {
			row := correlations.Correlation{
				UID:       util.GenerateShortUID(),
				OrgID:     orgID,
				SourceUID: "src",
				TargetUID: &target,
				Label:     "saved-query",
				Type:      correlations.CorrelationType("query"),
				Config: correlations.CorrelationConfig{
					Field:  "message",
					Target: map[string]any{"expr": savedQueryMarker},
				},
			}
			if _, err := sess.Omit("source_type", "target_type").Insert(&row); err != nil {
				return err
			}
		}
		otherTarget := "dst"
		other := correlations.Correlation{
			UID:       util.GenerateShortUID(),
			OrgID:     otherOrgID,
			SourceUID: "src",
			TargetUID: &otherTarget,
			Label:     "other-org",
			Type:      correlations.CorrelationType("query"),
			Config: correlations.CorrelationConfig{
				Field:  "message",
				Target: map[string]any{"expr": otherOrgQueryMarker},
			},
		}
		_, err := sess.Omit("source_type", "target_type").Insert(&other)
		return err
	})
	require.NoError(t, err)

	viewer := &authn.Identity{
		ID:        "user:1",
		UID:       "viewer",
		Type:      claims.TypeUser,
		OrgID:     orgID,
		Namespace: ns,
		OrgRoles:  map[int64]org.RoleType{orgID: org.RoleViewer},
	}
	listCtx := identity.WithRequester(context.Background(), viewer)
	listCtx = k8srequest.WithNamespace(listCtx, ns)

	svc := correlations.CorrelationsService{SQLStore: sqlStore}
	recorder := &recordingCorrelations{Service: svc}
	storage := &legacyStorage{service: recorder}

	authz := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	authz.Register(schema.GroupVersion{Group: correlationsV0.APIGroup, Version: correlationsV0.APIVersion}, (&AppInstaller{}).GetAuthorizer())

	return &correlationListEnv{
		ctx:      listCtx,
		storage:  storage,
		recorder: recorder,
		authz:    authz,
		viewer:   viewer,
		ns:       ns,
	}
}

func (e *correlationListEnv) authorizeList(t *testing.T) authorizer.Decision {
	t.Helper()
	decision, _, err := e.authz.Authorize(e.ctx, authorizer.AttributesRecord{
		User:            &user.DefaultInfo{Name: e.viewer.GetUID()},
		Verb:            "list",
		Namespace:       e.ns,
		APIGroup:        correlationsV0.APIGroup,
		APIVersion:      correlationsV0.APIVersion,
		Resource:        "correlations",
		ResourceRequest: true,
	})
	require.NoError(t, err)
	// The list that follows uses the namespace this decision was made for.
	require.Equal(t, e.ns, k8srequest.NamespaceValue(e.ctx))
	return decision
}

type recordingCorrelations struct {
	correlations.Service
	limits []int64
}

func (r *recordingCorrelations) GetCorrelations(ctx context.Context, cmd correlations.GetCorrelationsQuery) (correlations.GetCorrelationsResponseBody, error) {
	r.limits = append(r.limits, cmd.Limit)
	return r.Service.GetCorrelations(ctx, cmd)
}

func (r *recordingCorrelations) assertWithinCap(t *testing.T) {
	t.Helper()
	for _, limit := range r.limits {
		require.GreaterOrEqual(t, limit, int64(1), "list queried a non-positive page size")
		require.LessOrEqual(t, limit, maxQueriedRows, "list queried more rows than the HTTP page cap")
	}
}

func savedQueries(t *testing.T, obj runtime.Object) []string {
	t.Helper()
	if obj == nil {
		return nil
	}
	list, ok := obj.(*correlationsV0.CorrelationList)
	require.True(t, ok)
	out := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		expr, _ := item.Spec.Config.Target["expr"].(string)
		out = append(out, expr)
	}
	return out
}

func assertNoOversizedPage(t *testing.T, obj runtime.Object) {
	t.Helper()
	items := savedQueries(t, obj)
	require.LessOrEqual(t, int64(len(items)), correlationPageCap)
}

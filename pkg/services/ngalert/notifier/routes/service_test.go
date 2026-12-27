package routes

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/errutil"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	ac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	acfakes "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol/fakes"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/testsuite"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

const importedConfigYaml = `
route:
  receiver: imported-receiver
receivers:
  - name: imported-receiver
    webhook_configs:
      - url: "http://localhost/"
`

type nopTransactionManager struct{}

func (n *nopTransactionManager) InTransaction(_ context.Context, work func(ctx context.Context) error) error {
	return work(context.Background())
}

func createServiceSut(
	configStore *legacy_storage.AlertmanagerConfigStoreFake,
	provStore *fakes.FakeProvisioningStore,
	features featuremgmt.FeatureToggles,
	routeAccess routeAccessControl,
) *Service {
	return &Service{
		configStore:     configStore,
		provenanceStore: provStore,
		xact:            &nopTransactionManager{},
		log:             log.NewNopLogger(),
		settings: setting.UnifiedAlertingSettings{
			DefaultConfiguration: setting.GetAlertmanagerDefaultConfiguration(),
		},
		provenanceStatusTransitionValidator: func(_ context.Context, from, to models.Provenance) error {
			return nil
		},
		FeatureToggles: features,
		tracer:         tracing.InitializeTracerForTest(),
		routeAccess:    routeAccess,
	}
}

func configRevisionWithImportedRoute() *legacy_storage.ConfigRevision {
	return &legacy_storage.ConfigRevision{
		Config: &v1.AMConfigV1{
			AlertmanagerConfig: v1.PostableApiAlertingConfig{
				Config: v1.Config{
					Route: &v1.Route{Receiver: "grafana-default"},
				},
			},
			Receivers: v1.ReceiversFromSlice([]*v1.PostableApiReceiver{
				{Name: "grafana-default"},
			}),
			ExtraConfigs: []v1.ExtraConfiguration{
				{
					Identifier:         "imported",
					AlertmanagerConfig: importedConfigYaml,
				},
			},
		},
		ConcurrencyToken: "test-token",
	}
}

func configRevisionWithManagedRoutes() *legacy_storage.ConfigRevision {
	return &legacy_storage.ConfigRevision{
		Config: &v1.AMConfigV1{
			AlertmanagerConfig: v1.PostableApiAlertingConfig{
				Config: v1.Config{
					Route: &v1.Route{Receiver: "grafana-default"},
				},
			},
			Receivers: v1.ReceiversFromSlice([]*v1.PostableApiReceiver{
				{Name: "grafana-default"},
				{Name: "empty"},
			}),
			ManagedRoutes: map[string]*v1.Route{
				"route-a": {Receiver: "grafana-default"},
				"route-b": {Receiver: "grafana-default"},
			},
		},
		ConcurrencyToken: "test-token",
	}
}

func TestGetManagedRoute(t *testing.T) {
	orgID := int64(1)

	user := &user.SignedInUser{OrgID: 1, Permissions: map[int64]map[string][]string{
		1: {
			accesscontrol.ActionAlertingManagedRoutesRead: []string{models.ScopeRoutesProvider.GetResourceAllScope()},
		},
	}}

	t.Run("imported route preserves provenance and does not query provenance store", func(t *testing.T) {
		rev := configRevisionWithImportedRoute()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures(featuremgmt.FlagAlertingImportAlertmanagerAPI)

		sut := createServiceSut(configStore, provStore, features, &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{})

		route, err := sut.GetManagedRoute(context.Background(), orgID, "imported", user)
		require.NoError(t, err)

		assert.Equal(t, models.ProvenanceConvertedPrometheus, route.Provenance)
		assert.Equal(t, models.ResourceOriginImported, route.Origin)

		// Provenance store should NOT have been called for imported routes.
		for _, call := range provStore.Calls {
			assert.NotEqual(t, "GetProvenance", call.MethodName,
				"provenance store should not be queried for imported routes")
		}
	})

	t.Run("grafana route uses provenance from store", func(t *testing.T) {
		rev := configRevisionWithImportedRoute()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		provStore.GetProvenanceFunc = func(_ context.Context, _ models.Provisionable, _ int64) (models.Provenance, error) {
			return models.ProvenanceAPI, nil
		}
		features := featuremgmt.WithFeatures(featuremgmt.FlagAlertingImportAlertmanagerAPI)

		sut := createServiceSut(configStore, provStore, features, &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{})

		route, err := sut.GetManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeName, user)
		require.NoError(t, err)

		assert.Equal(t, models.ProvenanceAPI, route.Provenance)
		assert.Equal(t, models.ResourceOriginGrafana, route.Origin)

		require.Len(t, provStore.Calls, 1)
		assert.Equal(t, "GetProvenance", provStore.Calls[0].MethodName)
	})

	t.Run("propagates provenance store error for grafana route", func(t *testing.T) {
		rev := configRevisionWithImportedRoute()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		expectedErr := errors.New("provenance store failure")
		provStore := fakes.NewFakeProvisioningStore()
		provStore.GetProvenanceFunc = func(_ context.Context, _ models.Provisionable, _ int64) (models.Provenance, error) {
			return models.ProvenanceNone, expectedErr
		}
		features := featuremgmt.WithFeatures(featuremgmt.FlagAlertingImportAlertmanagerAPI)

		sut := createServiceSut(configStore, provStore, features, &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{})

		_, err := sut.GetManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeName, user)
		require.ErrorIs(t, err, expectedErr)
	})

	t.Run("imported route provenance is consistent between get and list", func(t *testing.T) {
		rev := configRevisionWithImportedRoute()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures(featuremgmt.FlagAlertingImportAlertmanagerAPI)

		sut := createServiceSut(configStore, provStore, features, &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{})

		singleRoute, err := sut.GetManagedRoute(context.Background(), orgID, "imported", user)
		require.NoError(t, err)

		allRoutes, err := sut.GetManagedRoutes(context.Background(), orgID, user)
		require.NoError(t, err)

		var listRoute *v1.ManagedRoute
		for _, r := range allRoutes {
			if r.GetUID() == "imported" {
				listRoute = r
				break
			}
		}
		require.NotNil(t, listRoute, "imported route should be present in list")
		assert.Equal(t, singleRoute.Provenance, listRoute.Provenance,
			"provenance should be the same in single-get and list views")
		assert.Equal(t, models.ProvenanceConvertedPrometheus, singleRoute.Provenance)
	})

	t.Run("returns not found for unknown route", func(t *testing.T) {
		rev := configRevisionWithImportedRoute()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures(featuremgmt.FlagAlertingImportAlertmanagerAPI)

		sut := createServiceSut(configStore, provStore, features, &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{})

		_, err := sut.GetManagedRoute(context.Background(), orgID, "does-not-exist", user)
		require.ErrorIs(t, err, models.ErrRouteNotFound)
	})

	t.Run("returns authorization error when access is denied", func(t *testing.T) {
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		sut := createServiceSut(configStore, provStore, features, acfakes.NewDenyAllRouteAccessService[*v1.ManagedRoute]())

		_, err := sut.GetManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeName, user)
		require.ErrorIs(t, err, ac.ErrAuthorizationBase)
	})
}

func TestGetManagedRoutes(t *testing.T) {
	orgID := int64(1)
	usr := &user.SignedInUser{OrgID: 1}

	t.Run("returns authorization error when access is denied", func(t *testing.T) {
		rev := configRevisionWithImportedRoute()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		sut := createServiceSut(configStore, provStore, features, acfakes.NewDenyAllRouteAccessService[*v1.ManagedRoute]())

		_, err := sut.GetManagedRoutes(context.Background(), orgID, usr)
		require.ErrorIs(t, err, ac.ErrAuthorizationBase)
	})

	t.Run("filters out routes the user does not have access to", func(t *testing.T) {
		rev := configRevisionWithManagedRoutes()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		allowedNames := map[string]struct{}{
			models.DefaultRoutingTreeName: {},
			"route-a":                     {},
		}
		sut := createServiceSut(configStore, provStore, features, &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{
			FilterReadFunc: func(_ context.Context, _ identity.Requester, routes ...*v1.ManagedRoute) ([]*v1.ManagedRoute, error) {
				var filtered []*v1.ManagedRoute
				for _, r := range routes {
					if _, ok := allowedNames[r.GetUID()]; ok {
						filtered = append(filtered, r)
					}
				}
				return filtered, nil
			},
		})

		routes, err := sut.GetManagedRoutes(context.Background(), orgID, usr)
		require.NoError(t, err)

		names := make([]string, 0, len(routes))
		for _, r := range routes {
			names = append(names, r.GetUID())
		}
		assert.ElementsMatch(t, []string{models.DefaultRoutingTreeName, "route-a"}, names)
	})

	t.Run("returns empty list when user has no access to any route", func(t *testing.T) {
		rev := configRevisionWithManagedRoutes()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		sut := createServiceSut(configStore, provStore, features, &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{
			FilterReadFunc: func(_ context.Context, _ identity.Requester, _ ...*v1.ManagedRoute) ([]*v1.ManagedRoute, error) {
				return nil, nil // no routes allowed
			},
		})

		routes, err := sut.GetManagedRoutes(context.Background(), orgID, usr)
		require.NoError(t, err)
		assert.Empty(t, routes)
	})

	t.Run("returns all routes when user has access to everything", func(t *testing.T) {
		rev := configRevisionWithManagedRoutes()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		sut := createServiceSut(configStore, provStore, features, &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{})

		routes, err := sut.GetManagedRoutes(context.Background(), orgID, usr)
		require.NoError(t, err)
		// user-defined + route-a + route-b
		assert.Len(t, routes, 3)
	})
}

func TestCreateManagedRoute(t *testing.T) {
	orgID := int64(1)
	user := &user.SignedInUser{OrgID: 1}

	t.Run("returns authorization error when access is denied", func(t *testing.T) {
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		sut := createServiceSut(configStore, provStore, features, acfakes.NewDenyAllRouteAccessService[*v1.ManagedRoute]())

		_, err := sut.CreateManagedRoute(context.Background(), orgID, "new-route", v1.Route{Receiver: "grafana-default"}, models.ProvenanceNone, user)
		require.ErrorIs(t, err, ac.ErrAuthorizationBase)
	})
	t.Run("sets default permissions when create", func(t *testing.T) {
		rev := configRevisionWithImportedRoute()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		authz := &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{
			SetDefaultPermissionsFunc: func(_ context.Context, u identity.Requester, r *v1.ManagedRoute) error {
				assert.Equal(t, user, u)
				assert.Equal(t, "new-route", r.GetUID())
				return nil
			},
		}
		sut := createServiceSut(configStore, provStore, features, authz)

		_, err := sut.CreateManagedRoute(context.Background(), orgID, "new-route", v1.Route{Receiver: "grafana-default"}, models.ProvenanceNone, user)
		require.NoError(t, err)
		assert.Equal(t, []string{"AuthorizeCreate", "AuthorizeReadReceivers", "SetDefaultPermissions"}, authz.Calls.Methods())
	})
}

func TestUpdateManagedRoute(t *testing.T) {
	orgID := int64(1)
	user := &user.SignedInUser{OrgID: 1}

	t.Run("returns authorization error when access is denied", func(t *testing.T) {
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		sut := createServiceSut(configStore, provStore, features, acfakes.NewDenyAllRouteAccessService[*v1.ManagedRoute]())

		_, err := sut.UpdateManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeName, v1.Route{Receiver: "grafana-default"}, models.ProvenanceNone, "v1", user)
		require.ErrorIs(t, err, ac.ErrAuthorizationBase)
	})
}

func TestDeleteManagedRoute(t *testing.T) {
	orgID := int64(1)
	user := &user.SignedInUser{OrgID: 1}

	t.Run("returns authorization error when access is denied", func(t *testing.T) {
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		sut := createServiceSut(configStore, provStore, features, acfakes.NewDenyAllRouteAccessService[*v1.ManagedRoute]())

		err := sut.DeleteManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeName, models.ProvenanceNone, "v1", user)
		require.ErrorIs(t, err, ac.ErrAuthorizationBase)
	})

	t.Run("deletes all permissions when delete", func(t *testing.T) {
		rev := configRevisionWithManagedRoutes()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		authz := &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{
			DeleteAllPermissionsFunc: func(_ context.Context, o int64, r *v1.ManagedRoute) error {
				assert.Equal(t, orgID, o)
				assert.Equal(t, "route-a", r.GetUID())
				return nil
			},
		}
		sut := createServiceSut(configStore, provStore, features, authz)

		err := sut.DeleteManagedRoute(context.Background(), orgID, "route-a", models.ProvenanceNone, "", user)
		require.NoError(t, err)
		assert.Equal(t, []string{"AuthorizeDeleteByUID", "DeleteAllPermissions"}, authz.Calls.Methods())
	})

	t.Run("does not delete permissions when reset the default route", func(t *testing.T) {
		rev := configRevisionWithManagedRoutes()
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		provStore := fakes.NewFakeProvisioningStore()
		features := featuremgmt.WithFeatures()
		authz := &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{}
		sut := createServiceSut(configStore, provStore, features, authz)

		err := sut.DeleteManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeName, models.ProvenanceNone, "", user)
		require.NoError(t, err)
		assert.Equal(t, []string{"AuthorizeDeleteByUID"}, authz.Calls.Methods())
	})
}

// TestManagedRouteCRUD_DefaultTreeAlias verifies the CRUD methods accept the legacy/canonical alias
// (models.DefaultRoutingTreeNameAlias, "default") as a reference to the default (root) routing tree,
// behaving exactly as they do for the emitted name (models.DefaultRoutingTreeName, "user-defined").
func TestManagedRouteCRUD_DefaultTreeAlias(t *testing.T) {
	orgID := int64(1)
	user := &user.SignedInUser{OrgID: 1}

	newSut := func(rev *legacy_storage.ConfigRevision, features featuremgmt.FeatureToggles, authz routeAccessControl) *Service {
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		return createServiceSut(configStore, fakes.NewFakeProvisioningStore(), features, authz)
	}

	t.Run("Get via alias resolves to the default route", func(t *testing.T) {
		rev := configRevisionWithManagedRoutes()
		sut := newSut(rev, featuremgmt.WithFeatures(), &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{})

		route, err := sut.GetManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeNameAlias, user)
		require.NoError(t, err)
		// The route resolves to the root route...
		assert.Equal(t, rev.Config.AlertmanagerConfig.Route.Receiver, route.Receiver)
		// ...and its identity canonicalizes to the default tree, so RBAC scopes are stable across names.
		assert.Equal(t, models.DefaultRoutingTreeName, route.GetUID())
	})

	t.Run("Update via alias updates the root route, not a managed route", func(t *testing.T) {
		rev := configRevisionWithManagedRoutes()
		sut := newSut(rev, featuremgmt.WithFeatures(), &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{})

		// Fetch the current version so the optimistic concurrency check passes.
		current, err := sut.GetManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeNameAlias, user)
		require.NoError(t, err)

		updated, err := sut.UpdateManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeNameAlias, v1.Route{Receiver: "empty"}, models.ProvenanceNone, current.Version, user)
		require.NoError(t, err)
		assert.Equal(t, models.DefaultRoutingTreeName, updated.GetUID())
		// The root route was modified in place; no managed route was created under the alias.
		assert.Equal(t, "empty", rev.Config.AlertmanagerConfig.Route.Receiver)
		assert.NotContains(t, rev.Config.ManagedRoutes, models.DefaultRoutingTreeNameAlias)
	})

	t.Run("Delete via alias resets the default route and does not delete permissions", func(t *testing.T) {
		rev := configRevisionWithManagedRoutes()
		authz := &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{}
		sut := newSut(rev, featuremgmt.WithFeatures(), authz)

		err := sut.DeleteManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeNameAlias, models.ProvenanceNone, "", user)
		require.NoError(t, err)
		// Same as deleting by the emitted name: it resets (not deletes) and keeps the route's permissions.
		assert.Equal(t, []string{"AuthorizeDeleteByUID"}, authz.Calls.Methods())
	})

	t.Run("Create with the alias is rejected as a reserved name", func(t *testing.T) {
		rev := configRevisionWithManagedRoutes()
		sut := newSut(rev, featuremgmt.WithFeatures(), &acfakes.FakeRouteAccessService[*v1.ManagedRoute]{})

		_, err := sut.CreateManagedRoute(context.Background(), orgID, models.DefaultRoutingTreeNameAlias, v1.Route{Receiver: "grafana-default"}, models.ProvenanceNone, user)
		require.ErrorIs(t, err, models.ErrRouteExists)
		assert.NotContains(t, rev.Config.ManagedRoutes, models.DefaultRoutingTreeNameAlias)
	})
}

func TestManagedRouteCRUD_ContactPointAccess(t *testing.T) {
	orgID := int64(1)
	ctx := context.Background()
	routeAccess := ac.NewRouteAccess[*v1.ManagedRoute](acimpl.ProvideAccessControlTest(), fakes.NewFakeRoutePermissionsService(), false)

	userWithReceiverRead := func(scopes ...string) identity.Requester {
		return &user.SignedInUser{OrgID: orgID, Permissions: map[int64]map[string][]string{orgID: {
			accesscontrol.ActionAlertingManagedRoutesCreate: nil,
			accesscontrol.ActionAlertingManagedRoutesRead:   {models.ScopeRoutesAll},
			accesscontrol.ActionAlertingManagedRoutesWrite:  {models.ScopeRoutesAll},
			accesscontrol.ActionAlertingReceiversRead:       scopes,
		}}}
	}
	limitedUser := userWithReceiverRead(models.ScopeReceiversProvider.GetResourceScopeUID(models.NameToUid("allowed")))

	newSut := func() (*Service, *legacy_storage.ConfigRevision) {
		rev := &legacy_storage.ConfigRevision{
			Config: &v1.AMConfigV1{
				AlertmanagerConfig: v1.PostableApiAlertingConfig{
					Config: v1.Config{Route: &v1.Route{Receiver: "grafana-default"}},
				},
				Receivers: v1.ReceiversFromSlice([]*v1.PostableApiReceiver{
					{Name: "grafana-default"},
					{Name: "allowed"},
					{Name: "restricted"},
				}),
				ManagedRoutes: map[string]*v1.Route{
					"existing":   {Receiver: "allowed"},
					"restricted": {Receiver: "restricted"},
				},
			},
			ConcurrencyToken: "test-token",
		}
		configStore := &legacy_storage.AlertmanagerConfigStoreFake{
			GetFn: func(_ context.Context, _ int64) (*legacy_storage.ConfigRevision, error) {
				return rev, nil
			},
		}
		return createServiceSut(configStore, fakes.NewFakeProvisioningStore(), featuremgmt.WithFeatures(), routeAccess), rev
	}

	requireForbiddenWithoutName := func(t *testing.T, err error, name string) {
		t.Helper()
		var grafanaErr errutil.Error
		require.ErrorAs(t, err, &grafanaErr)
		require.Equal(t, errutil.StatusForbidden, grafanaErr.Reason.Status())
		public, err := json.Marshal(grafanaErr.Public())
		require.NoError(t, err)
		require.NotContains(t, string(public), name)
		require.NotContains(t, grafanaErr.Error(), name)
	}

	nested := func(root, child string) v1.Route {
		return v1.Route{Receiver: root, Routes: []*v1.Route{{Routes: []*v1.Route{{Receiver: child}}}}}
	}

	for _, tc := range []struct {
		desc     string
		route    v1.Route
		receiver string
	}{
		{desc: "root receiver", route: v1.Route{Receiver: "restricted"}, receiver: "restricted"},
		{desc: "nested receiver", route: nested("allowed", "restricted"), receiver: "restricted"},
		{desc: "unknown receiver", route: v1.Route{Receiver: "missing"}, receiver: "missing"},
	} {
		t.Run("create is forbidden with unreadable "+tc.desc, func(t *testing.T) {
			sut, rev := newSut()

			_, err := sut.CreateManagedRoute(ctx, orgID, "new-route", tc.route, models.ProvenanceNone, limitedUser)
			requireForbiddenWithoutName(t, err, tc.receiver)
			assert.NotContains(t, rev.Config.ManagedRoutes, "new-route")
		})

		t.Run("update is forbidden with unreadable "+tc.desc, func(t *testing.T) {
			sut, rev := newSut()
			current, err := sut.GetManagedRoute(ctx, orgID, "existing", limitedUser)
			require.NoError(t, err)

			_, err = sut.UpdateManagedRoute(ctx, orgID, "existing", tc.route, models.ProvenanceNone, current.Version, limitedUser)
			requireForbiddenWithoutName(t, err, tc.receiver)
			assert.Equal(t, &v1.Route{Receiver: "allowed"}, rev.Config.ManagedRoutes["existing"])
		})
	}

	t.Run("update of the default tree is forbidden with unreadable receiver", func(t *testing.T) {
		sut, rev := newSut()
		current, err := sut.GetManagedRoute(ctx, orgID, models.DefaultRoutingTreeName, limitedUser)
		require.NoError(t, err)

		_, err = sut.UpdateManagedRoute(ctx, orgID, models.DefaultRoutingTreeName, v1.Route{Receiver: "restricted"}, models.ProvenanceNone, current.Version, limitedUser)
		requireForbiddenWithoutName(t, err, "restricted")
		assert.Equal(t, "grafana-default", rev.Config.AlertmanagerConfig.Route.Receiver)
	})

	t.Run("update can keep receivers already used by the route", func(t *testing.T) {
		sut, rev := newSut()
		current, err := sut.GetManagedRoute(ctx, orgID, "restricted", limitedUser)
		require.NoError(t, err)

		route := nested("restricted", "allowed")
		_, err = sut.UpdateManagedRoute(ctx, orgID, "restricted", route, models.ProvenanceNone, current.Version, limitedUser)
		require.NoError(t, err)
		assert.Equal(t, &route, rev.Config.ManagedRoutes["restricted"])
	})

	t.Run("create and update succeed with readable receivers", func(t *testing.T) {
		sut, rev := newSut()

		created, err := sut.CreateManagedRoute(ctx, orgID, "new-route", nested("allowed", "allowed"), models.ProvenanceNone, limitedUser)
		require.NoError(t, err)
		_, err = sut.UpdateManagedRoute(ctx, orgID, "new-route", v1.Route{Receiver: "allowed"}, models.ProvenanceNone, created.Version, limitedUser)
		require.NoError(t, err)
		assert.Equal(t, "allowed", rev.Config.ManagedRoutes["new-route"].Receiver)
	})

	t.Run("user that can read all receivers can use any of them", func(t *testing.T) {
		sut, rev := newSut()

		_, err := sut.CreateManagedRoute(ctx, orgID, "new-route", nested("allowed", "restricted"), models.ProvenanceNone, userWithReceiverRead(models.ScopeReceiversAll))
		require.NoError(t, err)
		assert.Contains(t, rev.Config.ManagedRoutes, "new-route")
	})

	t.Run("unknown receiver is a validation error for a user that can read all receivers", func(t *testing.T) {
		sut, _ := newSut()

		_, err := sut.CreateManagedRoute(ctx, orgID, "new-route", v1.Route{Receiver: "missing"}, models.ProvenanceNone, userWithReceiverRead(models.ScopeReceiversAll))
		require.ErrorIs(t, err, models.ErrRouteInvalidFormat)
	})
}

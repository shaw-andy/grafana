package annotation

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	authtypes "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apiserver/pkg/endpoints/request"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	dashboardv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
)

// Session users have no access-token claims. The authn post-auth hook copies the
// service delegated permissions onto them so the authz client proceeds to the
// user RBAC check instead of rejecting the call for a missing token.
func sessionUser(uid string) *authn.Identity {
	return &authn.Identity{
		ID:        "1",
		UID:       uid,
		Type:      authtypes.TypeUser,
		OrgID:     1,
		Namespace: "default",
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
}

func userRequestContext(user *authn.Identity) context.Context {
	ctx := identity.WithRequester(context.Background(), user)
	return request.WithNamespace(ctx, "default")
}

// inProcRBACClient is the same in-process authz client the API server uses:
// authlib BatchCheck forwards Folder to the RBAC service, which applies the
// dashboard annotation translation.
func inProcRBACClient(userUID string, permissions []accesscontrol.Permission, folders []store.Folder) authtypes.AccessClient {
	svc := rbac.NewTestService(userUID, permissions, folders)
	channel := &inprocgrpc.Channel{}
	authenticate := func(ctx context.Context) (context.Context, error) {
		info := authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{Namespace: "*"},
		})
		return authtypes.WithAuthInfo(ctx, info), nil
	}
	channel.WithServerUnaryInterceptor(grpcAuth.UnaryServerInterceptor(authenticate))
	authzv1.RegisterAuthzServiceServer(channel, svc)
	return authzlib.NewClient(channel, authzlib.WithTracerClientOption(testTracer))
}

// callerRBACClient sends each check to the RBAC client seeded with that caller's grants.
type callerRBACClient struct {
	byUID map[string]authtypes.AccessClient
}

func (c *callerRBACClient) client(id authtypes.AuthInfo) authtypes.AccessClient {
	return c.byUID[id.GetUID()]
}

func (c *callerRBACClient) Check(ctx context.Context, id authtypes.AuthInfo, req authtypes.CheckRequest, folder string) (authtypes.CheckResponse, error) {
	return c.client(id).Check(ctx, id, req, folder)
}

func (c *callerRBACClient) Compile(ctx context.Context, id authtypes.AuthInfo, req authtypes.ListRequest) (authtypes.ItemChecker, authtypes.Zookie, error) {
	return c.client(id).Compile(ctx, id, req)
}

func (c *callerRBACClient) BatchCheck(ctx context.Context, id authtypes.AuthInfo, req authtypes.BatchCheckRequest) (authtypes.BatchCheckResponse, error) {
	return c.client(id).BatchCheck(ctx, id, req)
}

func folderPermission(action, folderUID string) accesscontrol.Permission {
	return accesscontrol.Permission{
		Action:     action,
		Scope:      "folders:uid:" + folderUID,
		Kind:       "folders",
		Attribute:  "uid",
		Identifier: folderUID,
	}
}

func dashboardAnnotation(name, dashboardUID, text string) *annotationV0.Annotation {
	return &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: annotationV0.AnnotationSpec{
			Text:         text,
			Time:         time.Now().UnixMilli(),
			DashboardUID: &dashboardUID,
		},
	}
}

func textsOf(items []annotationV0.Annotation) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.Spec.Text)
	}
	return out
}

// TestUnresolvedDashboardAnnotationCreate checks that a user who may create
// annotations only on General-folder dashboards cannot store one for a dashboard
// UID that does not exist yet. The dashboard is added to a private folder only
// after Create returns, so a second lookup inside Create still sees the UID as
// missing. A viewer who can read that private folder must not receive the text.
func TestUnresolvedDashboardAnnotationCreate(t *testing.T) {
	const (
		ns            = "default"
		generalDash   = "general-dash"
		privateFolder = "private-folder"
		privateDash   = "private-dash"
		futureDash    = "not-imported-yet"
		plantedText   = "planted-on-future-dashboard"
		attackerUID   = "general-editor"
		viewerUID     = "private-viewer"
	)

	cases := []struct {
		name        string
		permissions []accesscontrol.Permission
	}{
		{
			name: "annotations create on general folder",
			permissions: []accesscontrol.Permission{
				folderPermission("annotations:create", accesscontrol.GeneralFolderUID),
				folderPermission("annotations:read", accesscontrol.GeneralFolderUID),
			},
		},
		{
			name: "dashboards edit action set on general folder",
			permissions: []accesscontrol.Permission{
				folderPermission("dashboards:edit", accesscontrol.GeneralFolderUID),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			folders := []store.Folder{{UID: privateFolder}}
			attacker := sessionUser(attackerUID)
			viewer := sessionUser(viewerUID)

			access := &callerRBACClient{byUID: map[string]authtypes.AccessClient{
				attacker.GetUID(): inProcRBACClient(attackerUID, tc.permissions, folders),
				viewer.GetUID(): inProcRBACClient(viewerUID, []accesscontrol.Permission{
					folderPermission("annotations:read", privateFolder),
				}, folders),
			}}

			// Cache on, matching the default folder cache. The future dashboard is
			// absent for the whole Create call.
			resolver, fakeDyn := newTestDashboardFolderResolver(true,
				newFakeDashboard(ns, generalDash, ""),
				newFakeDashboard(ns, privateDash, privateFolder),
			)
			store := NewMemoryStore()
			adapter := newTestAdapter(store, access, resolver)

			attackerCtx := userRequestContext(attacker)
			viewerCtx := userRequestContext(viewer)

			created, err := adapter.Create(attackerCtx, dashboardAnnotation("on-general", generalDash, "allowed-on-general"), nil, nil)
			require.NoError(t, err)
			require.NotNil(t, created)

			created, err = adapter.Create(attackerCtx, dashboardAnnotation("on-private", privateDash, "must-not-land-on-private"), nil, nil)
			require.Error(t, err)
			require.Nil(t, created)
			stored, err := store.List(attackerCtx, ns, ListOptions{DashboardUID: privateDash, Limit: 50})
			require.NoError(t, err)
			require.NotContains(t, textsOf(stored.Items), "must-not-land-on-private")

			created, err = adapter.Create(attackerCtx, dashboardAnnotation("on-future", futureDash, plantedText), nil, nil)
			require.Error(t, err, "creating an annotation for a dashboard UID that does not exist must be denied")
			require.Nil(t, created)

			stored, err = store.List(attackerCtx, ns, ListOptions{DashboardUID: futureDash, Limit: 50})
			require.NoError(t, err)
			require.NotContains(t, textsOf(stored.Items), plantedText, "the annotation must not be stored when authorization fails")

			gvr := dashboardv1.DashboardResourceInfo.GroupVersionResource()
			_, err = fakeDyn.Resource(gvr).Namespace(ns).Create(context.Background(), newFakeDashboard(ns, futureDash, privateFolder), metav1.CreateOptions{})
			require.NoError(t, err)

			listed, err := adapter.List(viewerCtx, &internalversion.ListOptions{
				FieldSelector: fields.OneTermEqualSelector("spec.dashboardUID", futureDash),
			})
			require.NoError(t, err)
			list := listed.(*annotationV0.AnnotationList)
			require.NotContains(t, textsOf(list.Items), plantedText)

			handler := newSearchHandler(store, testTracer, access, resolver, ProvideMetrics(nil), adapter.logger)
			searchURL := &url.URL{RawQuery: url.Values{"dashboardUID": []string{futureDash}}.Encode()}
			writer := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
			err = handler(viewerCtx, writer, &app.CustomRouteRequest{
				ResourceIdentifier: resource.FullIdentifier{Namespace: ns},
				URL:                searchURL,
			})
			require.NoError(t, err)
			var searched annotationV0.AnnotationList
			require.NoError(t, json.Unmarshal(writer.body.Bytes(), &searched))
			require.NotContains(t, textsOf(searched.Items), plantedText, "a viewer of the later private dashboard must not see the planted annotation")
		})
	}
}

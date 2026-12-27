package accesscontrol

import (
	"context"

	"github.com/grafana/grafana/pkg/apimachinery/errutil"
	"github.com/grafana/grafana/pkg/infra/db"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/setting"
)

var (
	ErrReadForbidden = errutil.NewBase(
		errutil.StatusForbidden,
		"annotations.accesscontrol.read",
		errutil.WithPublicMessage("User missing permissions"),
	)
	ErrAccessControlInternal = errutil.NewBase(
		errutil.StatusInternal,
		"annotations.accesscontrol.internal",
		errutil.WithPublicMessage("Internal error while checking permissions"),
	)
)

type Authorizer interface {
	Authorize(ctx context.Context, query annotations.ItemQuery) (*AccessResources, error)
}

var _ Authorizer = (*AuthService)(nil)

const (
	defaultSearchDashboardsPageLimit = 1000
	// Every page costs a dashboard search plus an annotation query, so the
	// number of pages one request may scan is bounded regardless of how many
	// dashboards the caller can see.
	defaultSearchDashboardsMaxPages = 3
)

type AuthService struct {
	db                        db.DB
	features                  featuremgmt.FeatureToggles
	dashSvc                   dashboards.DashboardService
	searchDashboardsPageLimit int64
	searchDashboardsMaxPages  int64
	maxDepth                  int
}

func NewAuthService(db db.DB, features featuremgmt.FeatureToggles, dashSvc dashboards.DashboardService, cfg *setting.Cfg) *AuthService {
	section := cfg.Raw.Section("annotations")
	searchDashboardsPageLimit := section.Key("search_dashboards_page_limit").MustInt64(defaultSearchDashboardsPageLimit)
	if searchDashboardsPageLimit < 1 {
		searchDashboardsPageLimit = defaultSearchDashboardsPageLimit
	}
	searchDashboardsMaxPages := section.Key("search_dashboards_max_pages").MustInt64(defaultSearchDashboardsMaxPages)
	if searchDashboardsMaxPages < 1 {
		searchDashboardsMaxPages = defaultSearchDashboardsMaxPages
	}

	return &AuthService{
		db:                        db,
		features:                  features,
		dashSvc:                   dashSvc,
		searchDashboardsPageLimit: searchDashboardsPageLimit,
		searchDashboardsMaxPages:  searchDashboardsMaxPages,
		maxDepth:                  cfg.MaxNestedFolderDepth,
	}
}

// Authorize checks if the user has permission to read annotations, then returns a struct containing dashboards and scope types that the user has access to.
func (authz *AuthService) Authorize(ctx context.Context, query annotations.ItemQuery) (*AccessResources, error) {
	user := query.SignedInUser
	if user == nil || user.IsNil() {
		return nil, ErrReadForbidden.Errorf("missing user")
	}

	scopes, has := user.GetPermissions()[ac.ActionAnnotationsRead]
	if !has {
		return nil, ErrReadForbidden.Errorf("user does not have permission to read annotations")
	}
	scopeTypes := annotationScopeTypes(scopes)
	_, canAccessOrgAnnotations := scopeTypes[annotations.Organization.String()]
	if query.AnnotationID != 0 {
		annotationDashboardUID, err := authz.getAnnotationDashboard(ctx, query)
		if err != nil {
			return nil, ErrAccessControlInternal.Errorf("failed to fetch annotations: %w", err)
		}
		// An annotation without a dashboard can only be visible as an
		// organization annotation, so there are no dashboards to search.
		if annotationDashboardUID == "" {
			return &AccessResources{
				Dashboards:              map[string]int64{},
				CanAccessOrgAnnotations: canAccessOrgAnnotations,
			}, nil
		}
		query.DashboardUID = annotationDashboardUID
	}

	visibleDashboards, fullPage, err := authz.dashboardsWithVisibleAnnotations(ctx, query)
	if err != nil {
		return nil, ErrAccessControlInternal.Errorf("failed to fetch dashboards: %w", err)
	}

	return &AccessResources{
		Dashboards:              visibleDashboards,
		HasMoreDashboards:       fullPage && query.DashboardUID == "" && max(query.Page, 1) < authz.searchDashboardsMaxPages,
		CanAccessOrgAnnotations: canAccessOrgAnnotations,
	}, nil
}

func (authz *AuthService) getAnnotationDashboard(ctx context.Context, query annotations.ItemQuery) (string, error) {
	var items []annotations.Item
	params := make([]any, 0)
	err := authz.db.WithDbSession(ctx, func(sess *db.Session) error {
		sql := `
			SELECT
				a.id,
				a.org_id,
				a.dashboard_uid
			FROM annotation as a
			WHERE a.org_id = ? AND a.id = ?
			`
		params = append(params, query.OrgID, query.AnnotationID)

		return sess.SQL(sql, params...).Find(&items)
	})
	if err != nil {
		return "", err
	}
	if len(items) == 0 {
		return "", ErrAccessControlInternal.Errorf("annotation not found")
	}

	return items[0].DashboardUID, nil
}

// dashboardsWithVisibleAnnotations returns one page of dashboards and whether that page was full.
func (authz *AuthService) dashboardsWithVisibleAnnotations(ctx context.Context, query annotations.ItemQuery) (map[string]int64, bool, error) {
	var dashboardUIDs []string
	if query.DashboardUID != "" {
		dashboardUIDs = []string{query.DashboardUID}
	}

	dashs, err := authz.dashSvc.SearchDashboards(ctx, &dashboards.FindPersistedDashboardsQuery{
		DashboardUIDs: dashboardUIDs,
		OrgId:         query.SignedInUser.GetOrgID(),
		SignedInUser:  query.SignedInUser,
		Page:          query.Page,
		Type:          model.TypeAnnotation,
		Limit:         authz.searchDashboardsPageLimit,
	})
	if err != nil {
		return nil, false, err
	}

	visibleDashboards := make(map[string]int64)
	for _, d := range dashs {
		visibleDashboards[d.UID] = d.ID
	}

	return visibleDashboards, int64(len(dashs)) >= authz.searchDashboardsPageLimit, nil
}

func annotationScopeTypes(scopes []string) map[any]struct{} {
	allScopeTypes := map[any]struct{}{
		annotations.Dashboard.String():    {},
		annotations.Organization.String(): {},
	}

	types, hasWildcardScope := ac.ParseScopes(ac.ScopeAnnotationsProvider.GetResourceScopeType(""), scopes)
	if hasWildcardScope {
		types = allScopeTypes
	}

	return types
}

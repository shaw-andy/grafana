package dashboard

import (
	"context"
	"encoding/json"

	"go.opentelemetry.io/otel/attribute"

	"github.com/grafana/grafana/apps/dashboard/pkg/migration/schemaversion"
	"github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/libraryelements"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
)

type datasourceIndexProvider struct {
	datasourceService datasources.DataSourceService
}

// Index builds a datasource index directly from the datasource service query.
// This is more efficient than GetDataSourceInfo + NewDatasourceIndex as it avoids
// creating an intermediate slice and iterates over the datasources only once.
func (d *datasourceIndexProvider) Index(ctx context.Context) *schemaversion.DatasourceIndex {
	ctx, span := tracing.Start(ctx, "dashboard.datasource_index.build")
	defer span.End()

	// Extract namespace info from context to get OrgID
	nsInfo, err := request.NamespaceInfoFrom(ctx, true)
	if err != nil {
		span.SetAttributes(attribute.String("error", "namespace_info_not_available"))
		// If namespace info is not available, return empty index
		return &schemaversion.DatasourceIndex{
			ByName: make(map[string]*schemaversion.DataSourceInfo),
			ByUID:  make(map[string]*schemaversion.DataSourceInfo),
		}
	}

	span.SetAttributes(attribute.Int64("org_id", nsInfo.OrgID))

	// Use GetDataSources with OrgID query
	query := datasources.GetDataSourcesQuery{
		OrgID: nsInfo.OrgID,
	}
	dataSources, err := d.datasourceService.GetDataSources(ctx, &query)

	if err != nil {
		span.SetAttributes(attribute.String("error", err.Error()))
		span.RecordError(err)
		return &schemaversion.DatasourceIndex{
			ByName: make(map[string]*schemaversion.DataSourceInfo),
			ByUID:  make(map[string]*schemaversion.DataSourceInfo),
		}
	}

	span.SetAttributes(attribute.Int("datasources.count", len(dataSources)))

	// Build index directly without intermediate slice allocation
	// Single iteration over datasources populates all maps
	index := &schemaversion.DatasourceIndex{
		ByName: make(map[string]*schemaversion.DataSourceInfo, len(dataSources)),
		ByUID:  make(map[string]*schemaversion.DataSourceInfo, len(dataSources)),
	}

	for _, ds := range dataSources {
		dsInfo := &schemaversion.DataSourceInfo{
			Name:       ds.Name,
			UID:        ds.UID,
			ID:         ds.ID,
			Type:       ds.Type,
			Default:    ds.IsDefault,
			APIVersion: ds.APIVersion,
		}

		// Index by name if present
		if ds.Name != "" {
			index.ByName[ds.Name] = dsInfo
		}

		// Index by UID if present
		if ds.UID != "" {
			index.ByUID[ds.UID] = dsInfo
		}

		// Track default datasource
		if ds.IsDefault {
			index.DefaultDS = dsInfo
		}
	}

	return index
}

type libraryElementIndexProvider struct {
	libraryElementService libraryelements.Service
}

// GetLibraryElementInfo reads a single library element by UID. The returned model only
// contains the repeat options that dashboard conversion needs, so cached entries stay small.
func (l *libraryElementIndexProvider) GetLibraryElementInfo(ctx context.Context, uid string) *schemaversion.LibraryElementInfo {
	ctx, span := tracing.Start(ctx, "dashboard.library_element_index.get")
	defer span.End()

	if l.libraryElementService == nil {
		span.SetAttributes(attribute.String("error", "service_nil"))
		return nil
	}

	if uid == "" {
		return nil
	}

	nsInfo, err := request.NamespaceInfoFrom(ctx, true)
	if err != nil {
		span.SetAttributes(attribute.String("error", "namespace_info_not_available"))
		span.RecordError(err)
		return nil
	}

	span.SetAttributes(
		attribute.Int64("org_id", nsInfo.OrgID),
		attribute.String("library_element.uid", uid),
	)

	// Conversion has no access to the reader's identity, so read as the service, limited to
	// viewing library panels and their folders rather than as an organization administrator.
	ctx, user := identity.WithServiceIdentity(ctx, nsInfo.OrgID, func(r *identity.StaticRequester) {
		r.OrgRole = identity.RoleViewer
		r.IsGrafanaAdmin = false
		r.Permissions = map[int64]map[string][]string{
			nsInfo.OrgID: {
				folder.ActionFoldersRead:                {folder.ScopeFoldersAll},
				libraryelements.ActionLibraryPanelsRead: {folder.ScopeFoldersAll, libraryelements.ScopeLibraryPanelsAll},
			},
		}
	})

	elem, err := l.libraryElementService.GetElement(ctx, user, model.GetLibraryElementCommand{
		UID:        uid,
		FolderName: dashboards.RootFolderName,
	})
	if err != nil {
		span.SetAttributes(attribute.String("error", err.Error()))
		span.RecordError(err)
		return nil
	}

	return &schemaversion.LibraryElementInfo{
		UID:         elem.UID,
		Name:        elem.Name,
		Kind:        elem.Kind,
		Type:        elem.Type,
		Description: elem.Description,
		FolderUID:   elem.FolderUID,
		Model:       v0alpha1.Unstructured{Object: repeatOptionsFromModel(elem.Model)},
	}
}

func repeatOptionsFromModel(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var opts struct {
		Repeat          any `json:"repeat"`
		RepeatDirection any `json:"repeatDirection"`
		MaxPerRow       any `json:"maxPerRow"`
	}
	if err := json.Unmarshal(raw, &opts); err != nil {
		return nil
	}
	out := make(map[string]any, 3)
	if opts.Repeat != nil {
		out["repeat"] = opts.Repeat
	}
	if opts.RepeatDirection != nil {
		out["repeatDirection"] = opts.RepeatDirection
	}
	if opts.MaxPerRow != nil {
		out["maxPerRow"] = opts.MaxPerRow
	}
	return out
}

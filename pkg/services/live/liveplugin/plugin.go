package liveplugin

import (
	"context"
	"fmt"

	"github.com/centrifugal/centrifuge"

	"github.com/grafana/grafana-plugin-sdk-go/backend"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/live/orgchannel"
	"github.com/grafana/grafana/pkg/services/live/pipeline"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
)

type ChannelLocalPublisher struct {
	node     *centrifuge.Node
	pipeline *pipeline.Pipeline
}

func NewChannelLocalPublisher(node *centrifuge.Node, pipeline *pipeline.Pipeline) *ChannelLocalPublisher {
	return &ChannelLocalPublisher{node: node, pipeline: pipeline}
}

func (p *ChannelLocalPublisher) PublishLocal(channel string, data []byte) error {
	if p.pipeline != nil {
		ns, channelID, err := orgchannel.StripK8sNamespace(channel)
		if err != nil {
			return err
		}
		ok, err := p.pipeline.ProcessInput(context.Background(), ns.Value, channelID, data)
		if err != nil {
			return err
		}
		if ok {
			// if rule found – we are done here. If not - fall through and process as usual.
			return nil
		}
	}
	pub := &centrifuge.Publication{
		Data: data,
	}
	err := p.node.Hub().BroadcastPublication(channel, pub, centrifuge.StreamPosition{})
	if err != nil {
		return fmt.Errorf("error publishing %s: %w", string(data), err)
	}
	return nil
}

type NumLocalSubscribersGetter struct {
	node *centrifuge.Node
}

func NewNumLocalSubscribersGetter(node *centrifuge.Node) *NumLocalSubscribersGetter {
	return &NumLocalSubscribersGetter{node: node}
}

func (p *NumLocalSubscribersGetter) GetNumLocalSubscribers(channelID string) (int, error) {
	return p.node.Hub().NumSubscribers(channelID), nil
}

type ContextGetter struct {
	pluginContextProvider *plugincontext.Provider
	dataSourceCache       datasources.CacheService
	pluginStore           pluginstore.Store
}

func NewContextGetter(pluginContextProvider *plugincontext.Provider, dataSourceCache datasources.CacheService, pluginStore pluginstore.Store) *ContextGetter {
	return &ContextGetter{
		pluginContextProvider: pluginContextProvider,
		dataSourceCache:       dataSourceCache,
		pluginStore:           pluginStore,
	}
}

func (g *ContextGetter) GetPluginContext(ctx context.Context, user identity.Requester, pluginID string, datasourceUID string, skipCache bool) (backend.PluginContext, error) {
	if datasourceUID == "" {
		return g.pluginContextProvider.Get(ctx, pluginID, user, user.GetOrgID())
	}

	ds, err := g.dataSourceCache.GetDatasourceByUID(ctx, datasourceUID, user, skipCache)
	if err != nil {
		return backend.PluginContext{}, fmt.Errorf("%v: %w", "Failed to get datasource", err)
	}
	// The stream was bound to pluginID when it was set up. If the uid now resolves
	// to a datasource of another type, its settings must not reach that plugin.
	if !g.isSamePlugin(ctx, pluginID, ds.Type) {
		return backend.PluginContext{}, fmt.Errorf("datasource %q is not handled by plugin %q: %w", datasourceUID, pluginID, datasources.ErrDataSourceNotFound)
	}
	return g.pluginContextProvider.GetWithDataSource(ctx, pluginID, user, ds)
}

// isSamePlugin compares plugin ids after alias resolution, since a stream may
// hold either the datasource type or the canonical id of its plugin.
func (g *ContextGetter) isSamePlugin(ctx context.Context, pluginID string, datasourceType string) bool {
	if pluginID == datasourceType {
		return true
	}
	p, ok := g.pluginStore.Plugin(ctx, pluginID)
	if !ok {
		return false
	}
	dsPlugin, ok := g.pluginStore.Plugin(ctx, datasourceType)
	if !ok {
		return false
	}
	return p.ID == dsPlugin.ID
}

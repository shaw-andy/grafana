package liveplugin

import (
	"context"
	"fmt"
	"strconv"

	"github.com/centrifugal/centrifuge"

	"github.com/grafana/grafana-plugin-sdk-go/backend"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/live/orgchannel"
	"github.com/grafana/grafana/pkg/services/live/pipeline"
	"github.com/grafana/grafana/pkg/services/live/runstream"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
)

var logger = log.New("live.plugin")

// CentrifugeUserID returns the Centrifuge credentials user ID for u. Subscriber
// scoped delivery looks up connections by this ID, so the websocket handler must
// use it when setting credentials.
func CentrifugeUserID(u identity.Requester) string {
	id, _ := u.GetInternalID()
	return strconv.FormatInt(id, 10)
}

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

// PublishLocalToSubscriber writes data only to local connections subscribed to
// channel whose identity matches subscriber. It never broadcasts and never feeds
// the pipeline, because both would hand the data to every channel subscriber.
func (p *ChannelLocalPublisher) PublishLocalToSubscriber(channel string, subscriber identity.Requester, data []byte) error {
	pub := &centrifuge.Publication{
		Data: data,
	}
	for _, client := range subscriberConnections(p.node, channel, subscriber) {
		if err := client.WritePublication(channel, pub, centrifuge.StreamPosition{}); err != nil {
			logger.Debug("Error writing publication to subscriber", "channel", channel, "client", client.ID(), "error", err)
		}
	}
	return nil
}

type NumLocalSubscribersGetter struct {
	node *centrifuge.Node
}

func NewNumLocalSubscribersGetter(node *centrifuge.Node) *NumLocalSubscribersGetter {
	return &NumLocalSubscribersGetter{node: node}
}

func (p *NumLocalSubscribersGetter) GetNumLocalSubscribers(channelID string, subscriber identity.Requester) (int, error) {
	return len(subscriberConnections(p.node, channelID, subscriber)), nil
}

func subscriberConnections(node *centrifuge.Node, channel string, subscriber identity.Requester) []*centrifuge.Client {
	if subscriber == nil || subscriber.IsNil() {
		return nil
	}
	var clients []*centrifuge.Client
	for _, client := range node.Hub().UserConnections(CentrifugeUserID(subscriber)) {
		if !client.IsSubscribed(channel) {
			continue
		}
		clientUser, err := identity.GetRequester(client.Context())
		if err != nil || !runstream.SameIdentity(clientUser, subscriber) {
			continue
		}
		clients = append(clients, client)
	}
	return clients
}

type ContextGetter struct {
	pluginContextProvider *plugincontext.Provider
	dataSourceCache       datasources.CacheService
}

func NewContextGetter(pluginContextProvider *plugincontext.Provider, dataSourceCache datasources.CacheService) *ContextGetter {
	return &ContextGetter{
		pluginContextProvider: pluginContextProvider,
		dataSourceCache:       dataSourceCache,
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
	return g.pluginContextProvider.GetWithDataSource(ctx, pluginID, user, ds)
}

package features

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"

	"github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data/utils/jsoniter"
	"github.com/grafana/grafana-plugin-sdk-go/live"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/apiserver"
	"github.com/grafana/grafana/pkg/services/live/model"
)

// maxWatchesPerUser bounds how many distinct watch channels one user can hold open at once.
const maxWatchesPerUser = 32

// WatchRunner will start a watch task and broadcast results
type WatchRunner struct {
	publisher      model.ChannelPublisher
	configProvider apiserver.RestConfigProvider

	watchingMu sync.Mutex
	watching   map[string]*watcher
	perUser    map[string]int
}

func NewWatchRunner(publisher model.ChannelPublisher, configProvider apiserver.RestConfigProvider) *WatchRunner {
	return &WatchRunner{
		publisher:      publisher,
		configProvider: configProvider,
		watching:       make(map[string]*watcher),
		perUser:        make(map[string]int),
	}
}

func (b *WatchRunner) GetHandlerForPath(_ string) (model.ChannelHandler, error) {
	return b, nil // all dashboards share the same handler
}

// Valid paths look like: {version}/{resource}[={name}]/{user.uid}
// * v0alpha1/dashboards/u12345
// * v0alpha1/dashboards=ABCD/u12345
//
// The watch stays open only while at least one subscription is alive: each
// subscriber is released when its context is canceled (unsubscribe or disconnect).
func (b *WatchRunner) OnSubscribe(ctx context.Context, u identity.Requester, e model.SubscribeEvent) (model.SubscribeReply, backend.SubscribeStreamStatus, error) {
	// To make sure we do not share resources across users, include the UID in the path
	userID := u.GetIdentifier()
	if u.GetIdentityType() == types.TypeAnonymous {
		userID = "anonymous"
	} else if userID == "" {
		return model.SubscribeReply{}, backend.SubscribeStreamStatusPermissionDenied, fmt.Errorf("missing user identity")
	}
	if !strings.HasSuffix(e.Path, userID) {
		return model.SubscribeReply{}, backend.SubscribeStreamStatusPermissionDenied, fmt.Errorf("path must end with user uid (%s)", userID)
	}
	if ctx.Err() != nil {
		return model.SubscribeReply{}, backend.SubscribeStreamStatusNotFound, ctx.Err()
	}

	reply := model.SubscribeReply{
		JoinLeave: false,
		Presence:  false,
		Recover:   false,
	}

	b.watchingMu.Lock()
	defer b.watchingMu.Unlock()

	if current, ok := b.watching[e.Channel]; ok {
		current.subscribers++
		b.releaseWhenDone(ctx, current)
		return reply, backend.SubscribeStreamStatusOK, nil
	}

	// Try to start a watcher for this request
	gvr, name, err := parseWatchRequest(e.Channel, userID)
	if err != nil {
		return model.SubscribeReply{}, backend.SubscribeStreamStatusNotFound, err
	}

	// Test this with only provisiong support -- then we can evaluate a broader rollout
	if gvr.Group != provisioning.GROUP {
		return model.SubscribeReply{}, backend.SubscribeStreamStatusPermissionDenied,
			fmt.Errorf("watching provisioned resources is OK allowed (for now)")
	}

	userKey := u.GetNamespace() + "/" + userID
	if b.perUser[userKey] >= maxWatchesPerUser {
		return model.SubscribeReply{}, backend.SubscribeStreamStatusPermissionDenied,
			fmt.Errorf("too many active watches (max %d)", maxWatchesPerUser)
	}

	// doesn't matter what GetRestConfig sees for context, matters for watch below
	cfg, err := b.configProvider.GetRestConfig(context.Background())
	if err != nil {
		return model.SubscribeReply{}, backend.SubscribeStreamStatusNotFound, err
	}

	// The watch is shared by every subscriber of this channel, so it must not be bound
	// to a single subscriber's context; it is canceled when the last subscriber leaves.
	// add user to both requester and authInfo context keys, older implementations are still using requester
	watchCtx, cancel := context.WithCancel(identity.WithRequester(types.WithAuthInfo(context.Background(), u), u))
	uclient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		cancel()
		return model.SubscribeReply{}, backend.SubscribeStreamStatusNotFound, err
	}
	client := uclient.Resource(gvr).Namespace(u.GetNamespace())

	opts := v1.ListOptions{}
	if len(name) > 1 {
		opts.FieldSelector = "metadata.name=" + name
	}

	// Support resourceVersion from subscription data.
	if len(e.Data) > 0 {
		var subData struct {
			ResourceVersion string `json:"resourceVersion,omitempty"`
		}
		if err := json.Unmarshal(e.Data, &subData); err == nil && subData.ResourceVersion != "" {
			opts.ResourceVersion = subData.ResourceVersion
		}
	}

	watch, err := client.Watch(watchCtx, opts)
	if err != nil {
		cancel()
		return model.SubscribeReply{}, backend.SubscribeStreamStatusNotFound, err
	}

	current := &watcher{
		ns:          u.GetNamespace(),
		channel:     e.Channel,
		userKey:     userKey,
		publisher:   b.publisher,
		watch:       watch,
		ctx:         watchCtx,
		cancel:      cancel,
		subscribers: 1,
	}

	b.watching[e.Channel] = current
	b.perUser[userKey]++
	go func() {
		current.run(watchCtx)
		b.watchingMu.Lock()
		b.removeLocked(current)
		b.watchingMu.Unlock()
	}()
	b.releaseWhenDone(ctx, current)

	return reply, backend.SubscribeStreamStatusOK, nil
}

// releaseWhenDone drops one subscriber from w when subCtx ends. Must be called with watchingMu held.
func (b *WatchRunner) releaseWhenDone(subCtx context.Context, w *watcher) {
	go func() {
		select {
		case <-subCtx.Done():
			b.watchingMu.Lock()
			defer b.watchingMu.Unlock()
			w.subscribers--
			if w.subscribers <= 0 {
				b.removeLocked(w)
			}
		case <-w.ctx.Done():
		}
	}()
}

// removeLocked stops w and forgets it. Must be called with watchingMu held.
func (b *WatchRunner) removeLocked(w *watcher) {
	w.cancel()
	if b.watching[w.channel] != w {
		return
	}
	delete(b.watching, w.channel)
	b.perUser[w.userKey]--
	if b.perUser[w.userKey] <= 0 {
		delete(b.perUser, w.userKey)
	}
}

func parseWatchRequest(channel string, user string) (gvr schema.GroupVersionResource, name string, err error) {
	addr, err := live.ParseChannel(channel)
	if err != nil {
		return gvr, "", err
	}

	parts := strings.Split(addr.Path, "/")
	if len(parts) != 3 {
		return gvr, "", fmt.Errorf("expecting path: {version}/{resource}={name}/{user}")
	}
	if parts[2] != user {
		return gvr, "", fmt.Errorf("expecting user suffix: %s", user)
	}

	resource := strings.Split(parts[1], "=")
	gvr = schema.GroupVersionResource{
		Group:    addr.Namespace,
		Version:  parts[0],
		Resource: resource[0],
	}
	if len(resource) > 1 {
		name = resource[1]
	}
	return gvr, name, nil
}

// OnPublish is called when a client wants to broadcast on the websocket
func (b *WatchRunner) OnPublish(_ context.Context, u identity.Requester, e model.PublishEvent) (model.PublishReply, backend.PublishStreamStatus, error) {
	return model.PublishReply{}, backend.PublishStreamStatusNotFound, fmt.Errorf("watch does not support publish")
}

type watcher struct {
	ns          string
	channel     string
	userKey     string
	publisher   model.ChannelPublisher
	watch       watch.Interface
	ctx         context.Context
	cancel      context.CancelFunc
	subscribers int
}

func (b *watcher) run(ctx context.Context) {
	logger := logging.FromContext(ctx).With("channel", b.channel)

	ch := b.watch.ResultChan()
	for {
		select {
		// This is sent when there are no longer any subscriptions
		case <-ctx.Done():
			logger.Info("context done", "channel", b.channel)
			b.watch.Stop()
			return

		// Each watch event
		case event, ok := <-ch:
			if !ok {
				logger.Info("watch stream broken", "channel", b.channel)
				b.watch.Stop() // will force reconnect from the frontend
				return
			}

			data, err := marshalWatchEvent(event)
			if err != nil {
				logger.Error("marshal error", "channel", b.channel, "err", err)
				continue
			}

			err = b.publisher(b.ns, b.channel, data)
			if err != nil {
				logger.Error("publish error", "channel", b.channel, "err", err)
				b.watch.Stop() // will force reconnect from the frontend
				continue
			}
		}
	}
}

// marshalWatchEvent serializes a watch event to JSON. This is extracted from the
// run loop so that defer correctly returns the borrowed jsoniter stream each call.
func marshalWatchEvent(event watch.Event) ([]byte, error) {
	cfg := jsoniter.ConfigCompatibleWithStandardLibrary
	stream := cfg.BorrowStream(nil)
	defer cfg.ReturnStream(stream)

	stream.WriteObjectStart()
	stream.WriteObjectField("type")
	stream.WriteString(string(event.Type))
	stream.WriteMore()
	stream.WriteObjectField("object")
	stream.WriteVal(event.Object)
	stream.WriteObjectEnd()

	if stream.Error != nil {
		return nil, stream.Error
	}

	buf := stream.Buffer()
	data := make([]byte, len(buf))
	copy(data, buf)
	return data, nil
}

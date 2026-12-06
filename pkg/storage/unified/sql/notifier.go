package sql

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db"
	"github.com/grafana/grafana/pkg/storage/unified/sql/dbutil"
	"github.com/grafana/grafana/pkg/storage/unified/sql/sqltemplate"
)

type eventNotifier interface {
	notify(ctx context.Context) (<-chan *resource.WrittenEvent, error)
	// send will forward an event to all subscribers who want to be notified.
	//
	// Note: depending on the implementation, send might be noop and new events
	//       will be fetched from an external source.
	send(ctx context.Context, event *resource.WrittenEvent)
	close()
}

// notifierConfig contains all dependencies needed to create a notifier
type notifierConfig struct {
	isHA            bool
	pollingInterval time.Duration
	watchBufferSize int
	log             logging.Logger
	bulkLock        *bulkLock
	listLatestRVs   func(ctx context.Context) (groupResourceRV, error)
	storageMetrics  *resource.StorageMetrics
	done            <-chan struct{}
	db              db.DB
	dialect         sqltemplate.Dialect
}

func newNotifier(cfg *notifierConfig) (eventNotifier, error) {
	if cfg.isHA {
		cfg.log.Info("Using polling notifier")
		notifier, err := newPollingNotifier(&pollingNotifierConfig{
			pollingInterval: cfg.pollingInterval,
			watchBufferSize: cfg.watchBufferSize,
			log:             cfg.log,
			bulkLock:        cfg.bulkLock,
			listLatestRVs:   cfg.listLatestRVs,
			storageMetrics:  cfg.storageMetrics,
			historyPoll: func(ctx context.Context, grp string, res string, since int64) ([]*historyPollResponse, error) {
				var records []*historyPollResponse
				err := cfg.db.WithTx(ctx, ReadCommittedRO, func(ctx context.Context, tx db.Tx) error {
					var err error
					records, err = queryHistoryPollPage(ctx, tx, cfg.dialect, grp, res, since, int64(cfg.watchBufferSize), historyPollMaxPageBytes)
					return err
				})
				return records, err
			},
			done:    cfg.done,
			dialect: cfg.dialect,
		})
		if err != nil {
			return nil, err
		}
		return notifier, nil
	}

	cfg.log.Info("Using channel notifier")
	return newChannelNotifier(cfg.watchBufferSize, cfg.log), nil
}

// historyPollMaxPageBytes caps the object bodies held by one history poll page.
// It matches the API request body limit, so a single stored object always fits.
const historyPollMaxPageBytes = 16 << 20

// queryHistoryPollPage reads at most limit history rows newer than since, in
// resource version order, keeping their bodies within maxBytes. Row sizes are
// read first so that bodies past the budget are never fetched from the
// database. The first row is always returned so the cursor can advance.
// Callers must resume from the last returned resource version.
func queryHistoryPollPage(ctx context.Context, x db.ContextExecer, dialect sqltemplate.Dialect, grp, res string, since, limit, maxBytes int64) ([]*historyPollResponse, error) {
	sizes, err := dbutil.Query(ctx, x, sqlResourceHistoryPollSizes, &sqlResourceHistoryPollSizesRequest{
		SQLTemplate:          sqltemplate.New(dialect),
		Resource:             res,
		Group:                grp,
		SinceResourceVersion: since,
		Limit:                limit,
		Response:             &historyPollSize{},
	})
	if err != nil || len(sizes) == 0 {
		return nil, err
	}

	count, total := 0, int64(0)
	for _, s := range sizes {
		if count > 0 && total+s.Size > maxBytes {
			break
		}
		total += s.Size
		count++
	}

	req := &sqlResourceHistoryPollRequest{
		SQLTemplate:          sqltemplate.New(dialect),
		Resource:             res,
		Group:                grp,
		SinceResourceVersion: since,
		MaxResourceVersion:   sizes[count-1].ResourceVersion,
		Limit:                int64(count),
		Response:             &historyPollResponse{},
	}
	rows, err := dbutil.QueryRows(ctx, x, sqlResourceHistoryPoll, req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = rows.Close()
	}()

	records := make([]*historyPollResponse, 0, count)
	total = 0
	for rows.Next() {
		if err := rows.Scan(req.GetScanDest()...); err != nil {
			return nil, fmt.Errorf("scan history poll row #%d: %w", len(records)+1, err)
		}
		rec, err := req.Results()
		if err != nil {
			return nil, fmt.Errorf("history poll row #%d results: %w", len(records)+1, err)
		}
		total += int64(len(rec.Value))
		if len(records) > 0 && total > maxBytes {
			break
		}
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

type channelNotifier struct {
	log        logging.Logger
	bufferSize int

	mu          sync.RWMutex
	subscribers map[chan *resource.WrittenEvent]bool
}

func newChannelNotifier(bufferSize int, log logging.Logger) *channelNotifier {
	return &channelNotifier{
		subscribers: make(map[chan *resource.WrittenEvent]bool),
		log:         log,
		bufferSize:  bufferSize,
	}
}

func (n *channelNotifier) notify(ctx context.Context) (<-chan *resource.WrittenEvent, error) {
	events := make(chan *resource.WrittenEvent, n.bufferSize)

	n.mu.Lock()
	n.subscribers[events] = true
	n.mu.Unlock()

	go func() {
		<-ctx.Done()
		n.mu.Lock()
		if n.subscribers[events] {
			delete(n.subscribers, events)
			close(events)
		}
		n.mu.Unlock()
	}()

	return events, nil
}

func (n *channelNotifier) send(_ context.Context, event *resource.WrittenEvent) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	for ch := range n.subscribers {
		select {
		case ch <- event:
		default:
			n.log.Warn("Dropped event notification for subscriber - channel full")
		}
	}
}

func (n *channelNotifier) close() {
	n.mu.Lock()
	defer n.mu.Unlock()

	for ch := range n.subscribers {
		close(ch)
	}
	n.subscribers = make(map[chan *resource.WrittenEvent]bool)
}

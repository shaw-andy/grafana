package reconciler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search/embed"
	"github.com/grafana/grafana/pkg/storage/unified/search/embed/dashboard"
	"github.com/grafana/grafana/pkg/storage/unified/search/embed/embedder"
)

// orderingEmbedder fails the embedding call and records the folder already
// stored for the dashboard at the moment the embedding service is entered.
type orderingEmbedder struct {
	vec          *fakeVector
	calls        int
	folderAtCall string
}

func (e *orderingEmbedder) EmbedText(ctx context.Context, in embedder.EmbedTextInput) (embedder.EmbedTextOutput, error) {
	e.calls++
	_, folder, err := e.vec.GetSubresourceContent(ctx, "ns", testModel, dashRes, "dash-moved")
	if err != nil {
		return embedder.EmbedTextOutput{}, err
	}
	e.folderAtCall = folder
	return embedder.EmbedTextOutput{}, errors.New("embedding provider unavailable")
}

// A folder move must refresh the indexed folder before the embedding service
// is called. A failed re-embed, including one dropped after the retry cap,
// must not leave the previous folder in place for search authorization.
func TestReconciler_FolderMoveUpdatesIndexedFolderBeforeEmbed(t *testing.T) {
	vec := newFakeVector()
	vec.latestRV = 10
	key := subsKey("ns", testModel, dashRes, "dash-moved")
	vec.storedSubs[key] = map[string]string{"panel/1": "private panel snippet"}
	vec.storedFolder[key] = "folder-shared"

	storage := &fakeStorage{}
	storage.setFolderTitle("ns", "folder-private", "Private")
	probe := &orderingEmbedder{vec: vec}
	s, err := New(Options{
		Storage:       storage,
		VectorBackend: vec,
		BatchEmbedder: embedder.NewBatchEmbedder(embedder.Embedder{
			TextEmbedder: probe,
			Model:        testModel,
			VectorType:   embedder.VectorTypeDense,
			Metric:       embedder.CosineDistance,
			Dimensions:   4,
		}),
		Builders: []embed.Builder{dashboard.New()},
		Interval: time.Hour,
	})
	require.NoError(t, err)

	s.enqueue(&pendingEvent{
		action:    resourcepb.WatchEvent_MODIFIED,
		group:     dashGroup,
		resource:  dashRes,
		namespace: "ns",
		name:      "dash-moved",
		value:     dashboardInFolder("dash-moved", "Moved dashboard title", "folder-private"),
		rv:        20,
	})
	for attempt := 1; attempt <= 5; attempt++ {
		s.processPending(context.Background())

		_, folder, readErr := vec.GetSubresourceContent(context.Background(), "ns", testModel, dashRes, "dash-moved")
		require.NoError(t, readErr)
		require.Equal(t, "folder-private", folder, "attempt %d left the previous folder indexed", attempt)
		if probe.calls > 0 {
			require.Equal(t, "folder-private", probe.folderAtCall, "attempt %d called the embedding service while the indexed folder was still the previous one", attempt)
		}
	}

	require.Zero(t, s.pendingLen(), "retry cap drops the event")
	_, folder, readErr := vec.GetSubresourceContent(context.Background(), "ns", testModel, dashRes, "dash-moved")
	require.NoError(t, readErr)
	require.Equal(t, "folder-private", folder, "dropping the event left the previous folder indexed")
}

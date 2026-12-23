package testdatasource

import (
	"context"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"
)

func TestSubscribeStream(t *testing.T) {
	svc := ProvideService()

	t.Run("allows the documented streams", func(t *testing.T) {
		for _, path := range []string{
			"random-2s-stream",
			"random-flakey-stream",
			"random-labeled-stream",
			"random-20Hz-stream",
		} {
			resp, err := svc.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{Path: path})
			require.NoError(t, err, path)
			require.Equal(t, backend.SubscribeStreamStatusOK, resp.Status, path)
			require.NotNil(t, resp.InitialData, path)
		}
	})

	t.Run("rejects any other path", func(t *testing.T) {
		for _, path := range []string{
			"random-20Hz-stream-1",
			"random-20Hz-stream-99999",
			"xrandom-20Hz-stream",
			"random-20Hz-stream/extra",
			"random-labeled-stream-2",
			"unknown",
			"",
		} {
			resp, err := svc.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{Path: path})
			require.NoError(t, err, path)
			require.Equal(t, backend.SubscribeStreamStatusNotFound, resp.Status, path)
		}
	})
}

func TestRunStreamRejectsUnknownPaths(t *testing.T) {
	svc := ProvideService()
	for _, path := range []string{
		"random-20Hz-stream-1",
		"prefix-random-20Hz-stream",
		"unknown",
	} {
		err := svc.RunStream(context.Background(), &backend.RunStreamRequest{Path: path}, nil)
		require.ErrorContains(t, err, "does not support path", path)
	}
}

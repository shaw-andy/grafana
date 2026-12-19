package notifier

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/go-kit/log"
	"github.com/prometheus/alertmanager/notify"
	"github.com/prometheus/alertmanager/types"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/grafana/alerting/images"
	alertingModels "github.com/grafana/alerting/models"
	alertingNotify "github.com/grafana/alerting/notify"
	"github.com/grafana/alerting/receivers"
	"github.com/grafana/alerting/receivers/schema"
	"github.com/grafana/alerting/templates"
)

// TestWebhookContactPointDoesNotRetainResponseBody checks the notifier Grafana
// actually builds for a webhook contact point. An editor-supplied URL must not
// be able to make one notification retain a response whose size tracks the body
// the remote server chooses to send.
func TestWebhookContactPointDoesNotRetainResponseBody(t *testing.T) {
	const (
		smallBody = 64 << 10
		largeBody = 4 << 20
	)

	cases := []struct {
		name    string
		version schema.Version
		status  int
		// settings builds the integration JSON with the server URL filled in.
		settings func(serverURL string) jsonSettings
	}{
		{
			name:     "current webhook schema success",
			version:  schema.V1,
			status:   http.StatusOK,
			settings: func(serverURL string) jsonSettings { return jsonSettings(fmt.Sprintf(`{"url":%q}`, serverURL)) },
		},
		{
			name:     "current webhook schema error",
			version:  schema.V1,
			status:   http.StatusInternalServerError,
			settings: func(serverURL string) jsonSettings { return jsonSettings(fmt.Sprintf(`{"url":%q}`, serverURL)) },
		},
		{
			name:    "legacy webhook schema success",
			version: schema.V0mimir1,
			status:  http.StatusOK,
			settings: func(serverURL string) jsonSettings {
				return jsonSettings(fmt.Sprintf(`{"url":%q,"send_resolved":true}`, serverURL))
			},
		},
		{
			name:    "legacy webhook schema error",
			version: schema.V0mimir1,
			status:  http.StatusInternalServerError,
			settings: func(serverURL string) jsonSettings {
				return jsonSettings(fmt.Sprintf(`{"url":%q,"send_resolved":true}`, serverURL))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			small := notifyWebhook(t, tc.version, tc.status, smallBody, tc.settings)
			large := notifyWebhook(t, tc.version, tc.status, largeBody, tc.settings)

			// Retention has to stay flat as the server sends more. A full read
			// makes the larger response retain on the order of the extra bytes.
			retainedGrowth := int64(retainedSize(large) - retainedSize(small))
			require.Less(t, retainedGrowth, int64(largeBody-smallBody)/2, "notification retained a response that grew with the remote body (small=%d large=%d)", retainedSize(small), retainedSize(large))
		})
	}
}

type jsonSettings string

type notifyResult struct {
	err   error
	sent  int64
	alloc uint64
}

func retainedSize(r notifyResult) int {
	n := 0
	if r.err != nil {
		n = len(r.err.Error())
	}
	// Allocation covers bodies kept in memory and then discarded before return.
	if r.alloc > uint64(n) {
		return int(r.alloc)
	}
	return n
}

func notifyWebhook(t *testing.T, version schema.Version, status int, bodySize int64, settings func(string) jsonSettings) notifyResult {
	t.Helper()

	var sent int64
	payload := make([]byte, 32<<10)
	for i := range payload {
		payload[i] = 'x'
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.FormatInt(bodySize, 10))
		w.WriteHeader(status)
		var wrote int64
		for wrote < bodySize {
			chunk := payload
			if remain := bodySize - wrote; remain < int64(len(chunk)) {
				chunk = chunk[:remain]
			}
			n, err := w.Write(chunk)
			wrote += int64(n)
			sent = wrote
			if err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)

	cfg, err := templates.NewConfig("grafana", "http://localhost", "", templates.DefaultLimits)
	require.NoError(t, err)
	tmpl, err := templates.NewFactory(nil, cfg, log.NewNopLogger())
	require.NoError(t, err)

	receiver := alertingModels.ReceiverConfig{
		Name: "webhook",
		Integrations: []*alertingModels.IntegrationConfig{{
			UID:      "webhook",
			Name:     "webhook",
			Type:     schema.WebhookType,
			Version:  version,
			Settings: []byte(settings(server.URL)),
		}},
	}

	integrations, err := alertingNotify.BuildReceiverIntegrationsWithManifests(
		1,
		receiver,
		tmpl,
		&images.URLProvider{},
		alertingNotify.NoopDecrypt,
		alertingNotify.DecodeSecretsFromBase64,
		receivers.MockNotificationService(),
		nil,
		alertingNotify.NoWrap,
		"test",
		log.NewNopLogger(),
		nil,
	)
	require.NoError(t, err)
	require.Len(t, integrations, 1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = notify.WithGroupKey(ctx, "group")
	ctx = notify.WithGroupLabels(ctx, model.LabelSet{"alertname": "test"})
	ctx = notify.WithReceiverName(ctx, "webhook")

	alert := &types.Alert{
		Alert: model.Alert{
			Labels:   model.LabelSet{"alertname": "test"},
			StartsAt: time.Now().Add(-time.Minute),
			EndsAt:   time.Now().Add(time.Hour),
		},
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	_, notifyErr := integrations[0].Notify(ctx, alert)
	runtime.KeepAlive(notifyErr)

	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc

	t.Logf("status=%d version=%s body=%d sent=%d alloc=%d errLen=%d err=%v", status, version, bodySize, sent, alloc, errLen(notifyErr), truncateErr(notifyErr))
	return notifyResult{err: notifyErr, sent: sent, alloc: alloc}
}

func errLen(err error) int {
	if err == nil {
		return 0
	}
	return len(err.Error())
}

func truncateErr(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len(msg) > 180 {
		return msg[:180] + "..."
	}
	return msg
}

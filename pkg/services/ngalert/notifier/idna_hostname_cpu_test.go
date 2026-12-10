package notifier

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-kit/log"
	alertinghttp "github.com/grafana/alerting/http"
	"github.com/grafana/alerting/receivers"
	"github.com/stretchr/testify/require"
)

// oversizedUnicodeHostRunes is large enough that punycode encoding of one label
// is quadratic on Go 1.26.6 (several seconds) and still far above the 256-rune
// cap added in Go 1.26.12. The runes are distinct so each encoding round scans
// the whole label; a repeated rune finishes in linear time and hides the bug.
const oversizedUnicodeHostRunes = 32000

// idnaBudget is how long hostname conversion may take before the dial runs.
// The vulnerable encoder does not observe context or the HTTP client timeout.
const idnaBudget = time.Second

// TestContactPointHTTPClientDoesNotSpendExcessiveCPUOnOversizedUnicodeHost covers
// the HTTP client Grafana uses for v1 contact points. An Editor can submit the
// URL through receiver integration test
// (POST .../receivers/-/test -> TestNewReceiverIntegration -> webhook Notify ->
// Client.SendWebhook) and through alert delivery. Both call sites share net/http
// IDNA conversion, which runs before the dial.
func TestContactPointHTTPClientDoesNotSpendExcessiveCPUOnOversizedUnicodeHost(t *testing.T) {
	t.Parallel()

	rawURL := "http://" + diverseUnicodeLabel(oversizedUnicodeHostRunes) + "/hook"
	client, err := alertinghttp.NewClient(nil, alertinghttp.WithDialer(blockedDNSDialer()))
	require.NoError(t, err)

	t.Run("post webhook", func(t *testing.T) {
		t.Parallel()
		start := time.Now()
		err := client.SendWebhook(context.Background(), log.NewNopLogger(), &receivers.SendWebhookSettings{
			URL:        rawURL,
			HTTPMethod: http.MethodPost,
			Body:       "{}",
		})
		assertIDNAFinishedWithinBudget(t, start, err)
	})

	// GET bypasses Client.SendWebhook and dials with a second net/http client.
	t.Run("get webhook", func(t *testing.T) {
		t.Parallel()
		start := time.Now()
		err := alertinghttp.NewForkedSender(client).SendWebhook(context.Background(), log.NewNopLogger(), &receivers.SendWebhookSettings{
			URL:        rawURL,
			HTTPMethod: http.MethodGet,
		})
		assertIDNAFinishedWithinBudget(t, start, err)
	})
}

func assertIDNAFinishedWithinBudget(t *testing.T, start time.Time, err error) {
	t.Helper()
	elapsed := time.Since(start)
	if elapsed > idnaBudget {
		t.Fatalf("IDNA conversion of an oversized unicode hostname took %s, want <= %s", elapsed.Round(time.Millisecond), idnaBudget)
	}
	// Delivery must still fail. The resolver is stubbed so this does not contact the network.
	require.Error(t, err)
}

func diverseUnicodeLabel(n int) string {
	var b strings.Builder
	b.Grow(n * utf8RuneSize(0x4E00))
	for i := 0; i < n; i++ {
		b.WriteRune(rune(0x4E00 + i))
	}
	return b.String()
}

func utf8RuneSize(r rune) int {
	if r < 0x80 {
		return 1
	}
	if r < 0x800 {
		return 2
	}
	return 3
}

func blockedDNSDialer() net.Dialer {
	return net.Dialer{
		Timeout: time.Second,
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("dns blocked in test")
			},
		},
	}
}

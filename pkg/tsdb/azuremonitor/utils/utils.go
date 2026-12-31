package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/log"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
)

const SubscriptionsApiVersion = "2020-01-01"

// MaxResponseBodyBytes caps how much of an Azure response body is read into
// memory. The route URL can point at any host, so the body size is untrusted.
const MaxResponseBodyBytes = 32 * 1024 * 1024 // 32 MB

var ErrResponseBodyTooLarge = errors.New("response body too large")

type limitedBodyReader struct {
	r         io.Reader
	remaining int64
	err       error
}

// LimitResponseBody returns a reader over r that fails with
// ErrResponseBodyTooLarge once more than MaxResponseBodyBytes have been read.
func LimitResponseBody(r io.Reader) io.Reader {
	return &limitedBodyReader{r: r, remaining: MaxResponseBodyBytes}
}

func (l *limitedBodyReader) Read(p []byte) (int, error) {
	if l.err != nil {
		return 0, l.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Read one byte past the limit so a body of exactly the limit still succeeds.
	if int64(len(p)) > l.remaining+1 {
		p = p[:l.remaining+1]
	}
	n, err := l.r.Read(p)
	if int64(n) <= l.remaining {
		l.remaining -= int64(n)
		return n, err
	}
	n = int(l.remaining)
	l.remaining = 0
	l.err = backend.DownstreamError(fmt.Errorf("%w: exceeds %d bytes", ErrResponseBodyTooLarge, MaxResponseBodyBytes))
	return n, l.err
}

// ReadResponseBody reads r in full, failing with ErrResponseBodyTooLarge if it
// is larger than MaxResponseBodyBytes.
func ReadResponseBody(r io.Reader) ([]byte, error) {
	return io.ReadAll(LimitResponseBody(r))
}

func GetFirstSubscriptionOrDefault(ctx context.Context, dsInfo types.DatasourceInfo, logger log.Logger) (string, error) {
	if dsInfo.Settings.SubscriptionId != "" {
		return dsInfo.Settings.SubscriptionId, nil
	}

	url := fmt.Sprintf("%v/subscriptions?api-version=%v", dsInfo.Routes["Azure Monitor"].URL, SubscriptionsApiVersion)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}

	res, err := dsInfo.Services["Azure Monitor"].HTTPClient.Do(request)
	if err != nil {
		return "", backend.DownstreamError(fmt.Errorf("failed to retrieve subscriptions: %v", err))
	}
	defer func() {
		if err := res.Body.Close(); err != nil {
			logger.Warn("Failed to close response body", "err", err)
		}
	}()

	subscriptions, err := ParseSubscriptions(res, logger)
	if err != nil {
		return "", fmt.Errorf("failed to parse subscriptions: %v", err)
	}

	if len(subscriptions) == 0 {
		return "", backend.DownstreamError(fmt.Errorf("no subscriptions found: %v", err))
	}

	return subscriptions[0], nil
}

func ParseSubscriptions(res *http.Response, logger log.Logger) ([]string, error) {
	var target struct {
		Value []struct {
			SubscriptionId string `json:"subscriptionId"`
		}
	}
	err := json.NewDecoder(LimitResponseBody(res.Body)).Decode(&target)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := res.Body.Close(); err != nil {
			logger.Warn("Failed to close response body", "err", err)
		}
	}()

	result := make([]string, len(target.Value))
	for i, v := range target.Value {
		result[i] = v.SubscriptionId
	}

	return result, nil
}

func ApplySourceFromError(errorMessage error, err error) error {
	var errorWithSource backend.ErrorWithSource
	if errors.As(err, &errorWithSource) {
		if errorWithSource.ErrorSource() == backend.ErrorSourcePlugin {
			return backend.PluginError(errorMessage)
		}
		return backend.DownstreamError(errorMessage)
	}
	return errorMessage
}

func CreateResponseErrorFromStatusCode(statusCode int, status string, body []byte) error {
	statusErr := fmt.Errorf("request failed, status: %s, body: %s", status, string(body))
	if backend.ErrorSourceFromHTTPStatus(statusCode) == backend.ErrorSourceDownstream {
		return backend.DownstreamError(statusErr)
	}
	return backend.PluginError(statusErr)
}

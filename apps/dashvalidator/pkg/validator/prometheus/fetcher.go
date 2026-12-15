package prometheus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/grafana/grafana-app-sdk/logging"

	"github.com/grafana/grafana/apps/dashvalidator/pkg/cache"
	"github.com/grafana/grafana/apps/dashvalidator/pkg/validator"
)

const (
	// maxResponseBytes bounds how much of a successful label-values response is read.
	maxResponseBytes int64 = 4 << 20
	// maxErrorBodyBytes bounds how much of a non-success response is read for logging.
	maxErrorBodyBytes int64 = 64 << 10
)

var errResponseTooLarge = fmt.Errorf("response body exceeds %d bytes", maxResponseBytes)

// cappedReader fails with errResponseTooLarge once more than remaining bytes are requested,
// unlike io.LimitReader which reports a silent EOF.
type cappedReader struct {
	r         io.Reader
	remaining int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, errResponseTooLarge
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.r.Read(p)
	c.remaining -= int64(n)
	return n, err
}

// decodeLabelValues streams a Prometheus label-values response and stops with
// cache.ErrTooManyMetrics as soon as the data array holds more than maxNames entries.
func decodeLabelValues(r io.Reader, maxNames int) (*prometheusResponse, error) {
	dec := json.NewDecoder(r)
	if err := expectDelim(dec, '{'); err != nil {
		return nil, err
	}

	var resp prometheusResponse
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("unexpected object key %v", tok)
		}

		switch key {
		case "status":
			err = dec.Decode(&resp.Status)
		case "error":
			err = dec.Decode(&resp.Error)
		case "data":
			resp.Data, err = decodeNames(dec, maxNames)
		default:
			var skip json.RawMessage
			err = dec.Decode(&skip)
		}
		if err != nil {
			return nil, err
		}
	}

	if err := expectDelim(dec, '}'); err != nil {
		return nil, err
	}
	return &resp, nil
}

func decodeNames(dec *json.Decoder, maxNames int) ([]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("expected array for data, got %v", tok)
	}

	names := []string{}
	for dec.More() {
		if len(names) >= maxNames {
			return nil, cache.ErrTooManyMetrics
		}
		var name string
		if err := dec.Decode(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return names, nil
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != want {
		return fmt.Errorf("expected %q, got %v", want, tok)
	}
	return nil
}

// Fetcher fetches available metrics from a Prometheus datasource
type Fetcher struct{}

// NewFetcher creates a new Prometheus metrics fetcher
func NewFetcher() *Fetcher {
	return &Fetcher{}
}

// prometheusResponse represents the Prometheus API response structure
type prometheusResponse struct {
	Status string   `json:"status"`
	Data   []string `json:"data"`
	Error  string   `json:"error,omitempty"`
}

// FetchMetrics queries Prometheus to get all available metric names
// It uses the /api/v1/label/__name__/values endpoint
// The provided HTTP client should have proper authentication configured
func (f *Fetcher) FetchMetrics(ctx context.Context, datasourceUID, datasourceURL string, client *http.Client) ([]string, error) {
	// Build the API URL
	baseURL, err := url.Parse(datasourceURL)
	if err != nil {
		logging.FromContext(ctx).Debug("invalid datasource URL", "datasourceUID", datasourceUID, "url", datasourceURL, "error", err)
		return nil, validator.NewValidationError(
			validator.ErrCodeDatasourceConfig,
			"invalid datasource URL",
			http.StatusBadRequest,
		).WithCause(err).WithDetail("datasourceUID", datasourceUID)
	}

	// Append Prometheus API endpoint to base URL path using path.Join
	// This correctly handles datasources with existing paths (e.g., /api/prom)
	endpoint := "api/v1/label/__name__/values"
	baseURL.Path = path.Join(baseURL.Path, endpoint)
	// Ask servers that support it to stop one past the cap, so an oversized list
	// is detected without transferring all of it.
	query := baseURL.Query()
	query.Set("limit", strconv.Itoa(cache.MaxMetricsPerDatasource+1))
	baseURL.RawQuery = query.Encode()

	// Create the request
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL.String(), nil)
	if err != nil {
		return nil, validator.NewValidationError(
			validator.ErrCodeInternal,
			"failed to create HTTP request",
			http.StatusInternalServerError,
		).WithCause(err)
	}

	// Execute the request using the provided authenticated client
	resp, err := client.Do(req)
	if err != nil {
		logging.FromContext(ctx).Debug("upstream request failed", "datasourceUID", datasourceUID, "url", baseURL.String(), "error", err)
		// Check if it's a timeout error
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timeout") {
			return nil, validator.NewAPITimeoutError(datasourceUID, err)
		}
		// Network or connection error - datasource is unreachable
		return nil, validator.NewDatasourceUnreachableError(datasourceUID, err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Log a bounded prefix of the upstream body once at DEBUG for any non-success status
	if resp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		if readErr != nil {
			body = []byte("<unable to read response body>")
		}
		logging.FromContext(ctx).Debug("upstream response body", "datasourceUID", datasourceUID, "url", baseURL.String(), "statusCode", resp.StatusCode, "body", string(body))
	}

	// Check HTTP status code
	switch resp.StatusCode {
	case http.StatusOK:
		// Success - continue to parse response
	case http.StatusUnauthorized, http.StatusForbidden:
		// Authentication or authorization failure
		return nil, validator.NewDatasourceAuthError(datasourceUID, resp.StatusCode)
	case http.StatusNotFound:
		// Endpoint not found - might not be a valid Prometheus instance
		return nil, validator.NewAPIUnavailableError(
			resp.StatusCode,
			fmt.Errorf("endpoint not found - this may not be a valid Prometheus datasource"),
		).WithDetail("datasourceUID", datasourceUID)
	case http.StatusTooManyRequests:
		// Rate limiting
		return nil, validator.NewValidationError(
			validator.ErrCodeAPIRateLimit,
			"Prometheus API rate limit exceeded",
			http.StatusTooManyRequests,
		).WithDetail("datasourceUID", datasourceUID)
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		// Upstream service is down or unavailable
		return nil, validator.NewAPIUnavailableError(resp.StatusCode, nil).
			WithDetail("datasourceUID", datasourceUID)
	default:
		// Other error status codes
		return nil, validator.NewAPIUnavailableError(resp.StatusCode, nil).
			WithDetail("datasourceUID", datasourceUID)
	}

	// Parse the response JSON incrementally so oversized responses are refused
	// before they are fully read into memory.
	promResp, err := decodeLabelValues(&cappedReader{r: resp.Body, remaining: maxResponseBytes}, cache.MaxMetricsPerDatasource)
	if errors.Is(err, errResponseTooLarge) || errors.Is(err, cache.ErrTooManyMetrics) {
		logging.FromContext(ctx).Debug("upstream metric list exceeds limits", "datasourceUID", datasourceUID, "url", baseURL.String(), "error", err)
		return nil, validator.NewAPIInvalidResponseError(
			fmt.Sprintf("Prometheus metric name list is too large; at most %d names and %d bytes are supported", cache.MaxMetricsPerDatasource, maxResponseBytes),
			err,
		).WithDetail("datasourceUID", datasourceUID)
	}
	if err != nil {
		logging.FromContext(ctx).Debug("upstream response is not valid JSON", "datasourceUID", datasourceUID, "url", baseURL.String(), "statusCode", resp.StatusCode, "error", err)
		return nil, validator.NewAPIInvalidResponseError(
			"response is not valid JSON",
			err,
		).WithDetail("datasourceUID", datasourceUID)
	}

	// Check Prometheus API status field
	if promResp.Status != "success" {
		errorMsg := promResp.Error
		if errorMsg == "" {
			errorMsg = "unknown error"
		}
		logging.FromContext(ctx).Debug("upstream returned error status", "datasourceUID", datasourceUID, "url", baseURL.String(), "prometheusError", errorMsg)
		return nil, validator.NewAPIInvalidResponseError(
			fmt.Sprintf("Prometheus API returned error status: %s", errorMsg),
			nil,
		).WithDetail("datasourceUID", datasourceUID).WithDetail("prometheusError", errorMsg)
	}

	// Validate that we got data
	if promResp.Data == nil {
		logging.FromContext(ctx).Debug("upstream response missing data field", "datasourceUID", datasourceUID, "url", baseURL.String(), "statusCode", resp.StatusCode)
		return nil, validator.NewAPIInvalidResponseError(
			"response missing 'data' field",
			nil,
		).WithDetail("datasourceUID", datasourceUID)
	}

	return promResp.Data, nil
}

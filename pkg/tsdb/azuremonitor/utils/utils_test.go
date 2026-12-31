package utils

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateResponseErrorFromStatusCode(t *testing.T) {
	tests := []struct {
		name               string
		statusCode         int
		status             string
		body               []byte
		expectedErrMessage string
		expectedType       backend.ErrorSource
	}{
		{
			name:               "Downstream error for 500 status",
			statusCode:         500,
			status:             "500 Internal Server Error",
			body:               []byte("body bytes"),
			expectedErrMessage: "request failed, status: 500 Internal Server Error, body: body bytes",
			expectedType:       backend.ErrorSourceDownstream,
		},
		{
			name:               "Plugin error for 501 status",
			statusCode:         501,
			status:             "501 Not Implemented",
			body:               []byte("body bytes"),
			expectedErrMessage: "request failed, status: 501 Not Implemented, body: body bytes",
			expectedType:       backend.ErrorSourcePlugin,
		},
		{
			name:               "Downstream error for 502 status",
			statusCode:         502,
			status:             "502 Gateway Error",
			body:               []byte("body bytes"),
			expectedErrMessage: "request failed, status: 502 Gateway Error, body: body bytes",
			expectedType:       backend.ErrorSourceDownstream,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CreateResponseErrorFromStatusCode(tt.statusCode, tt.status, tt.body)
			assert.Error(t, err)
			// Check if error is of type ErrorWithSource
			var errorWithSource backend.ErrorWithSource
			assert.True(t, errors.As(err, &errorWithSource))

			// Validate the source of the error
			assert.Equal(t, tt.expectedType, errorWithSource.ErrorSource())
			assert.Contains(t, err.Error(), tt.expectedErrMessage)
		})
	}
}

type repeatReader byte

func (r repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func TestReadResponseBody(t *testing.T) {
	t.Run("reads a body of exactly the limit", func(t *testing.T) {
		body, err := ReadResponseBody(io.LimitReader(repeatReader('a'), MaxResponseBodyBytes))
		require.NoError(t, err)
		require.Len(t, body, MaxResponseBodyBytes)
	})

	t.Run("rejects a larger body without reading all of it", func(t *testing.T) {
		src := &countingReader{r: io.LimitReader(repeatReader('a'), 2*MaxResponseBodyBytes)}
		_, err := ReadResponseBody(src)
		require.ErrorIs(t, err, ErrResponseBodyTooLarge)
		require.LessOrEqual(t, src.n, int64(MaxResponseBodyBytes+1))

		var errorWithSource backend.ErrorWithSource
		require.True(t, errors.As(err, &errorWithSource))
		require.Equal(t, backend.ErrorSourceDownstream, errorWithSource.ErrorSource())
	})
}

func TestParseSubscriptionsRejectsOversizedBody(t *testing.T) {
	src := &countingReader{r: io.MultiReader(
		strings.NewReader(`{"value":[{"subscriptionId":"`),
		io.LimitReader(repeatReader('a'), MaxResponseBodyBytes),
		strings.NewReader(`"}]}`),
	)}
	_, err := ParseSubscriptions(&http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(src)}, backend.NewLoggerWith("logger", t.Name()))
	require.ErrorIs(t, err, ErrResponseBodyTooLarge)
	require.LessOrEqual(t, src.n, int64(MaxResponseBodyBytes+1))
}

package github

import (
	"net/http"
	"time"
)

const (
	// GitHub terminates REST requests that take longer than 10 seconds to process,
	// so a remote that has not sent headers by then is not going to.
	responseHeaderTimeout = 15 * time.Second
	tlsHandshakeTimeout   = 10 * time.Second
	// requestTimeout caps the whole exchange, including reading the body, so a
	// remote that trickles a response cannot hold a caller indefinitely.
	requestTimeout = 2 * time.Minute
)

// NewBoundedHTTPClient returns an HTTP client for talking to GitHub (or a
// user-supplied GitHub Enterprise host) that cannot block forever on a remote
// that accepts the connection and never answers.
func NewBoundedHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = responseHeaderTimeout
	transport.TLSHandshakeTimeout = tlsHandshakeTimeout
	return &http.Client{
		Transport: transport,
		Timeout:   requestTimeout,
	}
}

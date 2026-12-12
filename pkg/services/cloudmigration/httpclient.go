package cloudmigration

import (
	"errors"
	"net/http"
)

// SameHostRedirectsOnly returns a copy of httpClient that refuses to follow a
// redirect to a different scheme or host, so a request pinned to one host
// cannot be bounced, with its credentials or payload, to another.
func SameHostRedirectsOnly(httpClient *http.Client) *http.Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	pinned := *httpClient
	next := httpClient.CheckRedirect
	pinned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 {
			first := via[0].URL
			if req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
				return errors.New("refusing redirect to a different host")
			}
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &pinned
}

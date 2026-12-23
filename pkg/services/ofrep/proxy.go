package ofrep

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/grafana/grafana/pkg/infra/features"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/util/proxyutil"
	goffmodel "github.com/thomaspoignant/go-feature-flag/cmd/relayproxy/model"
)

func (b *APIBuilder) proxyAllFlagReq(ctx context.Context, isAuthedUser bool, namespace string, w http.ResponseWriter, r *http.Request) {
	ctx, span := tracing.Start(ctx, "ofrep.proxy.evalAllFlags")
	defer span.End()

	r = r.WithContext(ctx)
	logger := b.logger.FromContext(ctx)

	target := b.upstreamForBulk(ctx, namespace, logger)
	if target != nil {
		logger.Debug("selected upstream for bulk eval", "namespace", namespace, "target", target.Host)
	}

	proxy, err := b.newProxy(ofrepPath, namespace, target, r.Header.Get("User-Agent"))
	if err != nil {
		err = tracing.Error(span, err)
		logger.Error("Failed to create proxy", "error", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			if isAuthedUser {
				return nil
			}
			// A 304 has no body and only confirms the caller's cached ETag is current.
			if resp.StatusCode == http.StatusNotModified {
				return nil
			}
			// Upstream error bodies can name private flags or carry evaluation details,
			// so an unauthed caller only ever sees a fixed generic error.
			logger.Debug("Unauthed bulk eval got non-200 upstream response, responding with generic error", "namespace", namespace, "status", resp.StatusCode)
			return rewriteUnauthedBulkError(resp)
		}

		// Unauth is always filtered to public flags. Authed is filtered only when the flag is on.
		if isAuthedUser && !bulkFlagEvalFilteringEnabled(ctx, logger) {
			return nil
		}

		var result goffmodel.OFREPBulkEvaluateSuccessResponse
		err := json.NewDecoder(resp.Body).Decode(&result)
		_ = resp.Body.Close()
		if err != nil {
			logger.Error("Failed to decode bulk eval response", "error", err)
			if !isAuthedUser {
				return rewriteUnauthedBulkError(resp)
			}
			return err
		}

		filteredFlags := make([]goffmodel.OFREPFlagBulkEvaluateSuccessResponse, 0, len(result.Flags))
		for _, f := range result.Flags {
			if isPublic(f.Metadata) {
				filteredFlags = append(filteredFlags, f)
			}
		}

		result.Flags = filteredFlags
		newBodyBytes, err := json.Marshal(result)
		if err != nil {
			logger.Error("Failed to encode filtered result", "error", err)
			return err
		}

		rewriteResponse(resp, resp.StatusCode, newBodyBytes, "application/json")
		return nil
	}

	proxy.ServeHTTP(w, r)
}

func (b *APIBuilder) proxyFlagReq(ctx context.Context, flagKey string, isAuthedUser bool, namespace string, w http.ResponseWriter, r *http.Request) {
	ctx, span := tracing.Start(ctx, "ofrep.proxy.evalFlag")
	defer span.End()

	r = r.WithContext(ctx)
	logger := b.logger.FromContext(ctx)

	target := b.upstreamForFlag(ctx, flagKey, namespace, logger)
	if target != nil {
		logger.Debug("selected upstream for flag eval", "key", flagKey, "namespace", namespace, "target", target.Host)
	}

	proxy, err := b.newProxy(path.Join(ofrepPath, flagKey), namespace, target, r.Header.Get("User-Agent"))
	if err != nil {
		err = tracing.Error(span, err)
		logger.Error("Failed to create proxy", "key", flagKey, "error", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	proxy.ModifyResponse = func(resp *http.Response) error {
		// Unauth may only see public flags. Checked here since metadata is only known after eval.
		if isAuthedUser {
			return nil
		}

		// Anything other than a decodable 200 with public metadata is answered as if the
		// flag doesn't exist, so an unauthed caller can't use the upstream status or body
		// to probe which private flags exist or read their evaluation errors.
		if resp.StatusCode != http.StatusOK {
			logger.Debug("Unauthed flag eval got non-200 upstream response, responding as not-found", "namespace", namespace, "key", flagKey, "status", resp.StatusCode)
			return rewriteUnauthedFlagNotFound(resp, flagKey)
		}

		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			logger.Error("Failed to read flag eval response", "key", flagKey, "error", err)
			return rewriteUnauthedFlagNotFound(resp, flagKey)
		}

		var result goffmodel.OFREPEvaluateSuccessResponse
		if err := json.Unmarshal(body, &result); err != nil {
			logger.Error("Failed to decode flag eval response", "key", flagKey, "error", err)
			return rewriteUnauthedFlagNotFound(resp, flagKey)
		}

		if isPublic(result.Metadata) {
			resp.Body = io.NopCloser(bytes.NewReader(body))
			return nil
		}

		logger.Debug("Unauthed request for non-public flag, responding as not-found", "namespace", namespace, "key", flagKey)
		return rewriteUnauthedFlagNotFound(resp, flagKey)
	}

	proxy.ServeHTTP(w, r)
}

func isUnknownNamespace(namespace string) bool {
	return namespace == "" || namespace == "*"
}

func (b *APIBuilder) upstreamForFlag(ctx context.Context, flagKey, namespace string, logger log.Logger) *url.URL {
	if b.bypassEnabled(ctx, logger) && (isUnknownNamespace(namespace) || !b.hgOverrideFlags[flagKey]) {
		return b.goffURL
	}
	return b.url
}

func (b *APIBuilder) upstreamForBulk(ctx context.Context, namespace string, logger log.Logger) *url.URL {
	if b.bypassEnabled(ctx, logger) && isUnknownNamespace(namespace) {
		return b.goffURL
	}
	return b.url
}

func (b *APIBuilder) newProxy(proxyPath, namespace string, targetURL *url.URL, incomingUserAgent string) (*httputil.ReverseProxy, error) {
	if proxyPath == "" {
		return nil, fmt.Errorf("proxy path is required")
	}

	if targetURL == nil {
		return nil, fmt.Errorf("OpenFeatureService provider URL is not set")
	}

	director := func(req *http.Request) {
		req.URL.Scheme = targetURL.Scheme
		req.URL.Host = targetURL.Host
		req.URL.Path = proxyPath
		req.Header.Set("User-Agent", withStackTag(incomingUserAgent, namespace))
	}

	proxy := proxyutil.NewReverseProxy(b.logger, director)
	proxy.Transport = b.transport
	return proxy, nil
}

// maxUserAgentLen bounds a caller-supplied User-Agent before it's forwarded downstream.
const maxUserAgentLen = 150

func withStackTag(ua, ns string) string {
	if len(ua) > maxUserAgentLen {
		ua = ua[:maxUserAgentLen]
	}

	if strings.HasPrefix(ua, features.ClientUserAgentPrefix) {
		// Known format from our own HTTP client
		if ns == "" || strings.Contains(ua, " ns/"+ns) {
			return ua
		}
		return ua + " ns/" + ns
	}

	if ua == "" {
		ua = "unknown"
	}
	if ns == "" {
		return ua
	}
	return ua + " ns/" + ns
}

// rewriteUnauthedFlagNotFound replaces resp with the same FLAG_NOT_FOUND answer for every
// hidden outcome. Upstream headers are dropped too, since they may differ per outcome.
func rewriteUnauthedFlagNotFound(resp *http.Response, flagKey string) error {
	notFoundBody, err := json.Marshal(goffmodel.OFREPEvaluateErrorResponse{
		OFREPCommonErrorResponse: goffmodel.OFREPCommonErrorResponse{
			ErrorCode:    "FLAG_NOT_FOUND",
			ErrorDetails: fmt.Sprintf("Flag %q was not found", flagKey),
		},
		Key: flagKey,
	})
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	resp.Header = http.Header{}
	rewriteResponse(resp, http.StatusNotFound, notFoundBody, "application/json")
	return nil
}

// rewriteUnauthedBulkError replaces resp with a fixed generic error that carries nothing
// from the upstream response.
func rewriteUnauthedBulkError(resp *http.Response) error {
	errBody, err := json.Marshal(goffmodel.OFREPCommonErrorResponse{
		ErrorCode:    "GENERAL",
		ErrorDetails: "flag evaluation failed",
	})
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	resp.Header = http.Header{}
	rewriteResponse(resp, http.StatusInternalServerError, errBody, "application/json")
	return nil
}

// rewriteResponse swaps a proxied response for a new one, so the reverse proxy
// forwards our content instead of the original upstream response.
func rewriteResponse(resp *http.Response, statusCode int, body []byte, contentType string) {
	resp.StatusCode = statusCode
	resp.Status = fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Set("Content-Type", contentType)
}

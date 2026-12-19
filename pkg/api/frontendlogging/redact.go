package frontendlogging

import (
	"net/url"
	"regexp"
	"strings"
)

const redactedValue = "REDACTED"

// sensitiveQueryParams are query parameter names whose values are credentials, such as the
// auth_token used by JWT URL login. Names are compared after URL decoding and lowercasing.
var sensitiveQueryParams = map[string]struct{}{
	"auth_token":    {},
	"access_token":  {},
	"id_token":      {},
	"refresh_token": {},
	"token":         {},
	"api_key":       {},
	"apikey":        {},
	"password":      {},
}

var queryParamPattern = regexp.MustCompile(`([?&#;])([^=&#;?\s"'<>]+)=([^&#\s"<>]*)`)

// RedactURLCredentials replaces the values of credential query parameters in any URL found in s.
// Browser payloads carry full page URLs, which can include a URL login token.
func RedactURLCredentials(s string) string {
	if !strings.ContainsRune(s, '=') {
		return s
	}
	return queryParamPattern.ReplaceAllStringFunc(s, func(match string) string {
		parts := queryParamPattern.FindStringSubmatch(match)
		if !isSensitiveQueryParam(parts[2]) {
			return match
		}
		return parts[1] + parts[2] + "=" + redactedValue
	})
}

func isSensitiveQueryParam(name string) bool {
	if decoded, err := url.QueryUnescape(name); err == nil {
		name = decoded
	}
	_, ok := sensitiveQueryParams[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// RedactCtx returns ctx with credential query parameters redacted from every string value.
func RedactCtx(ctx CtxVector) CtxVector {
	for i, v := range ctx {
		if value, ok := v.(string); ok {
			ctx[i] = RedactURLCredentials(value)
		}
	}
	return ctx
}

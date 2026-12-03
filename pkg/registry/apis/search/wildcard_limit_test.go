package search

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	searchv0 "github.com/grafana/grafana/pkg/apis/search/v0alpha1"
)

// A text pattern may contain at most this many runes, and at most this many
// asterisks, before it is a wildcard the index will compile into a regexp
// automaton. Past either bound the automaton grows with the pattern and the
// scan walks every indexed term. Both the search and trash translators have to
// refuse such a pattern, and the handler must not hand it to the index.
const (
	maxWildcardPatternRunes = 64
	maxWildcardStars        = 4
)

func dangerousWildcardPatterns() map[string]string {
	return map[string]string{
		"too many asterisks": strings.Repeat("a*", maxWildcardStars+1),
		"pattern too long":   "*" + strings.Repeat("ab", maxWildcardPatternRunes),
	}
}

func patternWithinWildcardLimits(q string) bool {
	return len(q) <= maxWildcardPatternRunes && strings.Count(q, "*") <= maxWildcardStars
}

func TestTranslateSearchQuery_RefusesUncappedWildcardText(t *testing.T) {
	for name, pattern := range dangerousWildcardPatterns() {
		t.Run(name, func(t *testing.T) {
			req, errs := TranslateSearchQuery(
				searchQuery(&searchv0.WhereNode{Text: &searchv0.TextPredicate{Value: pattern}}),
				dashboardsGVR, "default", testProvider(),
			)
			if len(errs) > 0 {
				require.Nil(t, req, "a refused text query must not also produce a backend request")
				return
			}
			require.NotNil(t, req)
			require.Truef(t, patternWithinWildcardLimits(req.Query),
				"text %q was copied into the backend query %q", pattern, req.Query)
		})
	}
}

func TestTranslateTrashQuery_RefusesUncappedWildcardText(t *testing.T) {
	for name, pattern := range dangerousWildcardPatterns() {
		t.Run(name, func(t *testing.T) {
			req, errs := TranslateTrashQuery(
				trashQuery(&searchv0.WhereNode{Text: &searchv0.TextPredicate{Value: pattern}}),
				dashboardsGVR, "default",
			)
			if len(errs) > 0 {
				require.Nil(t, req, "a refused text query must not also produce a backend request")
				return
			}
			require.NotNil(t, req)
			require.Truef(t, patternWithinWildcardLimits(req.Query),
				"text %q was copied into the backend query %q", pattern, req.Query)
		})
	}
}

func TestHandler_DoesNotSearchUncappedWildcardText(t *testing.T) {
	for name, pattern := range dangerousWildcardPatterns() {
		t.Run(name, func(t *testing.T) {
			client := &fakeIndexClient{resp: emptyResponse()}
			h := NewHandler(client, testProvider(), noop.NewTracerProvider().Tracer(""))
			body := `{
				"apiVersion": "` + searchv0.APIVERSION + `",
				"kind": "` + searchv0.KindSearchQuery + `",
				"where": {"text": {"value": "` + pattern + `"}}
			}`
			w := doRequest(t, h, body)
			if w.Code >= http.StatusBadRequest {
				require.Nil(t, client.got, "refused search still queried the index: %s", w.Body.String())
				return
			}
			require.NotNil(t, client.got)
			require.Truef(t, patternWithinWildcardLimits(client.got.Query),
				"handler forwarded unbounded wildcard %q", client.got.Query)
		})
	}
}

func TestTrashHandler_DoesNotSearchUncappedWildcardText(t *testing.T) {
	for name, pattern := range dangerousWildcardPatterns() {
		t.Run(name, func(t *testing.T) {
			client := &fakeIndexClient{resp: emptyResponse()}
			h := NewHandler(client, testProvider(), noop.NewTracerProvider().Tracer(""))
			w := doTrashRequest(t, h, trashBody(`,
				"where": {"text": {"value": "`+pattern+`"}}`))
			if w.Code >= http.StatusBadRequest {
				require.Nil(t, client.got, "refused trash search still queried the index: %s", w.Body.String())
				return
			}
			require.NotNil(t, client.got)
			require.Truef(t, patternWithinWildcardLimits(client.got.Query),
				"trash handler forwarded unbounded wildcard %q", client.got.Query)
		})
	}
}

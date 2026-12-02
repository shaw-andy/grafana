package template

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/data"

	"github.com/grafana/grafana/pkg/services/ngalert/eval"
)

// injectedExpr is the query an attacker wants the viewer's browser to run.
// It is not the expression the alert author placed in the template.
const injectedExpr = "sum(rate(secret_total[5m]))"

// openExploreLinkJS is the consumer half of the attack, taken from the frontend
// that actually opens these links:
//   - history 4.10.1 reads window.location, whose search is the WHATWG query serialization
//   - locationSearchToObject calls urlUtil.parseKeyValue (packages/grafana-data/src/utils/url.ts)
//   - parseURL then v0 parsePaneState JSON.parse's the decoded left value
//     (public/app/features/explore/hooks/useStateSync/migrators/v0.ts)
//   - v1 migrate copies that pane through unchanged
//
// Node's URL and JSON.parse implement those same steps. The script prints the
// queries Explore would initialize from the link.
const openExploreLinkJS = `
const fs = require('fs');
const link = fs.readFileSync(0, 'utf8');
let search;
try {
  const parsed = new URL(link, 'http://grafana.example');
  search = parsed.search.startsWith('?') ? parsed.search.slice(1) : parsed.search;
} catch (err) {
  process.stdout.write(JSON.stringify({ urlError: String(err) }));
  process.exit(0);
}

function tryDecodeURIComponent(value) {
  try {
    return decodeURIComponent(value);
  } catch (e) {
    return undefined;
  }
}

// packages/grafana-data/src/utils/url.ts parseKeyValue
function parseKeyValue(keyValue) {
  const obj = {};
  const parts = (keyValue || '').split('&');
  for (let keyValue of parts) {
    let splitPoint;
    let key;
    let val;
    if (keyValue) {
      key = keyValue = keyValue.replace(/\+/g, '%20');
      splitPoint = keyValue.indexOf('=');
      if (splitPoint !== -1) {
        key = keyValue.substring(0, splitPoint);
        val = keyValue.substring(splitPoint + 1);
      }
      key = tryDecodeURIComponent(key);
      if (key !== undefined) {
        val = val !== undefined ? tryDecodeURIComponent(val) : true;
        let parsedVal;
        if (typeof val === 'string' && val !== '') {
          parsedVal = val === 'true' || val === 'false' ? val === 'true' : val;
        } else {
          parsedVal = val;
        }
        if (!obj.hasOwnProperty(key)) {
          obj[key] = isNaN(parsedVal) ? val : parsedVal;
        } else if (Array.isArray(obj[key])) {
          obj[key].push(val);
        } else {
          obj[key] = [obj[key], isNaN(parsedVal) ? val : parsedVal];
        }
      }
    }
  }
  return obj;
}

const DEFAULT_RANGE = { from: 'now-1h', to: 'now' };
const FALLBACK_PANE_VALUE = { datasource: null, queries: [], range: DEFAULT_RANGE };

function isSegment(segment, ...props) {
  return props.some((prop) => Object.prototype.hasOwnProperty.call(segment, prop));
}

// public/app/features/explore/hooks/useStateSync/migrators/v0.ts parsePaneState
function parsePaneState(initial) {
  let parsed;
  try {
    parsed = JSON.parse(initial);
  } catch (e) {
    return [FALLBACK_PANE_VALUE, true];
  }
  if (!Array.isArray(parsed)) {
    return [{ queries: [], range: DEFAULT_RANGE, ...parsed }, false];
  }
  if (parsed.length <= 3) {
    return [FALLBACK_PANE_VALUE, true];
  }
  const range = { from: parsed[0], to: parsed[1] };
  const datasource = parsed[2];
  const parsedSegments = parsed.slice(3);
  const queries = parsedSegments.filter((segment) => !isSegment(segment, 'ui', 'mode', '__panelsState'));
  return [{ datasource, queries, range }, false];
}

const params = parseKeyValue(search);
const left = params.left;
if (typeof left !== 'string') {
  process.stdout.write(JSON.stringify({ parseError: true, queries: [], datasource: null }));
  process.exit(0);
}
const [pane, parseError] = parsePaneState(left);
process.stdout.write(JSON.stringify({
  parseError,
  datasource: pane.datasource ?? null,
  queries: (pane.queries || []).map((query) => ({
    datasource: query.datasource ?? null,
    expr: query.expr ?? null,
    instant: query.instant ?? null,
    range: query.range ?? null,
    refId: query.refId ?? null,
  })),
}));
`

type openedQuery struct {
	Datasource any `json:"datasource"`
	Expr       any `json:"expr"`
	Instant    any `json:"instant"`
	Range      any `json:"range"`
	RefID      any `json:"refId"`
}

type openedLink struct {
	URLError   string        `json:"urlError"`
	ParseError bool          `json:"parseError"`
	Datasource any           `json:"datasource"`
	Queries    []openedQuery `json:"queries"`
}

func TestExploreLinkHelpersKeepLabelTextInsideTheExpression(t *testing.T) {
	assertFrontendParserUnchanged(t)

	externalURL, err := url.Parse("http://grafana.example/grafana")
	require.NoError(t, err)

	// The label is only the matcher value. The author keeps the datasource and the
	// rest of the expression fixed, which is how a firing series is passed into
	// graphLink and tableLink. The label text is not itself a complete query.
	path := `x","expr":"` + injectedExpr + `","ignore":"`
	intendedExpr := `http_requests_total{path=` + path + `}`
	const intendedDatasource = "gdev-prometheus"

	cases := []struct {
		name       string
		text       string
		labels     data.Labels
		datasource string
		expr       string
		instant    bool
		rng        bool
	}{{
		name:       "graphLink expression built from a series label",
		text:       `{{ externalURL }}{{ graphLink (printf "{\"expr\": %q, \"datasource\": \"gdev-prometheus\"}" (printf "http_requests_total{path=%s}" $labels.path)) }}`,
		labels:     data.Labels{"path": path},
		datasource: intendedDatasource,
		expr:       intendedExpr,
		instant:    false,
		rng:        true,
	}, {
		name:       "tableLink expression built from a series label",
		text:       `{{ externalURL }}{{ tableLink (printf "{\"expr\": %q, \"datasource\": \"gdev-prometheus\"}" (printf "http_requests_total{path=%s}" $labels.path)) }}`,
		labels:     data.Labels{"path": path},
		datasource: intendedDatasource,
		expr:       intendedExpr,
		instant:    true,
		rng:        false,
	}, {
		name:       "graphLink preserves an expression that needs encoding",
		text:       `{{ externalURL }}{{ graphLink (printf "{\"expr\": %q, \"datasource\": %q}" $labels.expr $labels.datasource) }}`,
		labels:     data.Labels{"expr": "process_open_fds > 0", "datasource": "gdev prometheus"},
		datasource: "gdev prometheus",
		expr:       "process_open_fds > 0",
		instant:    false,
		rng:        true,
	}, {
		name:       "tableLink preserves an expression that needs encoding",
		text:       `{{ externalURL }}{{ tableLink (printf "{\"expr\": %q, \"datasource\": %q}" $labels.expr $labels.datasource) }}`,
		labels:     data.Labels{"expr": "process_open_fds > 0", "datasource": "gdev prometheus"},
		datasource: "gdev prometheus",
		expr:       "process_open_fds > 0",
		instant:    true,
		rng:        false,
	}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expanded, err := Expand(context.Background(), "summary", tc.text, NewData(tc.labels, eval.Result{}), externalURL, time.Unix(0, 0).UTC())
			require.NoError(t, err)
			// A helper that refuses the input produces no Explore link. The absolute
			// annotation below is what the alert UI turns into a link when it is present.
			if !strings.Contains(expanded, "/explore?") {
				return
			}
			require.True(t, strings.HasPrefix(expanded, "http://"), expanded)

			opened := openExploreLink(t, expanded)
			// An empty query list means Explore fell back and runQueries does not
			// issue a request. A link that still parses must be the expression and
			// datasource the template passed in, not a second field carried by the label.
			if opened.ParseError || len(opened.Queries) == 0 {
				return
			}
			require.Len(t, opened.Queries, 1)
			query := opened.Queries[0]
			require.Equal(t, tc.datasource, opened.Datasource, "pane datasource")
			require.Equal(t, tc.datasource, query.Datasource, "query datasource")
			require.Equal(t, tc.expr, query.Expr)
			require.Equal(t, tc.instant, query.Instant)
			require.Equal(t, tc.rng, query.Range)
			require.Equal(t, "A", query.RefID)
		})
	}
}

func openExploreLink(t *testing.T, link string) openedLink {
	t.Helper()
	cmd := exec.Command("node", "-e", openExploreLinkJS)
	cmd.Stdin = bytes.NewReader([]byte(link))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	var opened openedLink
	require.NoError(t, json.Unmarshal(out, &opened), string(out))
	require.Empty(t, opened.URLError, "browser URL parser rejected the annotation link")
	t.Logf("opened explore state: %s", out)
	return opened
}

func assertFrontendParserUnchanged(t *testing.T) {
	t.Helper()
	root := repoRoot(t)
	urlSrc, err := os.ReadFile(filepath.Join(root, "packages/grafana-data/src/utils/url.ts"))
	require.NoError(t, err)
	require.Contains(t, string(urlSrc), "key = keyValue = keyValue.replace(/\\+/g, '%20');")
	require.Contains(t, string(urlSrc), "return decodeURIComponent(value);")

	v0Src, err := os.ReadFile(filepath.Join(root, "public/app/features/explore/hooks/useStateSync/migrators/v0.ts"))
	require.NoError(t, err)
	require.Contains(t, string(v0Src), "parsed = JSON.parse(initial);")
	require.Contains(t, string(v0Src), "return [{ queries: [], range: DEFAULT_RANGE, ...parsed }, false];")
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", ".."))
}

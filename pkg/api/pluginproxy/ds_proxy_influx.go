package pluginproxy

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/grafana/grafana/pkg/services/datasources"
)

// maxInfluxQueryFormSize matches the limit net/http applies when parsing a url-encoded form body.
const maxInfluxQueryFormSize = 10 << 20

var (
	influxQLReadStatements = []string{"select", "show", "explain"}
	influx08ReadStatements = []string{"select", "list"}

	// influxMutatingKeywords covers every InfluxQL (1.x and 0.8) keyword that starts a statement
	// changing data, users, or server state, plus INTO which turns a SELECT into a write.
	influxMutatingKeywords = []string{"alter", "create", "delete", "drop", "grant", "into", "kill", "revoke", "set"}
)

// validateInfluxRequest restricts the proxy for InfluxDB data sources to read-only queries, since
// every proxied request carries the credentials stored on the data source.
func (proxy *DataSourceProxy) validateInfluxRequest() error {
	pluginType := proxy.dataSource.PluginType()
	req := proxy.ctx.Req

	readPath, readStatements, allowPost := "query", influxQLReadStatements, true
	if pluginType == datasources.DS_INFLUXDB_08 {
		readPath, readStatements, allowPost = "series", influx08ReadStatements, false
	}

	if p, err := url.PathUnescape(proxy.proxyPath); err != nil || strings.TrimLeft(p, "/") != readPath {
		return fmt.Errorf("only /%s is allowed on proxied %s datasource", readPath, pluginType)
	}

	queryValues, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return fmt.Errorf("invalid query string on proxied %s datasource", pluginType)
	}
	statements := queryValues["q"]

	switch {
	case req.Method == http.MethodGet:
		if req.ContentLength != 0 {
			return fmt.Errorf("request body not allowed on GET to proxied %s datasource", pluginType)
		}
	case req.Method == http.MethodPost && allowPost:
		form, err := proxy.bindInfluxQueryForm()
		if err != nil {
			return err
		}
		statements = append(statements, form["q"]...)
	default:
		return fmt.Errorf("%ss not allowed on proxied %s datasource", req.Method, pluginType)
	}

	for _, q := range statements {
		if err := validateInfluxReadQuery(q, readStatements); err != nil {
			return fmt.Errorf("%w on proxied %s datasource", err, pluginType)
		}
	}
	return nil
}

// bindInfluxQueryForm parses a url-encoded POST body and replaces the request body with the
// re-encoded form, so the upstream receives exactly the parameters that were validated.
func (proxy *DataSourceProxy) bindInfluxQueryForm() (url.Values, error) {
	req := proxy.ctx.Req

	mediaType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || len(req.Header.Values("Content-Type")) != 1 {
		return nil, errors.New("only application/x-www-form-urlencoded POST bodies are allowed on proxied InfluxDB datasource")
	}
	if len(req.Header.Values("Content-Encoding")) > 0 {
		return nil, errors.New("encoded POST bodies are not allowed on proxied InfluxDB datasource")
	}

	var body []byte
	if req.Body != nil {
		body, err = io.ReadAll(io.LimitReader(req.Body, maxInfluxQueryFormSize+1))
		_ = req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("failed to read request body: %w", err)
		}
	}
	if len(body) > maxInfluxQueryFormSize {
		return nil, errors.New("POST body too large for proxied InfluxDB datasource")
	}

	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, errors.New("invalid POST body on proxied InfluxDB datasource")
	}

	encoded := form.Encode()
	req.Body = io.NopCloser(strings.NewReader(encoded))
	req.ContentLength = int64(len(encoded))
	req.TransferEncoding = nil
	return form, nil
}

// validateInfluxReadQuery rejects any query that is not made only of read statements.
// The keyword search deliberately ignores quoting, comments and regex literals: deciding where those
// start and end needs the full InfluxQL parser, and any disagreement with the server could hide a
// statement. A read that mentions one of these keywords as a bare word is refused as a result.
func validateInfluxReadQuery(q string, readStatements []string) error {
	if kw := findInfluxKeyword(strings.ToLower(q), influxMutatingKeywords); kw != "" {
		return fmt.Errorf("%s is not allowed", strings.ToUpper(kw))
	}

	for _, stmt := range splitInfluxStatements(q) {
		if !slices.Contains(readStatements, leadingInfluxKeyword(stmt)) {
			return errors.New("only read queries are allowed")
		}
	}
	return nil
}

// findInfluxKeyword returns the first keyword that appears in q as a word that the InfluxQL scanner
// could read as that keyword. A preceding digit counts as a boundary because the scanner ends a
// decimal number there (for example "1.5into").
func findInfluxKeyword(q string, keywords []string) string {
	for _, kw := range keywords {
		for offset := 0; offset < len(q); {
			i := strings.Index(q[offset:], kw)
			if i < 0 {
				break
			}
			start := offset + i
			end := start + len(kw)
			if (start == 0 || !isInfluxLetterOrUnderscore(q[start-1])) &&
				(end == len(q) || !isInfluxIdentChar(q[end])) {
				return kw
			}
			offset = start + 1
		}
	}
	return ""
}

// splitInfluxStatements splits q on semicolons outside single-quoted strings and double-quoted identifiers.
func splitInfluxStatements(q string) []string {
	var statements []string
	var quote byte
	start := 0
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case quote != 0 && c == '\\':
			i++
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
		case c == '\'' || c == '"':
			quote = c
		case c == ';':
			statements = append(statements, q[start:i])
			start = i + 1
		}
	}
	statements = append(statements, q[start:])

	nonEmpty := statements[:0]
	for _, s := range statements {
		if strings.TrimSpace(s) != "" {
			nonEmpty = append(nonEmpty, s)
		}
	}
	return nonEmpty
}

func leadingInfluxKeyword(stmt string) string {
	stmt = strings.TrimLeft(stmt, " \t\r\n")
	end := 0
	for end < len(stmt) && isInfluxIdentChar(stmt[end]) {
		end++
	}
	return strings.ToLower(stmt[:end])
}

func isInfluxLetterOrUnderscore(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isInfluxIdentChar(c byte) bool {
	return isInfluxLetterOrUnderscore(c) || (c >= '0' && c <= '9')
}

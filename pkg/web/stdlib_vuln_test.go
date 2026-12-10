package web

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strings"
	"testing"
)

// continuationMediaType is a Content-Type whose parameters are RFC 2231
// continuations. Parsing them with mime.ParseMediaType builds a continuation
// map and stitches every piece, which allocates far more than the header.
func continuationMediaType(n int) string {
	var b strings.Builder
	b.WriteString("application/json")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "; p%d*0=v", i)
	}
	return b.String()
}

func allocDuring(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// TestBindContentTypeContinuationsStayBounded is the anonymous POST /login and
// POST /api/user/signup path: both call web.Bind, which parses the caller-supplied
// Content-Type before it looks at the body.
func TestBindContentTypeContinuationsStayBounded(t *testing.T) {
	const parts = 8000
	ct := continuationMediaType(parts)
	body := strings.NewReader(`{"user":"a","password":"b"}`)
	req := httptest.NewRequest(http.MethodPost, "/login", body)
	req.Header.Set("Content-Type", ct)

	var dst struct {
		User     string `json:"user"`
		Password string `json:"password"`
	}
	alloc := allocDuring(func() {
		_ = Bind(req, &dst)
	})
	if alloc > 1<<20 {
		t.Fatalf("Bind allocated %d bytes for a %d-byte Content-Type with %d RFC 2231 continuation parameters; want <= 1MiB", alloc, len(ct), parts)
	}
}

// TestQueryContentTypeContinuationsStayBounded is web.Context.parseForm, used by
// every handler that reads c.Query on a POST, PUT, or PATCH. ParseForm parses
// the Content-Type through net/http before it reads the body.
func TestQueryContentTypeContinuationsStayBounded(t *testing.T) {
	const parts = 8000
	ct := continuationMediaType(parts)
	// Force the media type parsePostForm actually switches on, with the same
	// unused continuation parameters attached.
	ct = "application/x-www-form-urlencoded" + ct[len("application/json"):]
	req := httptest.NewRequest(http.MethodPost, "/api/search?q=1", strings.NewReader("a=b"))
	req.Header.Set("Content-Type", ct)
	ctx := &Context{Req: req, Resp: NewResponseWriter(req.Method, httptest.NewRecorder())}

	alloc := allocDuring(func() {
		_ = ctx.Query("q")
	})
	if alloc > 1<<20 {
		t.Fatalf("Query allocated %d bytes parsing a %d-byte Content-Type; want <= 1MiB", alloc, len(ct))
	}
}

// TestMultipartDispositionContinuationsStayBounded covers mime/multipart.Reader,
// which parseForm reaches for multipart bodies via Request.ParseMultipartForm.
func TestMultipartDispositionContinuationsStayBounded(t *testing.T) {
	const parts = 4000
	var disp strings.Builder
	disp.WriteString(`form-data; name="field"`)
	for i := 0; i < parts; i++ {
		fmt.Fprintf(&disp, "; p%d*0=v", i)
	}
	var body strings.Builder
	body.WriteString("--bound\r\nContent-Disposition: ")
	body.WriteString(disp.String())
	body.WriteString("\r\n\r\nx\r\n--bound--\r\n")

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body.String()))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=bound")
	ctx := &Context{Req: req, Resp: NewResponseWriter(req.Method, httptest.NewRecorder())}

	alloc := allocDuring(func() {
		_ = ctx.Query("field")
	})
	if alloc > 1<<20 {
		t.Fatalf("multipart Query allocated %d bytes for a %d-byte Content-Disposition; want <= 1MiB", alloc, disp.Len())
	}
}

// TestReverseProxyResponseContentTypeStaysBounded covers httputil.ReverseProxy
// flush handling, which parses the upstream Content-Type. The router forward
// backend, the grafana.com proxy, and the plugin proxies serve through that type.
func TestReverseProxyResponseContentTypeStaysBounded(t *testing.T) {
	const parts = 8000
	ct := "text/event-stream" + continuationMediaType(parts)[len("application/json"):]
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ct)
		_, _ = w.Write([]byte("data: x\n\n"))
	}))
	t.Cleanup(upstream.Close)

	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(target) }}
	req := httptest.NewRequest(http.MethodGet, "http://grafana.example/apis/example", nil)
	rec := httptest.NewRecorder()

	alloc := allocDuring(func() {
		proxy.ServeHTTP(rec, req)
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("proxy status = %d, want 200", rec.Code)
	}
	if alloc > 1<<20 {
		t.Fatalf("ReverseProxy allocated %d bytes parsing a %d-byte upstream Content-Type; want <= 1MiB", alloc, len(ct))
	}
}

// legacyErrorJSON is a small document that makes encoding/json, under the
// legacy error semantics it always enables, build an error per invalid number.
// Each discarded error copies the long object key.
func legacyErrorJSON(numbers int) []byte {
	var in []byte
	in = append(in, `{"`...)
	in = append(in, bytes.Repeat([]byte("a"), 8<<10)...)
	in = append(in, `":[`...)
	for i := range numbers {
		if i > 0 {
			in = append(in, ',')
		}
		in = append(in, `1e999`...)
	}
	in = append(in, `]}`...)
	return in
}

// TestBindMapAnyJSONErrorsStayBounded is web.Bind into map[string]any, the shape
// PATCH /v1/sso-settings/{key} decodes. encoding/json reports one error and
// keeps decoding, allocating a fresh error for every later bad number.
func TestBindMapAnyJSONErrorsStayBounded(t *testing.T) {
	payload := append([]byte(`{"settings":`), legacyErrorJSON(12000)...)
	payload = append(payload, '}')
	req := httptest.NewRequest(http.MethodPatch, "/v1/sso-settings/github", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	var body struct {
		Settings map[string]any `json:"settings"`
	}
	alloc := allocDuring(func() {
		_ = Bind(req, &body)
	})
	if alloc > 1<<20 {
		t.Fatalf("Bind allocated %d bytes decoding a %d-byte JSON object of invalid numbers; want <= 1MiB", alloc, len(payload))
	}
}

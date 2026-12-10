package web

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// Query on a multipart POST or PUT parses the body through Request.ParseMultipartForm.
// A small unquoted field name is a substring of its Content-Disposition value, so the
// parsed form keeps the whole header while the memory budget only counts the name.
// These cases build distinct tiny names whose headers together exceed that budget
// (maxMemory plus the extra 10MiB ReadForm reserves). The headers are padding that
// is not trailing whitespace, which the MIME reader strips, and not quoted names,
// which are copied out of the header.
func TestQueryDoesNotRetainOversizedContentDisposition(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		for _, kind := range []string{"parameter", "spaces"} {
			t.Run(method+"/"+kind, func(t *testing.T) {
				before := liveHeap()
				ctx := parseOversizedDisposition(t, method, kind)
				retained := int64(liveHeap()) - int64(before)
				runtime.KeepAlive(ctx)

				// A fixed parser still returns the part values, and drops the padding.
				const retainedLimit = 1 << 20
				if retained > retainedLimit {
					t.Fatalf("Query retained %d bytes from oversized Content-Disposition headers, limit %d", retained, retainedLimit)
				}
			})
		}
	}
}

func parseOversizedDisposition(t *testing.T, method, kind string) *Context {
	t.Helper()

	const parts = 2
	// Each header stays under the per-part cap. Together they exceed
	// maxMemory + 10MiB, which is the budget ParseMultipartForm starts from.
	pad := int((MaxMemory+10<<20)/2) + (1 << 20)
	body := multipartBody(kind, parts, pad)

	req := httptest.NewRequest(method, "http://grafana.example/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=bnd")
	ctx := &Context{
		Req:  req,
		Resp: NewResponseWriter(method, httptest.NewRecorder()),
	}
	for i := 0; i < parts; i++ {
		name := fmt.Sprintf("p%d", i)
		if got := ctx.Query(name); got != fmt.Sprintf("v%d", i) {
			t.Fatalf("Query(%s) = %q, want %q", name, got, fmt.Sprintf("v%d", i))
		}
	}
	// Drop the raw body. A real connection does not keep those bytes after read.
	req.Body = nil
	req.GetBody = nil
	return ctx
}

func multipartBody(kind string, parts, pad int) []byte {
	var b bytes.Buffer
	for i := 0; i < parts; i++ {
		fmt.Fprintf(&b, "--bnd\r\nContent-Disposition: %s\r\n\r\nv%d\r\n", disposition(kind, i, pad), i)
	}
	b.WriteString("--bnd--\r\n")
	return b.Bytes()
}

func disposition(kind string, i, pad int) string {
	name := fmt.Sprintf("p%d", i)
	switch kind {
	case "parameter":
		return "form-data; name=" + name + "; x=" + strings.Repeat("b", pad)
	case "spaces":
		return "form-data; name=" + name + ";" + strings.Repeat(" ", pad) + "x=b"
	default:
		panic("unknown disposition kind " + kind)
	}
}

func liveHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

package vector_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search/embed"
	"github.com/grafana/grafana/pkg/storage/unified/search/embed/dashboard"
	"github.com/grafana/grafana/pkg/storage/unified/search/embed/embedder"
	"github.com/grafana/grafana/pkg/storage/unified/search/vector"

	_ "github.com/lib/pq"
)

// These values are obvious placeholders. They are not credentials.
const (
	vectorDBPasswordPlaceholder = "placeholder-not-a-secret"
	panelQueryMarker            = "panel-query-expression-marker"
)

// lib/pq v1.12.3 treats an SSL request reply of 'N' as "SSL is not supported"
// and falls back to cleartext only for sslmode=prefer. require stops there.
// A Postgres server that asks for cleartext password authentication is the
// path that writes the password onto the socket (AuthReqPassword).
const (
	pgSSLRequestCode = 80877103
	pgProtocol30     = 196608
)

func TestVectorDBSSLModeDefaultsToRequire(t *testing.T) {
	t.Parallel()

	cfg := vectorCfgFromINI(t, vectorINI(127, "127.0.0.1", false))
	require.Equal(t, "require", cfg.VectorDBSSLMode)
}

func TestShippedDefaultsDocumentVectorDBSSLModeRequire(t *testing.T) {
	t.Parallel()

	body, err := os.ReadFile(filepath.Join(repoRoot(t), "conf", "defaults.ini"))
	require.NoError(t, err)
	text := string(body)
	require.Contains(t, text, "[database_vector]")
	require.Regexp(t, `(?m)^db_sslmode\s*=\s*require\s*$`, text)
}

func TestLoadedDefaultsLeaveUnsetVectorSSLModeAtRequire(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	custom := filepath.Join(dir, "custom.ini")
	require.NoError(t, os.WriteFile(custom, []byte(vectorINI(1, "127.0.0.1", false)), 0o600))

	cfg := setting.NewCfg()
	err := cfg.Load(setting.CommandLineArgs{
		HomePath: repoRoot(t),
		Config:   custom,
	})
	require.NoError(t, err)
	require.True(t, cfg.EnableVectorBackend)
	require.Equal(t, "require", cfg.VectorDBSSLMode)
}

func TestExplicitVectorSSLModeDisableDoesNotDial(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	portNum, err := strconv.Atoi(port)
	require.NoError(t, err)

	dialed := make(chan struct{}, 1)
	go func() {
		_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
		conn, accErr := ln.Accept()
		if accErr != nil {
			return
		}
		dialed <- struct{}{}
		_ = conn.Close()
	}()

	cfg := vectorCfgFromINI(t, vectorINI(portNum, "127.0.0.1", true))
	_, err = vector.ProvideVectorBackend(cfg)

	select {
	case <-dialed:
		t.Fatal("vector backend dialed with db_sslmode disable and no insecure override")
	default:
	}
	require.Error(t, err)
}

func TestUnsetVectorSSLModeDoesNotExposePasswordOrPanelText(t *testing.T) {
	t.Parallel()

	capture, addr := startCleartextPostgres(t)
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	portNum, err := strconv.Atoi(port)
	require.NoError(t, err)

	cfg := vectorCfgFromINI(t, vectorINI(portNum, "127.0.0.1", false))
	require.Equal(t, "127.0.0.1", cfg.VectorDBHost)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	backend, err := vector.InitVectorBackend(ctx, cfg, false)
	if err == nil && backend != nil {
		items := extractPanelText(t)
		vectors, embedErr := embedder.NewBatchEmbedder(localEmbedder()).Embed(
			ctx, "org-1", "dashboards", 1, dashboard.New().Version(), items,
		)
		require.NoError(t, embedErr)
		require.Len(t, vectors, 1)
		require.Contains(t, vectors[0].Content, panelQueryMarker)
		require.Contains(t, vectors[0].Content, "Latency overview")
		require.Contains(t, vectors[0].Content, "panel description text")
		_ = backend.Upsert(ctx, vectors)
	}

	raw := capture.bytes()
	hasPassword := bytes.Contains(raw, []byte(vectorDBPasswordPlaceholder))
	hasPanel := bytes.Contains(raw, []byte(panelQueryMarker))
	if hasPassword || hasPanel {
		t.Fatalf("cleartext vector session exposed password=%v panelText=%v bytes=%d", hasPassword, hasPanel, len(raw))
	}
}

func extractPanelText(t *testing.T) []embed.Item {
	t.Helper()
	items, err := dashboard.New().Extract(context.Background(), &resourcepb.ResourceKey{
		Namespace: "org-1",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
		Name:      "dash-uid",
	}, []byte(`{
		"uid": "dash-uid",
		"title": "Latency overview",
		"panels": [{
			"id": 1,
			"title": "Request rate",
			"description": "panel description text",
			"targets": [{"refId": "A", "expr": "`+panelQueryMarker+`"}]
		}]
	}`), "")
	require.NoError(t, err)
	require.NotEmpty(t, items)
	return items
}

type localTextEmbedder struct{}

func (localTextEmbedder) EmbedText(_ context.Context, in embedder.EmbedTextInput) (embedder.EmbedTextOutput, error) {
	out := make([]embedder.Embedding, len(in.Texts))
	for i := range in.Texts {
		out[i] = embedder.Embedding{Dense: []float32{1}}
	}
	return embedder.EmbedTextOutput{Embeddings: out}, nil
}

func localEmbedder() embedder.Embedder {
	return embedder.Embedder{
		TextEmbedder: localTextEmbedder{},
		Model:        "local-test-model",
		VectorType:   embedder.VectorTypeDense,
		Metric:       embedder.CosineDistance,
		Dimensions:   1,
		Normalized:   true,
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "..", "..", ".."))
	require.NoError(t, err)
	return root
}

func vectorINI(port int, host string, explicitDisable bool) string {
	ssl := ""
	if explicitDisable {
		ssl = "db_sslmode = disable\n"
	}
	return "[unified_storage]\nvector_backend = true\n\n[database_vector]\n" +
		"db_host = " + host + "\n" +
		"db_port = " + strconv.Itoa(port) + "\n" +
		"db_name = vectordb\n" +
		"db_user = vector_user\n" +
		"db_password = " + vectorDBPasswordPlaceholder + "\n" +
		ssl
}

func vectorCfgFromINI(t *testing.T, iniText string) *setting.Cfg {
	t.Helper()
	cfg, err := setting.NewCfgFromBytes([]byte(iniText))
	require.NoError(t, err)
	require.True(t, cfg.EnableVectorBackend)
	return cfg
}

type captureBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *captureBuf) add(b []byte) {
	c.mu.Lock()
	_, _ = c.buf.Write(b)
	c.mu.Unlock()
}

func (c *captureBuf) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

func startCleartextPostgres(t *testing.T) (*captureBuf, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	cap := &captureBuf{}
	go func() {
		for {
			conn, accErr := ln.Accept()
			if accErr != nil {
				return
			}
			go servePostgres(conn, cap)
		}
	}()
	return cap, ln.Addr().String()
}

func servePostgres(conn net.Conn, cap *captureBuf) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	reader := &recordingReader{r: conn, cap: cap}

	isSSL, err := readStartup(reader, conn)
	if err != nil || isSSL {
		return
	}

	inTxn := false
	var (
		state queryState
		query string
	)
	for {
		typ, payload, err := readFrontend(reader)
		if err != nil {
			return
		}
		switch typ {
		case 'X':
			return
		case 'Q':
			q := strings.TrimRight(string(payload), "\x00")
			writeSimpleQuery(conn, q, &inTxn)
			state = stateIdle
		case 'P':
			_, query = parseStatement(payload)
			state = stateParsed
		case 'D':
			// Describe is answered together with the following Sync.
		case 'B', 'E':
			state = stateExecuting
		case 'C':
			_, _ = conn.Write(pgMsg('3', nil))
		case 'S':
			switch state {
			case stateParsed:
				writeParseResponse(conn, query, inTxn)
			case stateExecuting:
				writeExecuteResponse(conn, inTxn)
			default:
				writeReady(conn, inTxn)
			}
			state = stateIdle
		default:
			return
		}
	}
}

type queryState int

const (
	stateIdle queryState = iota
	stateParsed
	stateExecuting
)

type recordingReader struct {
	r   io.Reader
	cap *captureBuf
}

func (r *recordingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.cap.add(p[:n])
	}
	return n, err
}

func readStartup(r io.Reader, conn net.Conn) (sslRefused bool, err error) {
	var lenb [4]byte
	if _, err = io.ReadFull(r, lenb[:]); err != nil {
		return false, err
	}
	n := int(binary.BigEndian.Uint32(lenb[:]))
	if n < 8 || n > 64*1024 {
		return false, io.ErrUnexpectedEOF
	}
	rest := make([]byte, n-4)
	if _, err = io.ReadFull(r, rest); err != nil {
		return false, err
	}
	code := binary.BigEndian.Uint32(rest[:4])
	if n == 8 && code == pgSSLRequestCode {
		_, err = conn.Write([]byte{'N'})
		return true, err
	}
	if code != pgProtocol30 {
		return false, io.ErrUnexpectedEOF
	}
	// Ask for a cleartext password, then accept it. This is AuthReqPassword (3)
	// followed by AuthenticationOk (0).
	if _, err = conn.Write(pgMsg('R', putInt32(nil, 3))); err != nil {
		return false, err
	}
	typ, _, err := readFrontend(r)
	if err != nil {
		return false, err
	}
	if typ != 'p' {
		return false, io.ErrUnexpectedEOF
	}
	if _, err = conn.Write(pgMsg('R', putInt32(nil, 0))); err != nil {
		return false, err
	}
	writeReady(conn, false)
	return false, nil
}

func readFrontend(r io.Reader) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:5]))
	if n < 4 || n > 8*1024*1024 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	payload := make([]byte, n-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

func writeSimpleQuery(conn net.Conn, q string, inTxn *bool) {
	upper := strings.ToUpper(strings.TrimSpace(q))
	switch {
	case strings.HasPrefix(upper, "BEGIN"):
		*inTxn = true
		_, _ = conn.Write(pgMsg('C', cstring("BEGIN")))
		writeReady(conn, true)
	case strings.HasPrefix(upper, "COMMIT"):
		*inTxn = false
		_, _ = conn.Write(pgMsg('C', cstring("COMMIT")))
		writeReady(conn, false)
	case strings.HasPrefix(upper, "ROLLBACK"):
		*inTxn = false
		_, _ = conn.Write(pgMsg('C', cstring("ROLLBACK")))
		writeReady(conn, false)
	case strings.Contains(q, "embedding_collections"):
		_, _ = conn.Write(catalogRowDescription())
		_, _ = conn.Write(catalogDataRow())
		_, _ = conn.Write(pgMsg('C', cstring("SELECT 1")))
		writeReady(conn, *inTxn)
	default:
		_, _ = conn.Write(pgMsg('C', cstring("SELECT 0")))
		writeReady(conn, *inTxn)
	}
}

func writeParseResponse(conn net.Conn, query string, inTxn bool) {
	n := paramCount(query)
	body := putInt16(nil, n)
	for range n {
		body = putInt32(body, 25) // text oid
	}
	_, _ = conn.Write(pgMsg('1', nil))
	_, _ = conn.Write(pgMsg('t', body))
	_, _ = conn.Write(pgMsg('n', nil))
	writeReady(conn, inTxn)
}

func writeExecuteResponse(conn net.Conn, inTxn bool) {
	_, _ = conn.Write(pgMsg('2', nil))
	_, _ = conn.Write(pgMsg('C', cstring("INSERT 0 1")))
	writeReady(conn, inTxn)
}

func writeReady(conn net.Conn, inTxn bool) {
	status := byte('I')
	if inTxn {
		status = 'T'
	}
	_, _ = conn.Write(pgMsg('Z', []byte{status}))
}

func catalogRowDescription() []byte {
	body := putInt16(nil, 4)
	body = append(body, fieldDesc("group_name", 25)...)
	body = append(body, fieldDesc("resource", 25)...)
	body = append(body, fieldDesc("partition_key", 25)...)
	body = append(body, fieldDesc("is_external", 16)...)
	return pgMsg('T', body)
}

func catalogDataRow() []byte {
	body := putInt16(nil, 4)
	for _, col := range []string{"dashboard.grafana.app", "dashboards", "dashboards", "f"} {
		body = putInt32(body, len(col))
		body = append(body, col...)
	}
	return pgMsg('D', body)
}

func fieldDesc(name string, oid int) []byte {
	b := cstring(name)
	b = append(b, 0, 0, 0, 0, 0, 0)
	b = putInt32(b, oid)
	b = putInt16(b, -1)
	b = putInt32(b, -1)
	b = putInt16(b, 0)
	return b
}

func parseStatement(payload []byte) (string, string) {
	_, rest, ok := readCString(payload)
	if !ok {
		return "", ""
	}
	query, _, ok := readCString(rest)
	if !ok {
		return "", ""
	}
	return "", query
}

func readCString(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", b, false
	}
	return string(b[:i]), b[i+1:], true
}

var placeholderRE = regexp.MustCompile(`\$(\d+)`)

func paramCount(query string) int {
	maxN := 0
	for _, m := range placeholderRE.FindAllStringSubmatch(query, -1) {
		n, err := strconv.Atoi(m[1])
		if err == nil && n > maxN {
			maxN = n
		}
	}
	return maxN
}

func pgMsg(typ byte, payload []byte) []byte {
	buf := make([]byte, 5+len(payload))
	buf[0] = typ
	binary.BigEndian.PutUint32(buf[1:5], uint32(4+len(payload)))
	copy(buf[5:], payload)
	return buf
}

func putInt16(b []byte, n int) []byte {
	var x [2]byte
	binary.BigEndian.PutUint16(x[:], uint16(n))
	return append(b, x[:]...)
}

func putInt32(b []byte, n int) []byte {
	var x [4]byte
	binary.BigEndian.PutUint32(x[:], uint32(n))
	return append(b, x[:]...)
}

func cstring(s string) []byte {
	return append([]byte(s), 0)
}

package selfinstrumentation_test

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// These tests exercise the Faro collector that `make devenv sources=self-instrumentation`
// publishes, and the same collector in the frontend-service dev stack. They send an
// unauthenticated payload from a non-Grafana origin and require the collector to refuse
// it before Loki or Tempo stores anything. They fail while the shipped config accepts
// that payload.

const (
	evilOrigin   = "https://evil.example"
	lokiPushPath = "/loki/api/v1/push"
)

func TestMain(m *testing.M) {
	cleanup, err := startStores()
	if err != nil {
		fmt.Fprintln(os.Stderr, "store setup:", err)
		os.Exit(1)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

func TestSelfInstrumentationFaroCollectorRejectsUnauthenticatedClients(t *testing.T) {
	cfg := rewriteCollectorEndpoints(t, mustRead(t, filepath.Join(repoRoot(t), "devenv/docker/blocks/self-instrumentation/config.alloy")))
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.alloy")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	alloy := ensureTool(t, tool{
		version: "v1.10.0",
		repo:    "grafana/alloy",
		asset:   "alloy-linux-amd64.zip",
		kind:    kindZip,
		binary:  "alloy-linux-amd64",
		dest:    "alloy-v1.10.0",
	})
	stop := startAlloy(t, alloy, cfgPath, "--stability.level=experimental")
	defer stop()
	assertCollectorRefusesUnauthenticatedPayload(t)
}

func TestFrontendServiceFaroCollectorRejectsUnauthenticatedClients(t *testing.T) {
	src := filepath.Join(repoRoot(t), "devenv/frontend-service/configs/alloy")
	dst := t.TempDir()
	copyTree(t, src, dst, rewriteCollectorEndpoints)
	alloy := ensureTool(t, tool{
		version: "v1.19.2",
		repo:    "grafana/alloy",
		asset:   "alloy-linux-amd64.zip",
		kind:    kindZip,
		binary:  "alloy-linux-amd64",
		dest:    "alloy-v1.19.2",
	})
	stop := startAlloy(t, alloy, dst)
	defer stop()
	assertCollectorRefusesUnauthenticatedPayload(t)
}

func TestFaroPortIsPublishedOnlyOnLocalhost(t *testing.T) {
	root := repoRoot(t)
	files := []string{
		filepath.Join(root, "devenv/docker/blocks/self-instrumentation/docker-compose.yaml"),
		filepath.Join(root, "devenv/frontend-service/Tiltfile"),
	}
	for _, path := range files {
		body := mustRead(t, path)
		for _, line := range strings.Split(body, "\n") {
			if !strings.Contains(line, "12347") {
				continue
			}
			trimmed := strings.Trim(line, " \t-'\"`,")
			if strings.HasPrefix(trimmed, "127.0.0.1:") {
				continue
			}
			t.Errorf("%s publishes the Faro collector beyond localhost: %s", path, strings.TrimSpace(line))
		}
	}
}

func assertCollectorRefusesUnauthenticatedPayload(t *testing.T) {
	t.Helper()
	waitReady(t, "http://127.0.0.1:12347/-/ready")

	for _, ip := range nonLoopbackIPv4(t) {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "12347"), time.Second)
		if err == nil {
			conn.Close()
			t.Errorf("Faro collector accepted a TCP connection on non-loopback address %s:12347", ip)
		}
	}

	marker, traceID, payload := faroPayload(t)
	preflight := request(t, http.MethodOptions, "http://127.0.0.1:12347/collect", nil, map[string]string{
		"Origin":                         evilOrigin,
		"Access-Control-Request-Method":  "POST",
		"Access-Control-Request-Headers": "content-type",
	})
	if originAllowed(preflight) {
		t.Errorf("preflight from %s was allowed: %s, Access-Control-Allow-Origin=%q", evilOrigin, preflight.Status, preflight.Header.Get("Access-Control-Allow-Origin"))
	}

	resp := request(t, http.MethodPost, "http://127.0.0.1:12347/collect", strings.NewReader(payload), map[string]string{
		"Origin":       evilOrigin,
		"Content-Type": "application/json",
	})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusAccepted || originAllowed(resp) {
		t.Errorf("unauthenticated collect from %s was accepted: %s, Access-Control-Allow-Origin=%q, body=%q", evilOrigin, resp.Status, resp.Header.Get("Access-Control-Allow-Origin"), strings.TrimSpace(string(body)))
	}

	time.Sleep(3 * time.Second)
	if stored := lokiLines(t, marker); stored != "" {
		t.Errorf("Loki stored the unauthenticated Faro log: %s", stored)
	}
	if code, traceBody := tempoTrace(t, traceID); code == http.StatusOK && strings.Contains(traceBody, marker) {
		t.Errorf("Tempo stored the unauthenticated Faro trace: %s", traceBody)
	}
}

func originAllowed(resp *http.Response) bool {
	allowed := resp.Header.Get("Access-Control-Allow-Origin")
	return allowed == "*" || strings.EqualFold(allowed, evilOrigin)
}

func faroPayload(t *testing.T) (marker, traceID, payload string) {
	t.Helper()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	traceID = hex.EncodeToString(raw[:])
	spanID := hex.EncodeToString(raw[:8])
	marker = "open-faro-" + traceID
	payload = fmt.Sprintf(`{
		"logs": [{
			"message": %q,
			"level": "info",
			"timestamp": "2026-12-01T22:00:00Z"
		}],
		"traces": {
			"resourceSpans": [{
				"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "open-faro-probe"}}]},
				"scopeSpans": [{
					"spans": [{
						"traceId": %q,
						"spanId": %q,
						"name": %q,
						"startTimeUnixNano": "1764626400000000000",
						"endTimeUnixNano": "1764626401000000000"
					}]
				}]
			}]
		}
	}`, marker, traceID, spanID, marker)
	return marker, traceID, payload
}

func request(t *testing.T, method, url string, body io.Reader, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

func lokiLines(t *testing.T, marker string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:3100/loki/api/v1/query_range", nil)
	if err != nil {
		t.Fatal(err)
	}
	q := req.URL.Query()
	q.Set("query", fmt.Sprintf(`{service_name=~".+"} |= %q`, marker))
	q.Set("limit", "5")
	req.URL.RawQuery = q.Encode()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("loki query %s: %s", resp.Status, body)
	}
	if strings.Contains(string(body), marker) {
		return string(body)
	}
	return ""
}

func tempoTrace(t *testing.T, traceID string) (int, string) {
	t.Helper()
	resp, err := http.Get("http://127.0.0.1:3200/api/traces/" + traceID)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func waitReady(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			last = fmt.Errorf("%s returned %s", url, resp.Status)
		} else {
			last = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("collector did not become ready at %s: %v", url, last)
}

func nonLoopbackIPv4(t *testing.T) []string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil || ip.IsLoopback() {
				continue
			}
			out = append(out, ip.String())
		}
	}
	if len(out) == 0 {
		t.Fatal("no non-loopback IPv4 address available to check the collector bind address")
	}
	return out
}

func startAlloy(t *testing.T, bin, config string, extra ...string) func() {
	t.Helper()
	logf, err := os.Create(filepath.Join(t.TempDir(), "alloy.log"))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"run", config, "--storage.path=" + filepath.Join(t.TempDir(), "data"), "--server.http.listen-addr=127.0.0.1:12345"}
	args = append(args, extra...)
	cmd := exec.Command(bin, args...)
	cmd.Stdout = logf
	cmd.Stderr = logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		logf.Close()
	}
}

func startStores() (func(), error) {
	root, err := os.MkdirTemp("", "open-faro-stores-")
	if err != nil {
		return nil, err
	}
	lokiBin := fetchTool(tool{
		version: "v3.5.3",
		repo:    "grafana/loki",
		asset:   "loki-linux-amd64.zip",
		kind:    kindZip,
		binary:  "loki-linux-amd64",
		dest:    "loki-v3.5.3",
	})
	tempoBin := fetchTool(tool{
		version: "v2.8.1",
		repo:    "grafana/tempo",
		asset:   "tempo_2.8.1_linux_amd64.tar.gz",
		kind:    kindTarGz,
		binary:  "tempo",
		dest:    "tempo-v2.8.1",
	})
	lokiCfg := filepath.Join(root, "loki.yaml")
	if err := os.WriteFile(lokiCfg, []byte(lokiConfig(filepath.Join(root, "loki-data"))), 0o644); err != nil {
		return nil, err
	}
	tempoCfg := filepath.Join(root, "tempo.yaml")
	tempoSrc, err := os.ReadFile(filepath.Join(mustRepoRoot(), "devenv/docker/blocks/self-instrumentation/tempo.yaml"))
	if err != nil {
		return nil, err
	}
	tempoText := rewriteCollectorEndpoints(nil, string(tempoSrc))
	tempoText = strings.ReplaceAll(tempoText, "path: /var/tempo/generator/wal", "path: "+filepath.Join(root, "tempo/generator/wal"))
	tempoText = strings.ReplaceAll(tempoText, "path: /var/tempo/generator/traces", "path: "+filepath.Join(root, "tempo/generator/traces"))
	tempoText = strings.ReplaceAll(tempoText, "path: /var/tempo/wal", "path: "+filepath.Join(root, "tempo/wal"))
	tempoText = strings.ReplaceAll(tempoText, "path: /var/tempo/blocks", "path: "+filepath.Join(root, "tempo/blocks"))
	tempoText = strings.Replace(tempoText, "http_listen_port: 3200\n", "http_listen_port: 3200\n  grpc_listen_port: 19096\n", 1)
	if err := os.WriteFile(tempoCfg, []byte(tempoText), 0o644); err != nil {
		return nil, err
	}

	loki := exec.Command(lokiBin, "-config.file="+lokiCfg)
	tempo := exec.Command(tempoBin, "-config.file="+tempoCfg)
	lokiLog, _ := os.Create(filepath.Join(root, "loki.log"))
	tempoLog, _ := os.Create(filepath.Join(root, "tempo.log"))
	loki.Stdout, loki.Stderr = lokiLog, lokiLog
	tempo.Stdout, tempo.Stderr = tempoLog, tempoLog
	if err := loki.Start(); err != nil {
		return nil, err
	}
	if err := tempo.Start(); err != nil {
		_ = loki.Process.Kill()
		return nil, err
	}
	if err := waitHTTP("http://127.0.0.1:3100/ready", 40*time.Second); err != nil {
		tail, _ := os.ReadFile(lokiLog.Name())
		_ = loki.Process.Kill()
		_ = tempo.Process.Kill()
		return nil, fmt.Errorf("loki not ready: %w\n%s", err, tail)
	}
	if err := waitHTTP("http://127.0.0.1:3200/ready", 40*time.Second); err != nil {
		tail, _ := os.ReadFile(tempoLog.Name())
		_ = loki.Process.Kill()
		_ = tempo.Process.Kill()
		return nil, fmt.Errorf("tempo not ready: %w\n%s", err, tail)
	}
	return func() {
		_ = loki.Process.Kill()
		_ = tempo.Process.Kill()
		_, _ = loki.Process.Wait()
		_, _ = tempo.Process.Wait()
		lokiLog.Close()
		tempoLog.Close()
		os.RemoveAll(root)
	}, nil
}

func lokiConfig(dataDir string) string {
	return fmt.Sprintf(`auth_enabled: false

server:
  http_listen_port: 3100
  grpc_listen_port: 19095

common:
  instance_addr: 127.0.0.1
  path_prefix: %s
  storage:
    filesystem:
      chunks_directory: %s
      rules_directory: %s
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory

schema_config:
  configs:
    - from: 2020-10-24
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h

analytics:
  reporting_enabled: false
`, dataDir, filepath.Join(dataDir, "chunks"), filepath.Join(dataDir, "rules"))
}

func rewriteCollectorEndpoints(_ *testing.T, src string) string {
	src = strings.ReplaceAll(src, "http://loki:3100"+lokiPushPath, "http://127.0.0.1:3100"+lokiPushPath)
	src = strings.ReplaceAll(src, `endpoint = "tempo:4317"`, `endpoint = "127.0.0.1:4317"`)
	src = strings.ReplaceAll(src, `endpoint = "0.0.0.0:4317"`, `endpoint = "127.0.0.1:14317"`)
	src = strings.ReplaceAll(src, "endpoint: 'tempo:4317'", "endpoint: '127.0.0.1:4317'")
	return src
}

func copyTree(t *testing.T, src, dst string, rewrite func(*testing.T, string) string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		in := filepath.Join(src, entry.Name())
		out := filepath.Join(dst, entry.Name())
		if entry.IsDir() {
			if err := os.MkdirAll(out, 0o755); err != nil {
				t.Fatal(err)
			}
			copyTree(t, in, out, rewrite)
			continue
		}
		body := mustRead(t, in)
		if strings.HasSuffix(entry.Name(), ".alloy") {
			body = rewrite(t, body)
		}
		if err := os.WriteFile(out, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root := mustRepoRoot()
	if root == "" {
		t.Fatal("could not locate repo root")
	}
	return root
}

func mustRepoRoot() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return ""
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

const (
	kindZip = iota
	kindTarGz
)

type tool struct {
	version string
	repo    string
	asset   string
	kind    int
	binary  string
	dest    string
}

func ensureTool(t *testing.T, spec tool) string {
	t.Helper()
	path, err := fetchToolErr(spec)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func fetchTool(spec tool) string {
	path, err := fetchToolErr(spec)
	if err != nil {
		panic(err)
	}
	return path
}

func fetchToolErr(spec tool) (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	dir := filepath.Join(cache, "open-faro-collector-bins")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(dir, spec.dest)
	if st, err := os.Stat(dest); err == nil && st.Mode()&0o111 != 0 {
		return dest, nil
	}
	archivePath := filepath.Join(dir, spec.asset)
	url := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", spec.repo, spec.version, spec.asset)
	if _, err := os.Stat(archivePath); err != nil {
		if err := download(url, archivePath); err != nil {
			return "", err
		}
	}
	extracted := filepath.Join(dir, spec.binary)
	switch spec.kind {
	case kindZip:
		if err := unzipOne(archivePath, spec.binary, extracted); err != nil {
			return "", err
		}
	case kindTarGz:
		if err := untarOne(archivePath, spec.binary, extracted); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unknown archive kind")
	}
	if err := os.Chmod(extracted, 0o755); err != nil {
		return "", err
	}
	if extracted != dest {
		if err := os.Rename(extracted, dest); err != nil {
			return "", err
		}
	}
	return dest, nil
}

func download(url, dest string) error {
	client := &http.Client{Timeout: 3 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, resp.Body); err != nil {
		return err
	}
	return nil
}

func unzipOne(archivePath, name, dest string) error {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		if filepath.Base(f.Name) != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		out, err := os.Create(dest)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, rc)
		return err
	}
	return fmt.Errorf("%s not found in %s", name, archivePath)
}

func untarOne(archivePath, name, dest string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if filepath.Base(hdr.Name) != name || hdr.Typeflag != tar.TypeReg {
			continue
		}
		out, err := os.Create(dest)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, tr)
		return err
	}
	return fmt.Errorf("%s not found in %s", name, archivePath)
}

func waitHTTP(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			last = fmt.Errorf("%s", resp.Status)
		} else {
			last = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	return last
}

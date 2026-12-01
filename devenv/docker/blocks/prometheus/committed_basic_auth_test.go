package prometheus

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gogo/protobuf/proto"
	"github.com/golang/snappy"
	"github.com/prometheus/prometheus/prompb"
	"gopkg.in/yaml.v3"
)

// TestPrometheusDevenvBlockRejectsCommittedBasicAuth is the spec for the
// Prometheus devenv block's web and scrape credentials.
//
// make devenv sources=prometheus concatenates this block into a compose project
// and starts Prometheus with the block's command line. That process loads the
// web config and the scrape config from the image. Authentication has to reject
// every basic-auth password that is still committed in git, including the scrape
// config and comments next to the web users map. A password created when the
// block starts has to be the one Prometheus accepts for both instant queries and
// remote write, and that password has to live only in the runtime directory.
//
// When render-auth.sh exists in this directory, the test runs it with the runtime
// directory as its only argument after copying the files the Dockerfile ADDs.
// The script must write auth.env in that directory:
//
//	PROMETHEUS_USERNAME=...
//	PROMETHEUS_PASSWORD=...
//
// and leave web.yml and prometheus.yml there so Prometheus accepts that pair and
// no committed pair. The test fails while a committed pair still works.
func TestPrometheusDevenvBlockRejectsCommittedBasicAuth(t *testing.T) {
	repo := repoRoot(t)
	block := filepath.Join(repo, "devenv", "docker", "blocks", "prometheus")

	composePath := filepath.Join(repo, "devenv", "docker-compose.yaml")
	envPath := filepath.Join(repo, "devenv", ".env")
	confTmp := filepath.Join(repo, "devenv", "conf.tmp")
	t.Cleanup(func() {
		os.Remove(composePath)
		os.Remove(envPath)
		os.Remove(confTmp)
	})

	script := exec.Command("bash", "./create_docker_compose.sh", "prometheus")
	script.Dir = filepath.Join(repo, "devenv")
	if out, err := script.CombinedOutput(); err != nil {
		t.Fatalf("create_docker_compose.sh prometheus: %v\n%s", err, out)
	}
	composeBytes, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("read generated compose file: %v", err)
	}
	command, published := prometheusService(t, composeBytes)
	if !publishesContainerPort(published, "9090") {
		t.Fatalf("generated compose does not publish container port 9090, got %#v", published)
	}

	version := imageVersion(t, filepath.Join(block, "Dockerfile"))
	runtimeDir := t.TempDir()
	copyImageFiles(t, block, runtimeDir)
	authScript := filepath.Join(block, "render-auth.sh")
	if _, err := os.Stat(authScript); err == nil {
		gen := exec.Command("bash", authScript, runtimeDir)
		gen.Dir = block
		if out, err := gen.CombinedOutput(); err != nil {
			t.Fatalf("render-auth.sh: %v\n%s", err, redact(string(out), nil))
		}
	}

	dataDir := t.TempDir()
	port := freePort(t)
	args := prometheusArgs(command, runtimeDir, dataDir, port)
	bin := prometheusBinary(t, version)
	logBuf := &bytes.Buffer{}
	proc := exec.Command(bin, args...)
	proc.Stdout = logBuf
	proc.Stderr = logBuf
	if err := proc.Start(); err != nil {
		t.Fatalf("start prometheus: %v", err)
	}
	t.Cleanup(func() {
		if proc.Process != nil {
			_ = proc.Process.Kill()
			_, _ = proc.Process.Wait()
		}
	})

	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	if err := waitHTTP(base+"/-/ready", 45*time.Second); err != nil {
		t.Fatalf("prometheus did not listen: %v\n%s", err, redact(logBuf.String(), nil))
	}
	if strings.Contains(logBuf.String(), "0.0.0.0:9090") {
		t.Fatal("test harness left Prometheus on 0.0.0.0:9090")
	}

	tracked := trackedPairs(t, block)
	secrets := make([]string, 0, len(tracked)*2)
	for _, pair := range tracked {
		secrets = append(secrets, pair.user, pair.pass)
	}
	generated, hasGenerated := generatedPair(filepath.Join(runtimeDir, "auth.env"))
	if hasGenerated {
		secrets = append(secrets, generated.user, generated.pass)
	}

	unauthMetric := "devenv_block_unauth_probe"
	unauthWrite := postWrite(t, base, "", "", unauthMetric, 1)
	unauthQuery := getQuery(t, base, "", "", "up")
	if unauthQuery.status != http.StatusUnauthorized {
		t.Errorf("query without credentials: status %d, want 401", unauthQuery.status)
	}
	if unauthWrite.status != http.StatusUnauthorized {
		t.Errorf("remote write without credentials: status %d, want 401. body %s", unauthWrite.status, redact(unauthWrite.body, secrets))
	}

	accepted := 0
	for _, pair := range tracked {
		q := getQuery(t, base, pair.user, pair.pass, "up")
		w := postWrite(t, base, pair.user, pair.pass, "devenv_block_tracked_probe", 1)
		if q.status != http.StatusUnauthorized || w.status != http.StatusUnauthorized {
			accepted++
			stored := false
			if q.status == http.StatusOK || w.status != http.StatusUnauthorized {
				check := getQuery(t, base, pair.user, pair.pass, "devenv_block_tracked_probe")
				stored = check.status == http.StatusOK && strings.Contains(check.body, "devenv_block_tracked_probe")
			}
			t.Errorf("committed basic auth material was accepted (query %d, remote write %d, stored=%v)", q.status, w.status, stored)
		}
	}
	if accepted > 0 {
		t.Errorf("committed basic auth material authenticated %d tracked pair(s)", accepted)
	}

	if unauthWrite.status == http.StatusUnauthorized && (accepted > 0 || hasGenerated) {
		var reader cred
		if hasGenerated {
			reader = generated
		} else if len(tracked) > 0 {
			reader = tracked[0]
		}
		check := getQuery(t, base, reader.user, reader.pass, unauthMetric)
		if check.status == http.StatusOK && strings.Contains(check.body, unauthMetric) {
			t.Errorf("remote write was stored before authentication was refused")
		}
	}

	if !hasGenerated {
		t.Errorf("block did not write runtime auth.env with PROMETHEUS_USERNAME and PROMETHEUS_PASSWORD")
		return
	}
	if len(generated.pass) < 16 {
		t.Errorf("generated password length %d, want at least 16", len(generated.pass))
	}
	if where := trackedContains(t, repo, generated.pass); where != "" {
		t.Errorf("generated password appears in git-tracked file %s", where)
	}
	if where := trackedContains(t, repo, generated.user+":"+generated.pass); where != "" {
		t.Errorf("generated username and password appear together in git-tracked file %s", where)
	}

	q := getQuery(t, base, generated.user, generated.pass, "up")
	if q.status != http.StatusOK {
		t.Errorf("generated credential query status %d, want 200. body %s", q.status, redact(q.body, secrets))
	}
	const written = "devenv_block_generated_probe"
	w := postWrite(t, base, generated.user, generated.pass, written, 7)
	if w.status != http.StatusNoContent {
		t.Errorf("generated credential remote write status %d, want 204. body %s", w.status, redact(w.body, secrets))
	}
	stored := getQuery(t, base, generated.user, generated.pass, written)
	if stored.status != http.StatusOK || !strings.Contains(stored.body, written) || !strings.Contains(stored.body, `"7"`) {
		t.Errorf("remote write sample was not readable with the generated credential (status %d)", stored.status)
	}
}

type cred struct {
	user string
	pass string
}

type httpResult struct {
	status int
	body   string
}

func repoRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("git root: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func prometheusService(t *testing.T, compose []byte) (command string, ports []string) {
	t.Helper()
	var file struct {
		Services map[string]struct {
			Ports   []any `yaml:"ports"`
			Command any   `yaml:"command"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(compose, &file); err != nil {
		t.Fatalf("parse generated compose: %v", err)
	}
	svc, ok := file.Services["prometheus"]
	if !ok {
		t.Fatal("generated compose has no prometheus service")
	}
	for _, port := range svc.Ports {
		ports = append(ports, fmt.Sprint(port))
	}
	switch cmd := svc.Command.(type) {
	case string:
		command = cmd
	case []any:
		parts := make([]string, 0, len(cmd))
		for _, part := range cmd {
			parts = append(parts, fmt.Sprint(part))
		}
		command = strings.Join(parts, " ")
	default:
		t.Fatalf("prometheus command has type %T", svc.Command)
	}
	if !strings.Contains(command, "--web.config.file=") || !strings.Contains(command, "--web.enable-remote-write-receiver") {
		t.Fatalf("prometheus command does not load a web config and enable remote write: %s", command)
	}
	return command, ports
}

func publishesContainerPort(ports []string, want string) bool {
	for _, port := range ports {
		parts := strings.Split(port, ":")
		container := parts[len(parts)-1]
		container = strings.Split(container, "/")[0]
		if container == want {
			return true
		}
	}
	return false
}

func imageVersion(t *testing.T, dockerfile string) string {
	t.Helper()
	body, err := os.ReadFile(dockerfile)
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	match := regexp.MustCompile(`(?m)^FROM\s+prom/prometheus:v([0-9]+\.[0-9]+\.[0-9]+)\s*$`).FindSubmatch(body)
	if match == nil {
		t.Fatal("Dockerfile does not pin FROM prom/prometheus:vX.Y.Z")
	}
	return string(match[1])
}

func copyImageFiles(t *testing.T, block, runtimeDir string) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(block, "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	copied := 0
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "ADD" && fields[0] != "COPY" {
			continue
		}
		src := filepath.Join(block, fields[1])
		info, err := os.Stat(src)
		if err != nil || info.IsDir() {
			continue
		}
		in, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		dst := filepath.Join(runtimeDir, filepath.Base(src))
		if err := os.WriteFile(dst, in, 0o644); err != nil {
			t.Fatalf("copy %s: %v", src, err)
		}
		copied++
	}
	if copied == 0 {
		t.Fatal("Dockerfile did not ADD or COPY any config files")
	}
}

func prometheusArgs(command, runtimeDir, dataDir string, port int) []string {
	fields := strings.Fields(command)
	args := make([]string, 0, len(fields)+1)
	replacedListen := false
	for _, field := range fields {
		switch {
		case strings.HasPrefix(field, "--config.file="):
			args = append(args, "--config.file="+filepath.Join(runtimeDir, "prometheus.yml"))
		case strings.HasPrefix(field, "--web.config.file="):
			args = append(args, "--web.config.file="+filepath.Join(runtimeDir, "web.yml"))
		case strings.HasPrefix(field, "--storage.tsdb.path="):
			args = append(args, "--storage.tsdb.path="+dataDir)
		case strings.HasPrefix(field, "--web.listen-address="):
			args = append(args, fmt.Sprintf("--web.listen-address=127.0.0.1:%d", port))
			replacedListen = true
		case strings.HasPrefix(field, "--web.console.libraries="):
			if _, err := os.Stat(strings.TrimPrefix(field, "--web.console.libraries=")); err == nil {
				args = append(args, field)
			}
		case strings.HasPrefix(field, "--web.console.templates="):
			if _, err := os.Stat(strings.TrimPrefix(field, "--web.console.templates=")); err == nil {
				args = append(args, field)
			}
		default:
			args = append(args, field)
		}
	}
	if !replacedListen {
		args = append(args, fmt.Sprintf("--web.listen-address=127.0.0.1:%d", port))
	}
	return args
}

func prometheusBinary(t *testing.T, version string) string {
	t.Helper()
	if bin := os.Getenv("PROMETHEUS_BIN"); bin != "" {
		checkPrometheusVersion(t, bin, version)
		return bin
	}
	arch := runtime.GOARCH
	if arch == "amd64" || arch == "arm64" {
		// release asset names match GOARCH
	} else {
		t.Fatalf("no Prometheus release asset for %s", arch)
	}
	destDir := filepath.Join(os.TempDir(), "prometheus-block-test", version+"-"+arch)
	bin := filepath.Join(destDir, "prometheus")
	if _, err := os.Stat(bin); err == nil {
		checkPrometheusVersion(t, bin, version)
		return bin
	}
	asset := fmt.Sprintf("prometheus-%s.linux-%s.tar.gz", version, arch)
	downloadURL := fmt.Sprintf("https://github.com/prometheus/prometheus/releases/download/v%s/%s", version, asset)
	resp, err := http.Get(downloadURL)
	if err != nil {
		t.Fatalf("download Prometheus %s: %v", version, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download Prometheus %s: status %s", version, resp.Status)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatalf("gunzip Prometheus: %v", err)
	}
	defer gz.Close()
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	tr := tar.NewReader(gz)
	found := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		if filepath.Base(hdr.Name) != "prometheus" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		out, err := os.OpenFile(bin, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			t.Fatalf("create prometheus bin: %v", err)
		}
		if _, err := io.Copy(out, tr); err != nil {
			out.Close()
			t.Fatalf("write prometheus bin: %v", err)
		}
		if err := out.Close(); err != nil {
			t.Fatalf("close prometheus bin: %v", err)
		}
		found = true
		break
	}
	if !found {
		t.Fatalf("archive %s has no prometheus binary", asset)
	}
	checkPrometheusVersion(t, bin, version)
	return bin
}

func checkPrometheusVersion(t *testing.T, bin, version string) {
	t.Helper()
	out, err := exec.Command(bin, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("prometheus --version: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "version "+version) {
		t.Fatalf("prometheus binary is not %s:\n%s", version, out)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitHTTP(rawURL string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		resp, err := http.Get(rawURL)
		if err == nil {
			resp.Body.Close()
			return nil
		}
		last = err
		time.Sleep(200 * time.Millisecond)
	}
	return last
}

func trackedPairs(t *testing.T, block string) []cred {
	t.Helper()
	users := map[string]struct{}{}
	passes := map[string]struct{}{}
	entries, err := os.ReadDir(block)
	if err != nil {
		t.Fatal(err)
	}
	comment := regexp.MustCompile(`(?i)(username|password)\s*:\s*([^,\s#]+)`)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(block, entry.Name())
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range comment.FindAllSubmatch(body, -1) {
			kind := strings.ToLower(string(match[1]))
			value := string(match[2])
			if isBcrypt(value) || value == "" {
				continue
			}
			if kind == "username" {
				users[value] = struct{}{}
			} else {
				passes[value] = struct{}{}
			}
		}
		var node yaml.Node
		if err := yaml.Unmarshal(body, &node); err != nil {
			continue
		}
		collectYAML(&node, users, passes)
	}
	var pairs []cred
	seen := map[string]struct{}{}
	for user := range users {
		for pass := range passes {
			key := user + "\x00" + pass
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			pairs = append(pairs, cred{user: user, pass: pass})
		}
	}
	return pairs
}

func collectYAML(node *yaml.Node, users, passes map[string]struct{}) {
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			collectYAML(child, users, passes)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i]
			val := node.Content[i+1]
			if key.Value == "basic_auth_users" && val.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(val.Content); j += 2 {
					if name := val.Content[j].Value; name != "" {
						users[name] = struct{}{}
					}
				}
				continue
			}
			if val.Kind == yaml.ScalarNode {
				switch strings.ToLower(key.Value) {
				case "username":
					if val.Value != "" {
						users[val.Value] = struct{}{}
					}
				case "password":
					if val.Value != "" && !isBcrypt(val.Value) {
						passes[val.Value] = struct{}{}
					}
				}
			}
			collectYAML(val, users, passes)
		}
	}
}

func isBcrypt(value string) bool {
	return strings.HasPrefix(value, "$2a$") || strings.HasPrefix(value, "$2b$") || strings.HasPrefix(value, "$2y$")
}

func generatedPair(path string) (cred, bool) {
	file, err := os.Open(path)
	if err != nil {
		return cred{}, false
	}
	defer file.Close()
	vals := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"'`)
		vals[strings.TrimSpace(key)] = value
	}
	user := vals["PROMETHEUS_USERNAME"]
	pass := vals["PROMETHEUS_PASSWORD"]
	if user == "" || pass == "" {
		return cred{}, false
	}
	return cred{user: user, pass: pass}, true
}

func trackedContains(t *testing.T, repo, secret string) string {
	t.Helper()
	if secret == "" {
		return ""
	}
	out, err := exec.Command("git", "-C", repo, "ls-files", "-z").Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	needle := []byte(secret)
	for _, name := range bytes.Split(out, []byte{0}) {
		if len(name) == 0 {
			continue
		}
		path := filepath.Join(repo, string(name))
		info, err := os.Stat(path)
		if err != nil || info.IsDir() || info.Size() > 5<<20 {
			continue
		}
		body, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if bytes.Contains(body, needle) {
			return string(name)
		}
	}
	return ""
}

func getQuery(t *testing.T, base, user, pass, query string) httpResult {
	t.Helper()
	u := base + "/api/v1/query?query=" + url.QueryEscape(query)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	return do(t, req)
}

func postWrite(t *testing.T, base, user, pass, metric string, value float64) httpResult {
	t.Helper()
	body := writeRequest(t, metric, value)
	req, err := http.NewRequest(http.MethodPost, base+"/api/v1/write", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	return do(t, req)
}

func writeRequest(t *testing.T, metric string, value float64) []byte {
	t.Helper()
	msg := &prompb.WriteRequest{
		Timeseries: []prompb.TimeSeries{{
			Labels: []prompb.Label{{
				Name:  "__name__",
				Value: metric,
			}},
			Samples: []prompb.Sample{{
				Value:     value,
				Timestamp: time.Now().UnixMilli(),
			}},
		}},
	}
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal remote write: %v", err)
	}
	return snappy.Encode(nil, raw)
}

func do(t *testing.T, req *http.Request) httpResult {
	t.Helper()
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return httpResult{status: resp.StatusCode, body: string(body)}
}

func redact(text string, secrets []string) string {
	for _, secret := range secrets {
		if len(secret) < 4 {
			continue
		}
		text = strings.ReplaceAll(text, secret, "[redacted]")
	}
	return text
}

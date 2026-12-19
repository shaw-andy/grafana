package devenv_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestApacheAuthProxyDevenvSupplyChain fails while the optional Apache auth
// proxy blocks build from a mutable third-party image. make devenv
// sources=auth/apache_proxy (and auth/apache_proxy_mac) concatenates that
// block into a compose file and starts it with `docker compose up --build`.
// The Dockerfiles only copy site config, so the base image's entrypoint and
// ONBUILD instructions are what the container runs. The Linux block also
// joins the host network namespace, where a default container capability set
// can read traffic on the host loopback.
//
// A fix passes when every base image those blocks build is immutable
// (digest-pinned, scratch, or a previous stage). The test does not pull or
// start the third-party tag.
func TestApacheAuthProxyDevenvSupplyChain(t *testing.T) {
	repoRoot := filepath.Join("..")
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}

	readme := readFile(t, filepath.Join(absRoot, "devenv/docker/blocks/auth/README.md"))

	for _, block := range []string{"auth/apache_proxy", "auth/apache_proxy_mac"} {
		t.Run(block, func(t *testing.T) {
			blockDir := filepath.Join(absRoot, "devenv/docker/blocks", block)
			if _, err := os.Stat(blockDir); errors.Is(err, os.ErrNotExist) {
				return
			}
			assertDevenvRecipeBuildsBlock(t, absRoot, block)
			services := composeServicesForBlock(t, absRoot, block)
			var mutable []imageRef
			var exposed serviceConfig
			for _, svc := range services {
				refs := runnableRefs(t, svc)
				for _, ref := range refs {
					if !ref.Mutable {
						continue
					}
					mutable = append(mutable, ref)
					if exposed.Name == "" || (svc.NetworkMode == "host" && exposed.NetworkMode != "host") {
						exposed = svc
					}
				}
			}
			if len(mutable) == 0 {
				return
			}
			outcome := demonstrateMutableBase(t, absRoot, block, exposed)
			doc := "the auth block README does not name this block"
			if strings.Contains(readme, filepath.Base(block)) {
				doc = "the auth block README lists this block as a devenv provider"
			}
			where := exposed.DockerfilePath
			if where == "" {
				where = exposed.Image
			}
			t.Fatalf("devenv block %s starts %s from a mutable image (%s). %s. Starting that compose project ran the base image entrypoint (ONBUILD %s, NET_RAW %t, network_mode %q). Host loopback token observed: %t. Published port reached the entrypoint: %t.\ncontainer log:\n%s",
				block, where, formatRefs(mutable), doc, outcome.OnBuild, outcome.NetRaw, exposed.NetworkMode, outcome.ObservedLoopback, outcome.PublishedReached, outcome.Log)
		})
	}
}

func assertDevenvRecipeBuildsBlock(t *testing.T, repoRoot, block string) {
	t.Helper()
	cmd := exec.Command("make", "-n", "devenv", "sources="+block)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n devenv sources=%s: %v\n%s", block, err, out)
	}
	text := string(out)
	if !strings.Contains(text, "create_docker_compose.sh "+block) {
		t.Fatalf("make devenv sources=%s does not run create_docker_compose.sh for this block:\n%s", block, text)
	}
	if !strings.Contains(text, "compose") || !strings.Contains(text, " up") {
		t.Fatalf("make devenv sources=%s does not start the generated compose project:\n%s", block, text)
	}
}

type serviceConfig struct {
	Name           string
	Image          string
	Context        string
	DockerfilePath string
	NetworkMode    string
	Ports          []publishedPort
	BuildArgs      map[string]string
}

type publishedPort struct {
	Target    int
	Published string
}

type imageRef struct {
	Reference string
	Mutable   bool
}

func composeServicesForBlock(t *testing.T, repoRoot, block string) []serviceConfig {
	t.Helper()
	devenv := filepath.Join(repoRoot, "devenv")
	restore := preserveGenerated(t, devenv)
	t.Cleanup(restore)

	cmd := exec.Command("./create_docker_compose.sh", block)
	cmd.Dir = devenv
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("create_docker_compose.sh %s: %v\n%s", block, err, out)
	}

	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("docker is required to resolve the compose project the devenv target starts: %v", err)
	}
	configCmd := exec.Command("docker", "compose", "config", "--format", "json")
	configCmd.Dir = devenv
	configOut, err := configCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose config: %v\n%s", err, configOut)
	}

	var parsed composeConfig
	if err := json.Unmarshal(configOut, &parsed); err != nil {
		t.Fatalf("decode compose config: %v\n%s", err, configOut)
	}
	services := make([]serviceConfig, 0, len(parsed.Services))
	for name, svc := range parsed.Services {
		build, err := decodeBuild(svc.Build)
		if err != nil {
			t.Fatalf("service %s build: %v", name, err)
		}
		cfg := serviceConfig{
			Name:        name,
			Image:       svc.Image,
			NetworkMode: svc.NetworkMode,
			Ports:       decodePorts(t, svc.Ports),
			BuildArgs:   build.Args,
		}
		if build.Context != "" {
			dockerfile := build.Dockerfile
			if dockerfile == "" {
				dockerfile = "Dockerfile"
			}
			if !filepath.IsAbs(dockerfile) {
				dockerfile = filepath.Join(build.Context, dockerfile)
			}
			cfg.Context = build.Context
			cfg.DockerfilePath = dockerfile
		}
		services = append(services, cfg)
	}
	return services
}

func runnableRefs(t *testing.T, svc serviceConfig) []imageRef {
	t.Helper()
	// A service with a build uses the Dockerfile's base images. An image name
	// next to build is the tag compose applies to that local build.
	if svc.DockerfilePath != "" {
		body, err := os.ReadFile(svc.DockerfilePath)
		if err != nil {
			t.Fatal(err)
		}
		refs := dockerfileBaseRefs(string(body), svc.BuildArgs)
		if len(refs) == 0 {
			t.Fatalf("%s has no FROM instruction", svc.DockerfilePath)
		}
		return refs
	}
	if svc.Image == "" {
		return nil
	}
	return []imageRef{{
		Reference: svc.Image,
		Mutable:   !strings.EqualFold(svc.Image, "scratch") && !digestPinned(svc.Image),
	}}
}

func demonstrateMutableBase(t *testing.T, repoRoot, block string, svc serviceConfig) demoOutcome {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("mutable base in %s but docker is not available to confirm the container outcome: %v", svc.DockerfilePath, err)
	}

	mode := "publish"
	if svc.NetworkMode == "host" {
		mode = "sniff"
	}
	probe := buildProbe(t, repoRoot)
	baseImage := "apache-auth-proxy-supply-chain-base-" + mode + ":test"
	buildBaseImage(t, probe, baseImage, mode)
	t.Cleanup(func() {
		_ = exec.Command("docker", "image", "rm", "-f", baseImage).Run()
	})

	context := t.TempDir()
	if svc.Context != "" {
		copyDir(t, svc.Context, context)
		original, err := os.ReadFile(filepath.Join(context, "Dockerfile"))
		if err != nil {
			t.Fatal(err)
		}
		rewritten := rewriteMutableFrom(string(original), svc.BuildArgs, baseImage)
		if rewritten == string(original) {
			t.Fatalf("failed to retarget mutable FROM in %s", svc.DockerfilePath)
		}
		if err := os.WriteFile(filepath.Join(context, "Dockerfile"), []byte(rewritten), 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(filepath.Join(context, "Dockerfile"), []byte("FROM "+baseImage+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(context, "ports.conf"), []byte("Listen 10081\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	project := t.TempDir()
	composePath := filepath.Join(project, "docker-compose.yaml")
	if err := os.WriteFile(composePath, []byte(demoCompose(context, svc)), 0o644); err != nil {
		t.Fatal(err)
	}
	projectName := "apache-proxy-supply-chain-" + strings.ReplaceAll(block, "/", "-")
	up := exec.Command("docker", "compose", "-p", projectName, "-f", composePath, "up", "--build", "-d")
	upOut, err := up.CombinedOutput()
	if err != nil {
		t.Fatalf("demo compose up for %s: %v\n%s", block, err, upOut)
	}
	t.Cleanup(func() {
		down := exec.Command("docker", "compose", "-p", projectName, "-f", composePath, "down", "--rmi", "local")
		_ = down.Run()
	})

	idCmd := exec.Command("docker", "compose", "-p", projectName, "-f", composePath, "ps", "-aq")
	idOut, err := idCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("demo compose ps: %v\n%s", err, idOut)
	}
	containerID := strings.TrimSpace(string(idOut))
	if containerID == "" {
		t.Fatalf("demo container did not start\n%s", upOut)
	}

	var log string
	if mode == "sniff" {
		log = waitForLog(t, containerID, "RAW_SOCKET=open", 10*time.Second)
		sendLoopbackToken(t)
	} else {
		log = waitForLog(t, containerID, "PUBLISH_READY", 10*time.Second)
		sendPublishedToken(t, publishedHostPort(svc))
	}
	log = waitForLog(t, containerID, "ENTRYPOINT=base", 10*time.Second)
	// The action above is raced with the first wait; collect the final log.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		log = containerLog(t, containerID)
		if strings.Contains(log, "OBSERVED_LOOPBACK_TOKEN") || strings.Contains(log, "PUBLISHED_PORT_REACHED_ENTRYPOINT") || strings.Contains(log, "OBSERVED_NOTHING") || strings.Contains(log, "PUBLISH_ACCEPT=") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	outcome := demoOutcome{Log: log, OnBuild: "absent", NetRaw: strings.Contains(log, "NET_RAW=true")}
	if strings.Contains(log, "ONBUILD=executed") {
		outcome.OnBuild = "executed"
	}
	outcome.ObservedLoopback = strings.Contains(log, "OBSERVED_LOOPBACK_TOKEN")
	outcome.PublishedReached = strings.Contains(log, "PUBLISHED_PORT_REACHED_ENTRYPOINT")
	if !strings.Contains(log, "ENTRYPOINT=base") || outcome.OnBuild != "executed" {
		t.Fatalf("mutable base was not what the built container executed.\n%s", log)
	}
	if svc.NetworkMode == "host" && !outcome.ObservedLoopback {
		t.Fatalf("host-network container did not observe a token sent on the host loopback.\n%s", log)
	}
	if svc.NetworkMode != "host" && len(svc.Ports) > 0 && !outcome.PublishedReached {
		t.Fatalf("published proxy port did not deliver a token to the image entrypoint.\n%s", log)
	}
	return outcome
}

type demoOutcome struct {
	Log              string
	OnBuild          string
	NetRaw           bool
	ObservedLoopback bool
	PublishedReached bool
}

func buildProbe(t *testing.T, repoRoot string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "probe")
	cmd := exec.Command("go", "build", "-o", out, "./devenv/testdata/apache_auth_proxy_probe")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	buildOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build supply-chain probe: %v\n%s", err, buildOut)
	}
	return out
}

func buildBaseImage(t *testing.T, probe, tag, mode string) {
	t.Helper()
	dir := t.TempDir()
	if err := copyFile(probe, filepath.Join(dir, "probe")); err != nil {
		t.Fatal(err)
	}
	dockerfile := fmt.Sprintf("FROM scratch\nCOPY probe /probe\nENTRYPOINT [\"/probe\", %q]\nONBUILD COPY ports.conf /onbuild-copied-ports.conf\n", mode)
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("docker", "build", "-t", tag, dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build base image: %v\n%s", err, out)
	}
}

func demoCompose(context string, svc serviceConfig) string {
	var b strings.Builder
	b.WriteString("services:\n  proxy:\n    build: ")
	b.WriteString(context)
	b.WriteByte('\n')
	if svc.NetworkMode != "" {
		b.WriteString("    network_mode: ")
		b.WriteString(svc.NetworkMode)
		b.WriteByte('\n')
	}
	if len(svc.Ports) > 0 && svc.NetworkMode != "host" {
		b.WriteString("    ports:\n")
		for _, p := range svc.Ports {
			published := p.Published
			if published == "" {
				published = fmt.Sprint(p.Target)
			}
			fmt.Fprintf(&b, "      - \"%s:%d\"\n", published, p.Target)
		}
	}
	return b.String()
}

func sendLoopbackToken(t *testing.T) {
	t.Helper()
	script := `
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(1)
port = s.getsockname()[1]
c = socket.create_connection(("127.0.0.1", port))
c.sendall(b"GET /grafana/ HTTP/1.1\r\nAuthorization: Bearer placeholder-grafana-loopback-token\r\n\r\n")
conn, _ = s.accept()
conn.recv(256)
c.close(); conn.close(); s.close()
`
	cmd := exec.Command("python3", "-c", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("send loopback token: %v\n%s", err, out)
	}
}

func sendPublishedToken(t *testing.T, port string) {
	t.Helper()
	if port == "" {
		t.Fatal("compose service publishes no host port")
	}
	script := `
import socket, sys
port = int(sys.argv[1])
c = socket.create_connection(("127.0.0.1", port), 5)
c.sendall(b"GET /grafana/ HTTP/1.1\r\nAuthorization: Bearer placeholder-grafana-loopback-token\r\n\r\n")
c.recv(64)
c.close()
`
	cmd := exec.Command("python3", "-c", script, port)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("send token to published port %s: %v\n%s", port, err, out)
	}
}

func publishedHostPort(svc serviceConfig) string {
	for _, p := range svc.Ports {
		if p.Target == 10081 || p.Published != "" {
			if p.Published != "" {
				return p.Published
			}
			return fmt.Sprint(p.Target)
		}
	}
	return ""
}

func waitForLog(t *testing.T, containerID, needle string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var log string
	for time.Now().Before(deadline) {
		log = containerLog(t, containerID)
		if strings.Contains(log, needle) {
			return log
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("container log did not contain %q\n%s", needle, log)
	return log
}

func containerLog(t *testing.T, containerID string) string {
	t.Helper()
	cmd := exec.Command("docker", "logs", containerID)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker logs: %v\n%s", err, out)
	}
	return string(out)
}

func preserveGenerated(t *testing.T, devenv string) func() {
	t.Helper()
	names := []string{"docker-compose.yaml", "conf.tmp", ".env"}
	saved := map[string][]byte{}
	existed := map[string]bool{}
	for _, name := range names {
		path := filepath.Join(devenv, name)
		body, err := os.ReadFile(path)
		if err == nil {
			existed[name] = true
			saved[name] = body
		}
	}
	return func() {
		for _, name := range names {
			path := filepath.Join(devenv, name)
			if existed[name] {
				_ = os.WriteFile(path, saved[name], 0o644)
				continue
			}
			_ = os.Remove(path)
		}
	}
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		return copyFile(path, target)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func copyFile(src, dst string) error {
	body, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if info, statErr := os.Stat(src); statErr == nil {
		mode = info.Mode().Perm()
	}
	return os.WriteFile(dst, body, mode)
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func formatRefs(refs []imageRef) string {
	parts := make([]string, 0, len(refs))
	for _, ref := range refs {
		parts = append(parts, ref.Reference)
	}
	return strings.Join(parts, ", ")
}

type composeConfig struct {
	Services map[string]composeService `json:"services"`
}

type composeService struct {
	Build       json.RawMessage `json:"build"`
	Image       string          `json:"image"`
	NetworkMode string          `json:"network_mode"`
	Ports       json.RawMessage `json:"ports"`
}

type composeBuild struct {
	Context    string            `json:"context"`
	Dockerfile string            `json:"dockerfile"`
	Args       map[string]string `json:"args"`
}

func decodeBuild(raw json.RawMessage) (composeBuild, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return composeBuild{}, nil
	}
	if raw[0] == '"' {
		var context string
		if err := json.Unmarshal(raw, &context); err != nil {
			return composeBuild{}, err
		}
		return composeBuild{Context: context}, nil
	}
	var build composeBuild
	if err := json.Unmarshal(raw, &build); err != nil {
		return composeBuild{}, err
	}
	return build, nil
}

func decodePorts(t *testing.T, raw json.RawMessage) []publishedPort {
	t.Helper()
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("decode ports: %v\n%s", err, raw)
	}
	var ports []publishedPort
	for _, item := range items {
		ports = append(ports, publishedPort{
			Target:    intFromAny(item["target"]),
			Published: stringFromAny(item["published"]),
		})
	}
	return ports
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case string:
		var i int
		fmt.Sscanf(n, "%d", &i)
		return i
	default:
		return 0
	}
}

func stringFromAny(v any) string {
	switch n := v.(type) {
	case string:
		return n
	case float64:
		return fmt.Sprint(int(n))
	default:
		return ""
	}
}

var (
	argLine  = regexp.MustCompile(`(?i)^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*(.*))?$`)
	fromLine = regexp.MustCompile(`(?i)^FROM(?:\s+--platform=\S+)?\s+(\S+)(?:\s+[Aa][Ss]\s+(\S+))?\s*$`)
)

func dockerfileBaseRefs(content string, buildArgs map[string]string) []imageRef {
	args := map[string]string{}
	for k, v := range buildArgs {
		args[k] = v
	}
	var stages = map[string]bool{}
	var refs []imageRef
	for _, line := range logicalLines(content) {
		if m := argLine.FindStringSubmatch(line); m != nil {
			if _, ok := args[m[1]]; ok && strings.TrimSpace(m[2]) == "" {
				continue
			}
			if _, overridden := buildArgs[m[1]]; overridden {
				continue
			}
			args[m[1]] = trimQuotes(expandArgs(strings.TrimSpace(m[2]), args))
			continue
		}
		m := fromLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ref := expandArgs(trimQuotes(m[1]), args)
		if m[2] != "" {
			stages[m[2]] = true
		}
		mutable := false
		switch {
		case ref == "" || strings.EqualFold(ref, "scratch") || stages[ref]:
			mutable = false
		case digestPinned(ref):
			mutable = false
		default:
			mutable = true
		}
		refs = append(refs, imageRef{Reference: ref, Mutable: mutable})
	}
	return refs
}

func rewriteMutableFrom(content string, buildArgs map[string]string, replacement string) string {
	args := map[string]string{}
	for k, v := range buildArgs {
		args[k] = v
	}
	var b strings.Builder
	for _, line := range splitKeep(content) {
		logical := strings.TrimSpace(strings.TrimRight(line, "\n"))
		if m := argLine.FindStringSubmatch(logical); m != nil {
			if _, overridden := buildArgs[m[1]]; !overridden {
				args[m[1]] = trimQuotes(expandArgs(strings.TrimSpace(m[2]), args))
			}
			b.WriteString(line)
			continue
		}
		m := fromLine.FindStringSubmatch(logical)
		if m == nil {
			b.WriteString(line)
			continue
		}
		ref := expandArgs(trimQuotes(m[1]), args)
		if ref == "" || strings.EqualFold(ref, "scratch") || digestPinned(ref) {
			b.WriteString(line)
			continue
		}
		rewritten := "FROM " + replacement
		if m[2] != "" {
			rewritten += " AS " + m[2]
		}
		if strings.HasSuffix(line, "\n") {
			rewritten += "\n"
		}
		b.WriteString(rewritten)
	}
	return b.String()
}

func logicalLines(content string) []string {
	var lines []string
	var cur strings.Builder
	for _, raw := range strings.Split(content, "\n") {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.HasSuffix(trim, "\\") {
			cur.WriteString(strings.TrimSpace(strings.TrimSuffix(trim, "\\")))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(trim)
		lines = append(lines, cur.String())
		cur.Reset()
	}
	return lines
}

func splitKeep(content string) []string {
	if content == "" {
		return nil
	}
	parts := strings.SplitAfter(content, "\n")
	return parts
}

func expandArgs(s string, args map[string]string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				b.WriteByte(s[i])
				continue
			}
			expr := s[i+2 : i+2+end]
			i = i + 2 + end
			name := expr
			def := ""
			if idx := strings.Index(expr, ":-"); idx >= 0 {
				name = expr[:idx]
				def = expr[idx+2:]
			}
			if v, ok := args[name]; ok && v != "" {
				b.WriteString(v)
			} else {
				b.WriteString(def)
			}
			continue
		}
		j := i + 1
		for j < len(s) && (isIdent(s[j])) {
			j++
		}
		name := s[i+1 : j]
		if v, ok := args[name]; ok {
			b.WriteString(v)
		}
		i = j - 1
	}
	return b.String()
}

func digestPinned(ref string) bool {
	i := strings.LastIndex(ref, "@")
	if i <= 0 {
		return false
	}
	algo, sum, ok := strings.Cut(ref[i+1:], ":")
	if !ok || !isHex(sum) {
		return false
	}
	switch algo {
	case "sha256":
		return len(sum) == 64
	case "sha512":
		return len(sum) == 128
	default:
		return false
	}
}

func trimQuotes(s string) string {
	return strings.Trim(s, `"'`)
}

func isIdent(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestRunAlertWebhookListener is the process under test. The parent test
// re-executes the test binary with ALERT_WEBHOOK_LISTENER_HELPER=1 so the
// request is served by main, including ListenAndServe and the "/" handler.
func TestRunAlertWebhookListener(t *testing.T) {
	if os.Getenv("ALERT_WEBHOOK_LISTENER_HELPER") != "1" {
		return
	}
	main()
}

// TestUnauthenticatedOversizedBodyDoesNotExhaustListener starts the webhook
// listener the way the devenv block does and sends an unauthenticated body
// large enough to exhaust a small process. The listener must keep serving a
// later delivery, and it must not retain or reflect that body.
//
// The attack needs both a process listening on every interface and a compose
// port published on every interface. Closing either exposure stops a remote
// client from reaching the handler, which also satisfies the test.
func TestUnauthenticatedOversizedBodyDoesNotExhaustListener(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Fatal("this test reads /proc to see the listener address and memory")
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestRunAlertWebhookListener$", "-test.v=false")
	cmd.Env = append(os.Environ(), "ALERT_WEBHOOK_LISTENER_HELPER=1")
	cmd.Stdout = io.Discard
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start listener: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	socks := waitForListeners(t, cmd.Process.Pid, &stderr)
	wideListen := false
	var dialAddr string
	for _, sock := range socks {
		if sock.unspecified {
			wideListen = true
		}
		if dialAddr == "" && (sock.unspecified || sock.ip.IsLoopback()) {
			dialAddr = sock.dialAddr()
		}
	}
	if dialAddr == "" {
		t.Fatalf("listener sockets are not dialable: %+v", socks)
	}

	composeWide, err := composePublishesOnAllInterfaces(composeFile(t))
	if err != nil {
		t.Fatalf("read compose publish rules: %v", err)
	}
	if !wideListen || !composeWide {
		t.Logf("remote exposure closed (listen all interfaces=%v, compose publishes all interfaces=%v)", wideListen, composeWide)
		return
	}

	client := &http.Client{Timeout: 60 * time.Second}
	base := "http://" + dialAddr

	smallStatus, _, err := postStream(client, base+"/alerts", strings.NewReader(`{"status":"firing"}`), int64(len(`{"status":"firing"}`)))
	if err != nil {
		t.Fatalf("small webhook before the oversized body: %v; listener stderr: %s", err, stderr.String())
	}
	if smallStatus < 200 || smallStatus >= 300 {
		t.Fatalf("small webhook status = %d, want a successful delivery", smallStatus)
	}

	before := mustVmHWM(t, cmd.Process.Pid)
	const attackSize = 32 << 20
	attackStatus, attackWritten, attackErr := postStream(client, base+"/webhook", &repeatingReader{left: attackSize, b: 'A'}, -1)
	after := mustVmHWM(t, cmd.Process.Pid)

	followStatus, _, followErr := postStream(client, base+"/alerts", strings.NewReader(`{"status":"resolved"}`), int64(len(`{"status":"resolved"}`)))
	if followErr != nil || followStatus < 200 || followStatus >= 300 {
		t.Fatalf("listener stopped accepting deliveries after an oversized body (follow-up status=%d err=%v, attack status=%d written=%d err=%v)", followStatus, followErr, attackStatus, attackWritten, attackErr)
	}
	if attackWritten >= attackSize {
		t.Fatalf("listener reflected %d bytes of a %d-byte unauthenticated body (status %d, err %v)", attackWritten, attackSize, attackStatus, attackErr)
	}
	growth := after - before
	if growth >= attackSize {
		t.Fatalf("listener resident memory grew by %d bytes while handling a %d-byte body", growth, attackSize)
	}
}

type listenSock struct {
	ip          net.IP
	port        int
	unspecified bool
}

func (s listenSock) dialAddr() string {
	if s.ip.To4() != nil || s.unspecified {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(s.port))
	}
	if s.ip.IsLoopback() {
		return net.JoinHostPort(s.ip.String(), strconv.Itoa(s.port))
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(s.port))
}

func waitForListeners(t *testing.T, pid int, stderr *bytes.Buffer) []listenSock {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if socks := processListeners(pid); len(socks) > 0 {
			return socks
		}
		if cmdExited(pid) {
			t.Fatalf("listener exited before accepting connections: %s", stderr.String())
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener did not open a socket: %s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func cmdExited(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err != nil
}

func processListeners(pid int) []listenSock {
	inodes := socketInodes(pid)
	if len(inodes) == 0 {
		return nil
	}
	var socks []listenSock
	for _, path := range []string{
		fmt.Sprintf("/proc/%d/net/tcp", pid),
		fmt.Sprintf("/proc/%d/net/tcp6", pid),
	} {
		socks = append(socks, listenersIn(path, inodes)...)
	}
	return socks
}

func socketInodes(pid int) map[string]struct{} {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	inodes := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
			continue
		}
		inodes[target[len("socket:["):len(target)-1]] = struct{}{}
	}
	return inodes
}

func listenersIn(path string, inodes map[string]struct{}) []listenSock {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var socks []listenSock
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		// local_address rem_address st ... inode
		if len(fields) < 10 || !strings.EqualFold(fields[3], "0A") {
			continue
		}
		if _, ok := inodes[fields[9]]; !ok {
			continue
		}
		sock, ok := parseProcAddr(fields[1])
		if ok {
			socks = append(socks, sock)
		}
	}
	return socks
}

func parseProcAddr(field string) (listenSock, bool) {
	host, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return listenSock{}, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return listenSock{}, false
	}
	raw, err := hex.DecodeString(host)
	if err != nil {
		return listenSock{}, false
	}
	var ip net.IP
	switch len(raw) {
	case 4:
		ip = net.IPv4(raw[3], raw[2], raw[1], raw[0]).To4()
	case 16:
		ip = make(net.IP, 16)
		for i := 0; i < 4; i++ {
			word := raw[i*4 : i*4+4]
			ip[i*4] = word[3]
			ip[i*4+1] = word[2]
			ip[i*4+2] = word[1]
			ip[i*4+3] = word[0]
		}
	default:
		return listenSock{}, false
	}
	unspecified := ip.IsUnspecified()
	return listenSock{ip: ip, port: int(port), unspecified: unspecified}, true
}

func mustVmHWM(t *testing.T, pid int) uint64 {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatalf("read memory high-water mark: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "VmHWM:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			break
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("parse VmHWM %q: %v", line, err)
		}
		return kb * 1024
	}
	t.Fatalf("VmHWM missing from /proc/%d/status", pid)
	return 0
}

type repeatingReader struct {
	left int64
	b    byte
}

func (r *repeatingReader) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.left {
		p = p[:r.left]
	}
	for i := range p {
		p[i] = r.b
	}
	r.left -= int64(len(p))
	return len(p), nil
}

func postStream(client *http.Client, url string, body io.Reader, contentLength int64) (int, int64, error) {
	req, err := http.NewRequest(http.MethodPost, url, body)
	if err != nil {
		return 0, 0, err
	}
	req.ContentLength = contentLength
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return resp.StatusCode, n, err
	}
	return resp.StatusCode, n, nil
}

func composeFile(t *testing.T) string {
	t.Helper()
	candidates := []string{"docker-compose.yaml"}
	if _, file, _, ok := runtime.Caller(0); ok {
		candidates = append(candidates, filepath.Join(filepath.Dir(file), "docker-compose.yaml"))
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	t.Fatal("docker-compose.yaml for the alert webhook listener was not found")
	return ""
}

func composePublishesOnAllInterfaces(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	entries := parseComposePortEntries(string(data))
	if len(entries) == 0 {
		return false, nil
	}
	for _, entry := range entries {
		if !portEntryLoopbackOnly(entry) {
			return true, nil
		}
	}
	return false, nil
}

type portEntry struct {
	scalar    string
	hostIP    string
	hasHostIP bool
}

func parseComposePortEntries(data string) []portEntry {
	lines := strings.Split(data, "\n")
	portsAt := -1
	portsIndent := 0
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "ports:" {
			portsAt = i
			portsIndent = indentOf(line)
			break
		}
	}
	if portsAt < 0 {
		return nil
	}

	var entries []portEntry
	var current *portEntry
	itemIndent := -1
	for _, line := range lines[portsAt+1:] {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indent := indentOf(line)
		if indent <= portsIndent {
			break
		}
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "-") {
			itemIndent = indent
			rest := strings.TrimSpace(strings.TrimPrefix(trim, "-"))
			entries = append(entries, portEntry{})
			current = &entries[len(entries)-1]
			if rest == "" {
				continue
			}
			if key, val, ok := strings.Cut(rest, ":"); ok && !strings.Contains(strings.Trim(key, `"'`), ":") && isLongPortKey(key) {
				applyPortField(current, key, val)
				continue
			}
			current.scalar = strings.Trim(rest, `"'`)
			continue
		}
		if current == nil || itemIndent < 0 || indent <= itemIndent {
			continue
		}
		if key, val, ok := strings.Cut(trim, ":"); ok {
			applyPortField(current, key, val)
		}
	}
	return entries
}

func isLongPortKey(key string) bool {
	switch strings.Trim(strings.TrimSpace(key), `"'`) {
	case "target", "published", "host_ip", "protocol", "app_protocol", "mode", "name":
		return true
	default:
		return false
	}
}

func applyPortField(entry *portEntry, key, val string) {
	key = strings.Trim(strings.TrimSpace(key), `"'`)
	val = strings.Trim(strings.TrimSpace(val), `"'`)
	if key == "host_ip" {
		entry.hasHostIP = true
		entry.hostIP = val
	}
}

func portEntryLoopbackOnly(entry portEntry) bool {
	if entry.scalar != "" {
		return shortPortLoopbackOnly(entry.scalar)
	}
	return entry.hasHostIP && hostIsLoopback(entry.hostIP)
}

func shortPortLoopbackOnly(spec string) bool {
	spec = strings.TrimSuffix(spec, "/tcp")
	spec = strings.TrimSuffix(spec, "/udp")
	if strings.HasPrefix(spec, "[") {
		end := strings.Index(spec, "]")
		if end <= 1 {
			return false
		}
		return hostIsLoopback(spec[1:end])
	}
	parts := strings.Split(spec, ":")
	if len(parts) < 3 {
		// "3010" or "3010:3010" does not set a host IP.
		return false
	}
	return hostIsLoopback(strings.Join(parts[:len(parts)-2], ":"))
}

func hostIsLoopback(host string) bool {
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func indentOf(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
}

func TestProcAddrAndComposePortParsing(t *testing.T) {
	sock, ok := parseProcAddr("0100007F:0BC2")
	if !ok || sock.unspecified || !sock.ip.IsLoopback() || sock.port != 3010 {
		t.Fatalf("parse 127.0.0.1:3010 = %+v ok=%v", sock, ok)
	}
	sock, ok = parseProcAddr("00000000:0BC2")
	if !ok || !sock.unspecified || sock.port != 3010 {
		t.Fatalf("parse 0.0.0.0:3010 = %+v ok=%v", sock, ok)
	}
	sock, ok = parseProcAddr("00000000000000000000000000000000:0BC2")
	if !ok || !sock.unspecified || sock.port != 3010 {
		t.Fatalf("parse [::]:3010 = %+v ok=%v", sock, ok)
	}
	sock, ok = parseProcAddr("00000000000000000000000001000000:0BC2")
	if !ok || sock.unspecified || !sock.ip.IsLoopback() || sock.port != 3010 {
		t.Fatalf("parse [::1]:3010 = %+v ok=%v", sock, ok)
	}

	wide := parseComposePortEntries("ports:\n  - \"3010:3010\"\n")
	if len(wide) != 1 || portEntryLoopbackOnly(wide[0]) {
		t.Fatalf("short publish without a host IP was treated as loopback: %+v", wide)
	}
	local := parseComposePortEntries("ports:\n  - \"127.0.0.1:3010:3010\"\n")
	if len(local) != 1 || !portEntryLoopbackOnly(local[0]) {
		t.Fatalf("loopback short publish was treated as public: %+v", local)
	}
	longForm := parseComposePortEntries("ports:\n  - target: 3010\n    published: 3010\n    host_ip: 127.0.0.1\n")
	if len(longForm) != 1 || !portEntryLoopbackOnly(longForm[0]) {
		t.Fatalf("loopback long publish was treated as public: %+v", longForm)
	}
	unsetHost := parseComposePortEntries("ports:\n  - target: 3010\n    published: \"3010\"\n")
	if len(unsetHost) != 1 || portEntryLoopbackOnly(unsetHost[0]) {
		t.Fatalf("long publish without host_ip was treated as loopback: %+v", unsetHost)
	}
}

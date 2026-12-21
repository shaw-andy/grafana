package frontend_service_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/grafana/grafana/pkg/services/notifications"
	"github.com/grafana/grafana/pkg/setting"
)

// TestFrontendServiceMailCatcherIsNotReadableOffLoopback checks the frontend-service
// stack's mail catcher. Grafana in that stack delivers invite and password-reset
// mail to the catcher. A client that is not on the loopback interface, and that
// does not present web credentials, must not be able to read those messages.
func TestFrontendServiceMailCatcherIsNotReadableOffLoopback(t *testing.T) {
	dir := t.TempDir()
	stackDir, err := filepath.Abs(".")
	require.NoError(t, err)

	composePath := composeFileLoadedByTilt(t, stackDir)
	root := loadYAMLFile(t, composePath)

	services, _ := root["services"].(map[string]any)
	require.NotNil(t, services, "compose file %s has no services", composePath)

	api, _ := services["grafana-api"].(map[string]any)
	catcher, _ := services["maildev"].(map[string]any)
	if api == nil || catcher == nil {
		// The documented stack is not delivering mail into this catcher.
		return
	}

	env := stringMap(api["environment"])
	enabledValue, enabledSet := env[setting.EnvKey("smtp", "enabled")]
	hostValue := env[setting.EnvKey("smtp", "host")]
	enabled, _ := strconv.ParseBool(enabledValue)
	if !enabledSet || enabledValue == "" || !enabled {
		return
	}
	smtpHost, _, err := net.SplitHostPort(hostValue)
	if err != nil || smtpHost != "maildev" {
		return
	}

	if !webInboxPublishedOffLoopback(catcher) {
		return
	}

	webPort := freePort(t)
	smtpPort := freePort(t)
	cmd := startMailCatcher(t, dir, imageVersion(catcher), catcherEnv(catcher), webPort, smtpPort)
	waitForCatcher(t, cmd, webPort)

	marker := "reset-code-" + randomToken(t)
	deliverResetMessage(t, smtpPort, marker)

	ip := nonLoopbackIPv4(t)
	body := readInbox(t, ip, webPort)
	if strings.Contains(body, marker) {
		t.Fatalf("unauthenticated client at %s read a message the frontend-service Grafana SMTP client delivered to the mail catcher", ip)
	}
}

func composeFileLoadedByTilt(t *testing.T, stackDir string) string {
	t.Helper()
	tilt, err := os.ReadFile(filepath.Join(stackDir, "Tiltfile"))
	require.NoError(t, err)
	text := string(tilt)
	const loaded = `read_yaml('./docker-compose.yaml')`
	require.Contains(t, text, loaded, "Tiltfile does not load the frontend-service compose file")
	require.Contains(t, text, "docker_compose(compose_files", "Tiltfile does not run the loaded compose project")
	return filepath.Join(stackDir, "docker-compose.yaml")
}

func loadYAMLFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	return doc
}

func stringMap(v any) map[string]string {
	out := map[string]string{}
	switch typed := v.(type) {
	case map[string]any:
		for key, value := range typed {
			out[key] = scalarString(value)
		}
	case []any:
		for _, item := range typed {
			entry := scalarString(item)
			key, value, ok := strings.Cut(entry, "=")
			if ok {
				out[key] = value
			}
		}
	}
	return out
}

func scalarString(v any) string {
	switch typed := v.(type) {
	case string:
		return typed
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	case uint64:
		return strconv.FormatUint(typed, 10)
	default:
		return fmt.Sprint(typed)
	}
}

// webInboxPublishedOffLoopback reports whether the catcher's HTTP inbox is
// published on a host address other than loopback. An omitted host IP publishes
// on every interface.
func webInboxPublishedOffLoopback(service map[string]any) bool {
	webPort := "1080"
	if port := catcherEnv(service)["MAILDEV_WEB_PORT"]; port != "" {
		webPort = port
	}
	ports, _ := service["ports"].([]any)
	for _, entry := range ports {
		hostIP, hostPort, containerPort, ok := publishedBinding(entry)
		if !ok || containerPort != webPort {
			continue
		}
		if hostPort == "" {
			continue
		}
		if hostIP == "" || !isLoopback(hostIP) {
			return true
		}
	}
	return false
}

func publishedBinding(entry any) (hostIP, hostPort, containerPort string, ok bool) {
	switch typed := entry.(type) {
	case string:
		hostIP, hostPort, containerPort = splitPortSpec(typed)
		containerPort = strings.Split(containerPort, "/")[0]
		return hostIP, hostPort, containerPort, containerPort != ""
	case map[string]any:
		containerPort = scalarString(typed["target"])
		hostPort = scalarString(typed["published"])
		hostIP = scalarString(typed["host_ip"])
		if hostIP == "<nil>" {
			hostIP = ""
		}
		if containerPort == "<nil>" {
			containerPort = ""
		}
		if hostPort == "<nil>" {
			hostPort = ""
		}
		return hostIP, hostPort, containerPort, containerPort != "" && hostPort != ""
	default:
		return "", "", "", false
	}
}

// splitPortSpec follows the short port syntax: [IP:]HOST:CONTAINER. Two fields
// are HOST:CONTAINER, so the host IP is omitted.
func splitPortSpec(raw string) (hostIP, hostPort, containerPort string) {
	parts := strings.Split(raw, ":")
	n := len(parts)
	containerPort = parts[n-1]
	switch n {
	case 1:
		return "", "", containerPort
	case 2:
		return "", parts[0], containerPort
	default:
		return strings.Join(parts[:n-2], ":"), parts[n-2], containerPort
	}
}

func isLoopback(host string) bool {
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func catcherEnv(service map[string]any) map[string]string {
	return stringMap(service["environment"])
}

func imageVersion(service map[string]any) string {
	image := scalarString(service["image"])
	ref := strings.TrimPrefix(image, "maildev/maildev:")
	ref, _, _ = strings.Cut(ref, "@")
	if ref == "" || ref == image {
		return "2.2.1"
	}
	return ref
}

func startMailCatcher(t *testing.T, dir, version string, serviceEnv map[string]string, webPort, smtpPort int) *exec.Cmd {
	t.Helper()
	install := exec.Command("npm", "install", "--omit=dev", "--no-audit", "--no-fund", "maildev@"+version)
	install.Dir = dir
	out, err := install.CombinedOutput()
	require.NoError(t, err, "install maildev %s: %s", version, out)

	bin := filepath.Join(dir, "node_modules", "maildev", "bin", "maildev")
	cmd := exec.Command("node", bin)
	cmd.Dir = dir
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
	}
	for key, value := range serviceEnv {
		if key == "MAILDEV_WEB_PORT" || key == "MAILDEV_SMTP_PORT" {
			continue
		}
		env = append(env, key+"="+value)
	}
	env = append(env,
		"MAILDEV_WEB_PORT="+strconv.Itoa(webPort),
		"MAILDEV_SMTP_PORT="+strconv.Itoa(smtpPort),
	)
	cmd.Env = env
	cmd.Stdout = &strings.Builder{}
	cmd.Stderr = &strings.Builder{}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
	return cmd
}

func waitForCatcher(t *testing.T, cmd *exec.Cmd, webPort int) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	url := fmt.Sprintf("http://127.0.0.1:%d/healthz", webPort)
	for time.Now().Before(deadline) {
		if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
			t.Fatalf("mail catcher exited\nstdout: %s\nstderr: %s", cmd.Stdout, cmd.Stderr)
		}
		resp, err := http.Get(url)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("mail catcher did not become ready\nstdout: %s\nstderr: %s", cmd.Stdout, cmd.Stderr)
}

func deliverResetMessage(t *testing.T, smtpPort int, marker string) {
	t.Helper()
	client, err := notifications.NewSmtpClient(setting.SmtpSettings{
		Enabled:      true,
		Host:         net.JoinHostPort("127.0.0.1", strconv.Itoa(smtpPort)),
		FromAddress:  "admin@grafana.localhost",
		FromName:     "Grafana",
		EhloIdentity: "localhost",
		ContentTypes: []string{"text/html", "text/plain"},
	})
	require.NoError(t, err)

	link := "http://localhost:3000/user/password/reset?code=" + marker
	message := &notifications.Message{
		To:      []string{"user@example.com"},
		From:    "Grafana <admin@grafana.localhost>",
		Subject: "Reset your Grafana password",
		Body: map[string]string{
			"text/html":  `<a href="` + link + `">Reset Password</a>`,
			"text/plain": "Copy and paste the following link directly in your browser to reset your password.\n" + link,
		},
	}

	deadline := time.Now().Add(15 * time.Second)
	var sendErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, sendErr = client.Send(ctx, message)
		cancel()
		if sendErr == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("Grafana SMTP client could not deliver to the catcher: %v", sendErr)
}

func readInbox(t *testing.T, ip net.IP, webPort int) string {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	base := fmt.Sprintf("http://%s", net.JoinHostPort(ip.String(), strconv.Itoa(webPort)))
	deadline := time.Now().Add(8 * time.Second)
	var sawResponse bool
	var last string
	for time.Now().Before(deadline) {
		body, status, err := httpGet(client, base+"/email")
		if err != nil {
			// The listener may still be opening on every interface.
			time.Sleep(100 * time.Millisecond)
			continue
		}
		sawResponse = true
		last = body
		if strings.Contains(body, "reset-code-") {
			return body
		}
		// A refusal with no message in it is the property we want. Don't keep
		// polling a closed inbox.
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return body
		}
		if status == http.StatusOK {
			for _, extra := range messageBodies(client, base, body) {
				if strings.Contains(extra, "reset-code-") {
					return extra
				}
				last += extra
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !sawResponse {
		// Loopback is already up. This address cannot read the inbox.
		return ""
	}
	return last
}

func messageBodies(client *http.Client, base, list string) []string {
	var messages []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(list), &messages); err != nil {
		return nil
	}
	var bodies []string
	for _, message := range messages {
		if message.ID == "" {
			continue
		}
		for _, suffix := range []string{"/html", "/source"} {
			body, _, err := httpGet(client, base+"/email/"+message.ID+suffix)
			if err == nil {
				bodies = append(bodies, body)
			}
		}
	}
	return bodies
}

func httpGet(client *http.Client, url string) (string, int, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	buf, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", resp.StatusCode, err
	}
	return string(buf), resp.StatusCode, nil
}

func nonLoopbackIPv4(t *testing.T) net.IP {
	t.Helper()
	ifaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		require.NoError(t, err)
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP.To4()
			if ip != nil && !ip.IsLoopback() {
				return ip
			}
		}
	}
	t.Fatal("no non-loopback IPv4 address to attempt a connection from")
	return nil
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func randomToken(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 8)
	_, err := rand.Read(buf)
	require.NoError(t, err)
	return hex.EncodeToString(buf)
}

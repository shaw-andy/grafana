package jaegeronly_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/otel/exporters/jaeger"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	tracesdk "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"gopkg.in/yaml.v3"

	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/web"
)

// These tests describe the jaegeronly devenv block. They fail while the block
// publishes Jaeger on a non-loopback address without authentication, and pass
// once every published port is reachable only on loopback and the image is
// pinned by digest. Localhost is the address the tracing guide tells a
// developer to use, so that path must keep working.

func TestJaegerOnlyImageIsDigestPinned(t *testing.T) {
	composed := composedJaegerBlock(t)
	if !digestPinned(composed.Image) {
		t.Fatalf("jaeger image %q is not pinned by digest", composed.Image)
	}
}

func TestJaegerOnlyRejectsOffLoopbackUnauthenticatedAccess(t *testing.T) {
	composed := composedJaegerBlock(t)
	ports := composePublishedPorts(t, composed.Ports)
	attacker := nonLoopbackIPv4(t)

	bin := jaegerBinary(t, composed.Image)
	internal := startJaeger(t, bin)
	publish := publishLikeDocker(t, ports, internal)

	marker := "query=marker"
	traceID := exportGrafanaRequestSpan(t, "http://127.0.0.1:"+publish.port("14268", "tcp")+"/api/traces", "/api/search?"+marker)
	localhostTrace := getTrace(t, "127.0.0.1:"+publish.port("16686", "tcp"), traceID)
	if !strings.Contains(localhostTrace, marker) {
		t.Fatalf("localhost query did not return the request query string %q in %s", marker, localhostTrace)
	}
	if err := exportOTLPHTTP(context.Background(), "127.0.0.1:"+publish.port("4318", "tcp")); err != nil {
		t.Fatalf("localhost OTLP/HTTP export: %v", err)
	}
	if err := exportOTLPGRPC(context.Background(), "127.0.0.1:"+publish.port("4317", "tcp")); err != nil {
		t.Fatalf("localhost OTLP/gRPC export: %v", err)
	}
	if !publish.udpReceived("127.0.0.1", "6831") {
		t.Fatal("localhost UDP publish did not receive a datagram")
	}

	attackCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	rejectOffLoopback(t, attackCtx, publish, attacker, traceID)
	if attacker6 := nonLoopbackIPv6(t); attacker6 != "" {
		rejectOffLoopback(t, attackCtx, publish, attacker6, traceID)
	}
}

func rejectOffLoopback(t *testing.T, ctx context.Context, publish *publisher, host, traceID string) {
	t.Helper()
	queryAddr := net.JoinHostPort(host, publish.port("16686", "tcp"))
	remoteQuery := (&url.URL{Scheme: "http", Host: queryAddr, Path: "/api/traces/" + traceID}).String()
	if body, err := httpGet(remoteQuery); err == nil {
		t.Errorf("unauthenticated read of %s succeeded: %s", remoteQuery, truncate(body))
	}
	remoteServices := (&url.URL{Scheme: "http", Host: queryAddr, Path: "/api/services"}).String()
	if body, err := httpGet(remoteServices); err == nil {
		t.Errorf("unauthenticated read of %s succeeded: %s", remoteServices, truncate(body))
	}
	collectorURL := (&url.URL{Scheme: "http", Host: net.JoinHostPort(host, publish.port("14268", "tcp")), Path: "/api/traces"}).String()
	if err := exportJaeger(ctx, collectorURL, "attacker"); err == nil {
		t.Errorf("unauthenticated Jaeger collector write to %s succeeded", host)
	}
	if err := exportOTLPHTTP(ctx, net.JoinHostPort(host, publish.port("4318", "tcp"))); err == nil {
		t.Errorf("unauthenticated OTLP/HTTP write to %s succeeded", host)
	}
	if err := exportOTLPGRPC(ctx, net.JoinHostPort(host, publish.port("4317", "tcp"))); err == nil {
		t.Errorf("unauthenticated OTLP/gRPC write to %s succeeded", host)
	}
	if publish.udpReceived(host, "6831") {
		t.Errorf("UDP collector port accepted a datagram from %s", host)
	}
}

type jaegerService struct {
	Image string
	Ports []string
}

func composedJaegerBlock(t *testing.T) jaegerService {
	t.Helper()
	root := repoRoot(t)
	header, err := os.ReadFile(filepath.Join(root, "devenv/docker/compose_header.yml"))
	if err != nil {
		t.Fatal(err)
	}
	block, err := os.ReadFile(filepath.Join(root, "devenv/docker/blocks/jaegeronly/docker-compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// create_docker_compose.sh concatenates the header and the block unchanged.
	var doc struct {
		Services map[string]struct {
			Image string   `yaml:"image"`
			Ports []string `yaml:"ports"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(append(append([]byte{}, header...), block...), &doc); err != nil {
		t.Fatal(err)
	}
	svc, ok := doc.Services["jaeger"]
	if !ok {
		t.Fatal("composed file has no jaeger service")
	}
	if svc.Image == "" || len(svc.Ports) == 0 {
		t.Fatalf("jaeger service image %q ports %v", svc.Image, svc.Ports)
	}
	return jaegerService{Image: svc.Image, Ports: svc.Ports}
}

func digestPinned(image string) bool {
	_, after, ok := strings.Cut(image, "@sha256:")
	if !ok || len(after) != 64 {
		return false
	}
	for _, c := range after {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}

type publishedPort struct {
	hostIP   string
	hostPort string
	proto    string
}

// composePublishedPorts applies the short port syntax from
// github.com/docker/go-connections/nat.ParsePortSpec v0.6.0: two fields leave
// the host IP empty. An empty host IP is later published on every interface.
func composePublishedPorts(t *testing.T, specs []string) []publishedPort {
	t.Helper()
	var out []publishedPort
	for _, spec := range specs {
		hostIP, hostPort, container := splitPortSpec(spec)
		proto, port := splitProto(container)
		if port == "" || strings.Contains(port, "-") || hostPort == "" || strings.Contains(hostPort, "-") {
			t.Fatalf("unsupported port spec %q", spec)
		}
		if port != hostPort {
			t.Fatalf("port spec %q publishes a different host port than the container port", spec)
		}
		out = append(out, publishedPort{hostIP: hostIP, hostPort: hostPort, proto: proto})
	}
	return out
}

func splitPortSpec(raw string) (hostIP, hostPort, containerPort string) {
	parts := strings.Split(raw, ":")
	switch len(parts) {
	case 1:
		return "", "", parts[0]
	case 2:
		return "", parts[0], parts[1]
	case 3:
		return parts[0], parts[1], parts[2]
	default:
		n := len(parts)
		return strings.Join(parts[:n-2], ":"), parts[n-2], parts[n-1]
	}
}

func splitProto(raw string) (proto, port string) {
	port, proto, _ = strings.Cut(raw, "/")
	if proto == "" {
		proto = "tcp"
	}
	return proto, port
}

// dockerBindIP is the host address dockerd uses when the compose host IP is
// empty: moby docker-v29.10.1 configurePortBindingIPv4 substitutes 0.0.0.0.
func dockerBindIP(hostIP string) string {
	if hostIP == "" || hostIP == "0.0.0.0" || hostIP == "::" {
		return "0.0.0.0"
	}
	return hostIP
}

type publisher struct {
	ports map[string]string
	udp4  map[string]*net.UDPConn
	udp6  map[string]*net.UDPConn
}

func (p *publisher) port(number, proto string) string {
	got, ok := p.ports[number+"/"+proto]
	if !ok {
		panic("missing published port " + number + "/" + proto)
	}
	return got
}

func (p *publisher) udpReceived(host, number string) bool {
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, number))
	if err != nil {
		return false
	}
	conn := p.udp4[number]
	if addr.IP.To4() == nil {
		conn = p.udp6[number]
	}
	if conn == nil {
		return false
	}
	sender, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return false
	}
	defer sender.Close()
	_, _ = sender.Write([]byte("span"))
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 16)
	_, _, err = conn.ReadFromUDP(buf)
	return err == nil
}

func publishLikeDocker(t *testing.T, ports []publishedPort, internal map[string]string) *publisher {
	t.Helper()
	p := &publisher{
		ports: map[string]string{},
		udp4:  map[string]*net.UDPConn{},
		udp6:  map[string]*net.UDPConn{},
	}
	for _, port := range ports {
		key := port.hostPort + "/" + port.proto
		bind := dockerBindIP(port.hostIP)
		p.ports[key] = port.hostPort
		// An empty compose host IP is published on 0.0.0.0 and on ::.
		wildcard := bind == "0.0.0.0"
		ipv6Only := !wildcard && net.ParseIP(bind) != nil && net.ParseIP(bind).To4() == nil
		switch port.proto {
		case "tcp":
			target := internal[key]
			if !ipv6Only {
				ln, err := net.Listen("tcp4", net.JoinHostPort(bind, port.hostPort))
				if err != nil {
					t.Fatalf("publish %s: %v", key, err)
				}
				t.Cleanup(func() { ln.Close() })
				go proxyTCP(ln, target)
			}
			if wildcard || ipv6Only {
				var (
					ln6 net.Listener
					err error
				)
				if wildcard {
					ln6, err = listenV6Only("tcp6", port.hostPort)
				} else {
					ln6, err = net.Listen("tcp6", net.JoinHostPort(bind, port.hostPort))
				}
				if err != nil {
					t.Fatalf("publish %s ipv6: %v", key, err)
				}
				t.Cleanup(func() { ln6.Close() })
				go proxyTCP(ln6, target)
			}
		case "udp":
			if !ipv6Only {
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(bind), Port: mustPort(port.hostPort)})
				if err != nil {
					t.Fatalf("publish %s: %v", key, err)
				}
				t.Cleanup(func() { conn.Close() })
				p.udp4[port.hostPort] = conn
			}
			if wildcard || ipv6Only {
				var (
					pc  net.PacketConn
					err error
				)
				if wildcard {
					pc, err = listenV6OnlyPacket(port.hostPort)
				} else {
					pc, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(bind), Port: mustPort(port.hostPort)})
				}
				if err != nil {
					t.Fatalf("publish %s ipv6: %v", key, err)
				}
				udp := pc.(*net.UDPConn)
				t.Cleanup(func() { udp.Close() })
				p.udp6[port.hostPort] = udp
			}
		default:
			t.Fatalf("unsupported protocol %s", port.proto)
		}
	}
	return p
}

func v6OnlyControl(network, address string, c syscall.RawConn) error {
	if network != "tcp6" && network != "udp6" {
		return nil
	}
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1)
	})
	if err != nil {
		return err
	}
	return sockErr
}

func listenV6Only(network, port string) (net.Listener, error) {
	lc := net.ListenConfig{Control: v6OnlyControl}
	return lc.Listen(context.Background(), network, net.JoinHostPort("::", port))
}

func listenV6OnlyPacket(port string) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: v6OnlyControl}
	return lc.ListenPacket(context.Background(), "udp6", net.JoinHostPort("::", port))
}

func proxyTCP(ln net.Listener, target string) {
	for {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		go func(client net.Conn) {
			defer client.Close()
			upstream, err := net.DialTimeout("tcp", target, 2*time.Second)
			if err != nil {
				return
			}
			defer upstream.Close()
			go func() { _, _ = io.Copy(upstream, client) }()
			_, _ = io.Copy(client, upstream)
		}(client)
	}
}

func startJaeger(t *testing.T, bin string) map[string]string {
	t.Helper()
	internal := map[string]string{
		"16686/tcp": "127.0.0.1:18086",
		"14268/tcp": "127.0.0.1:18068",
		"4317/tcp":  "127.0.0.1:18017",
		"4318/tcp":  "127.0.0.1:18018",
	}
	logFile, err := os.CreateTemp(t.TempDir(), "jaeger.log")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin,
		"--admin.http.host-port=127.0.0.1:18069",
		"--query.http-server.host-port=127.0.0.1:18086",
		"--query.grpc-server.host-port=127.0.0.1:18085",
		"--collector.http-server.host-port=127.0.0.1:18068",
		"--collector.grpc-server.host-port=127.0.0.1:18050",
		"--collector.otlp.enabled=true",
		"--collector.otlp.http.host-port=127.0.0.1:18018",
		"--collector.otlp.grpc.host-port=127.0.0.1:18017",
	)
	cmd.Env = append(os.Environ(),
		"SPAN_STORAGE_TYPE=badger",
		"MEMORY_MAX_TRACES=100000",
		"COLLECTOR_OTLP_ENABLED=true",
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(30 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		if _, err := httpGet("http://127.0.0.1:18086/api/services"); err == nil {
			return internal
		} else {
			last = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	data, _ := os.ReadFile(logFile.Name())
	t.Fatalf("jaeger did not become ready: %v\n%s", last, truncate(string(data)))
	return nil
}

func exportGrafanaRequestSpan(t *testing.T, collectorURL, requestTarget string) string {
	t.Helper()
	exp, err := jaeger.New(jaeger.WithCollectorEndpoint(jaeger.WithEndpoint(collectorURL)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exp.Shutdown(context.Background()) })
	rec := &exportRecorder{exp: exp}
	recorder := tracetest.NewSpanRecorder()
	tp := tracesdk.NewTracerProvider(
		tracesdk.WithSampler(tracesdk.AlwaysSample()),
		tracesdk.WithSpanProcessor(rec),
		tracesdk.WithSpanProcessor(recorder),
	)
	m := web.New()
	m.UseMiddleware(middleware.RequestTracing(tp.Tracer("grafana"), middleware.ShouldTraceAllPaths))
	m.Get("/api/search", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	res := httptest.NewRecorder()
	m.ServeHTTP(res, httptest.NewRequest(http.MethodGet, requestTarget, nil))
	if res.Code != http.StatusOK {
		t.Fatalf("traced request status %d", res.Code)
	}
	if rec.err != nil {
		t.Fatalf("export grafana span: %v", rec.err)
	}
	spans := recorder.Ended()
	if len(spans) != 1 {
		t.Fatalf("got %d spans", len(spans))
	}
	return spans[0].SpanContext().TraceID().String()
}

func exportJaeger(ctx context.Context, collectorURL, name string) error {
	exp, err := jaeger.New(jaeger.WithCollectorEndpoint(jaeger.WithEndpoint(collectorURL)))
	if err != nil {
		return err
	}
	defer func() { _ = exp.Shutdown(context.Background()) }()
	rec := &exportRecorder{exp: exp, ctx: ctx}
	tp := tracesdk.NewTracerProvider(tracesdk.WithSampler(tracesdk.AlwaysSample()), tracesdk.WithSpanProcessor(rec))
	_, span := tp.Tracer("attacker").Start(ctx, name)
	span.End()
	return rec.err
}

func exportOTLPHTTP(ctx context.Context, hostport string) error {
	client := otlptracehttp.NewClient(
		otlptracehttp.WithEndpoint(hostport),
		otlptracehttp.WithInsecure(),
	)
	return exportOTLP(ctx, client)
}

func exportOTLPGRPC(ctx context.Context, hostport string) error {
	// Dial the published address directly. The gRPC target parser treats "%" in
	// an IPv6 zone as a URL escape, so a link-local address never reaches the port.
	conn, err := grpc.NewClient("passthrough:///jaeger",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", hostport)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return err
	}
	defer conn.Close()
	return exportOTLP(ctx, otlptracegrpc.NewClient(otlptracegrpc.WithGRPCConn(conn)))
}

func exportOTLP(ctx context.Context, client otlptrace.Client) error {
	exp, err := otlptrace.New(ctx, client)
	if err != nil {
		return err
	}
	defer func() { _ = exp.Shutdown(context.Background()) }()
	rec := &exportRecorder{exp: exp, ctx: ctx}
	tp := tracesdk.NewTracerProvider(tracesdk.WithSampler(tracesdk.AlwaysSample()), tracesdk.WithSpanProcessor(rec))
	_, span := tp.Tracer("attacker").Start(ctx, "otlp")
	span.End()
	return rec.err
}

type exportRecorder struct {
	exp tracesdk.SpanExporter
	ctx context.Context
	err error
}

func (r *exportRecorder) OnStart(context.Context, tracesdk.ReadWriteSpan) {}

func (r *exportRecorder) OnEnd(s tracesdk.ReadOnlySpan) {
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	r.err = r.exp.ExportSpans(ctx, []tracesdk.ReadOnlySpan{s})
}

func (r *exportRecorder) Shutdown(ctx context.Context) error { return r.exp.Shutdown(ctx) }

func (r *exportRecorder) ForceFlush(context.Context) error { return nil }

func getTrace(t *testing.T, hostport, traceID string) string {
	t.Helper()
	url := "http://" + hostport + "/api/traces/" + traceID
	deadline := time.Now().Add(10 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		body, err := httpGet(url)
		if err == nil && strings.Contains(body, traceID) {
			return body
		}
		if err == nil {
			last = body
		} else {
			last = err.Error()
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("trace %s not stored: %s", traceID, truncate(last))
	return ""
}

func httpGet(url string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return "", fmt.Errorf("status %d: %s", res.StatusCode, truncate(string(body)))
	}
	return string(body), nil
}

func nonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	fallback := ""
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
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
			if iface.Name != "docker0" {
				return ip.String()
			}
			fallback = ip.String()
		}
	}
	if fallback == "" {
		t.Fatal("no non-loopback IPv4 address")
	}
	return fallback
}

func nonLoopbackIPv6(t *testing.T) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	fallback := ""
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP
			if ip.To4() != nil || ip.IsLoopback() || (!ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast()) {
				continue
			}
			host := ip.String()
			if ip.IsLinkLocalUnicast() && !strings.Contains(host, "%") {
				host += "%" + iface.Name
			}
			if ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast() {
				return host
			}
			fallback = host
		}
	}
	return fallback
}

func jaegerBinary(t *testing.T, image string) string {
	t.Helper()
	repo, reference := splitImage(image)
	cache := filepath.Join(os.TempDir(), "jaeger-published-port-test", strings.ReplaceAll(repo, "/", "_")+"_"+reference)
	bin := filepath.Join(cache, "all-in-one-linux")
	if st, err := os.Stat(bin); err == nil && st.Mode()&0o111 != 0 {
		return bin
	}
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	token := registryToken(t, repo)
	manifest := registryManifest(t, repo, reference, token)
	var index struct {
		Manifests []struct {
			Digest   string `json:"digest"`
			Platform struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
			} `json:"platform"`
		} `json:"manifests"`
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(manifest, &index); err != nil {
		t.Fatal(err)
	}
	layers := index.Layers
	if len(layers) == 0 {
		digest := ""
		for _, m := range index.Manifests {
			if m.Platform.OS == "linux" && m.Platform.Architecture == "amd64" {
				digest = m.Digest
			}
		}
		if digest == "" {
			t.Fatalf("no linux/amd64 manifest in %s", image)
		}
		manifest = registryManifest(t, repo, digest, token)
		if err := json.Unmarshal(manifest, &index); err != nil {
			t.Fatal(err)
		}
		layers = index.Layers
	}
	for _, layer := range layers {
		blob := registryBlob(t, repo, layer.Digest, token)
		if extracted := extractBinary(blob, bin); extracted {
			return bin
		}
	}
	t.Fatalf("image %s has no all-in-one-linux binary", image)
	return ""
}

func splitImage(image string) (repo, reference string) {
	image = strings.TrimPrefix(image, "docker.io/")
	if repo, digest, ok := strings.Cut(image, "@"); ok {
		return repo, digest
	}
	if i := strings.LastIndex(image, ":"); i >= 0 && !strings.Contains(image[i+1:], "/") {
		return image[:i], image[i+1:]
	}
	return image, "latest"
}

func registryToken(t *testing.T, repo string) string {
	t.Helper()
	url := "https://auth.docker.io/token?service=registry.docker.io&scope=repository:" + repo + ":pull"
	body := httpBody(t, url, "", nil)
	var doc struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.Token == "" {
		t.Fatalf("registry token: %v %s", err, truncate(string(body)))
	}
	return doc.Token
}

func registryManifest(t *testing.T, repo, reference, token string) []byte {
	t.Helper()
	url := "https://registry-1.docker.io/v2/" + repo + "/manifests/" + reference
	accept := "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
	return httpBody(t, url, token, map[string]string{"Accept": accept})
}

func registryBlob(t *testing.T, repo, digest, token string) []byte {
	t.Helper()
	url := "https://registry-1.docker.io/v2/" + repo + "/blobs/" + digest
	return httpBody(t, url, token, nil)
}

func httpBody(t *testing.T, url, token string, headers map[string]string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", url, res.StatusCode, truncate(string(body)))
	}
	return body
}

func extractBinary(blob []byte, dest string) bool {
	zr, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return false
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return false
		}
		if filepath.Base(hdr.Name) != "all-in-one-linux" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return false
		}
		if _, err := io.Copy(f, tr); err != nil {
			f.Close()
			return false
		}
		if err := f.Close(); err != nil {
			return false
		}
		return true
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func mustPort(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		panic(err)
	}
	return n
}

func truncate(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 500 {
		return s[:500]
	}
	return s
}

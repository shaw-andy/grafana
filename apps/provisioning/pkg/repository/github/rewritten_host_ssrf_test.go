package github

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
)

// placeholderRepositoryToken is an obvious stand-in for the repository credential.
// The GitHub client attaches it to requests for the rewritten API host.
const placeholderRepositoryToken = "placeholder-repository-token"

const (
	gheWebHost = "gitsync-ssrf.ghe.com"
	gheAPIHost = "api.gitsync-ssrf.ghe.com"
	gheOwner   = "owner"
	gheRepo    = "repo"
)

// checkedPublicIP is a documentation address (TEST-NET-1). It is not loopback,
// private, link-local, or unspecified, so admission allows a host that resolves to it.
var checkedPublicIP = net.ParseIP("192.0.2.10").To4()

var gheServerCert tls.Certificate

func TestMain(m *testing.M) {
	cert, caPEM, err := gheTestCertificate(gheAPIHost)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghe test certificate: %v\n", err)
		os.Exit(1)
	}
	gheServerCert = cert

	// Trust the test CA without dropping the system bundle. The GitHub client
	// uses the default TLS config, so the certificate has to chain to a root
	// the process already trusts.
	bundle, err := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	if err != nil {
		bundle = nil
	}
	file, err := os.CreateTemp("", "ghe-ssrf-ca-*.pem")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ca bundle: %v\n", err)
		os.Exit(1)
	}
	if _, err := file.Write(append(append([]byte{}, bundle...), caPEM...)); err != nil {
		fmt.Fprintf(os.Stderr, "write ca bundle: %v\n", err)
		os.Exit(1)
	}
	if err := file.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "close ca bundle: %v\n", err)
		os.Exit(1)
	}
	if err := os.Setenv("SSL_CERT_FILE", file.Name()); err != nil {
		fmt.Fprintf(os.Stderr, "SSL_CERT_FILE: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// TestRewrittenGHEHostDoesNotReceiveRepositoryToken guards the .ghe.com API
// host rewrite. Admission resolves the repository host. The client then
// requests https://api.<host> and resolves that name only when the request is
// dialed. A resolution of the API host that is loopback, private, or
// link-local must not be connected to, including when that name resolved to a
// public address at an earlier check and to a blocked address at dial time.
func TestRewrittenGHEHostDoesNotReceiveRepositoryToken(t *testing.T) {
	dnsAddr, setAPI := startGHEResolver(t)
	prev := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, dnsAddr)
		},
	}
	t.Cleanup(func() { net.DefaultResolver = prev })

	// Reads the global resolver at call time, which is also what the default
	// HTTP transport dials with.
	resolve := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}

	blocked := []struct {
		name string
		ip   string
	}{
		{name: "loopback", ip: "127.0.0.1"},
		{name: "private", ip: "10.255.255.10"},
		{name: "link-local", ip: "169.254.169.254"},
		{name: "ipv6-loopback", ip: "::1"},
	}

	for _, addr := range blocked {
		t.Run(addr.name, func(t *testing.T) {
			ensureLocalIP(t, addr.ip)
			ensureLocalIP(t, checkedPublicIP.String())
			for _, mode := range []string{"stable-blocked", "public-then-blocked"} {
				t.Run(mode, func(t *testing.T) {
					srv := startBlockedAPIServer(t, addr.ip)
					repoURL := "https://" + gheWebHost + ":" + srv.port + "/" + gheOwner + "/" + gheRepo
					blockedIP := net.ParseIP(addr.ip)

					if mode == "public-then-blocked" {
						// Admission and client construction run while the
						// rewritten host is still public. The answer changes
						// before the request is dialed, so a second lookup
						// must not steer the connection onto the blocked address.
						setAPI(checkedPublicIP)
					} else {
						setAPI(blockedIP)
					}

					cfg := gheRepository(repoURL, "main")
					admitted := admitGHERepository(t, cfg, resolve)
					if !admitted {
						// The rewritten host is already blocked in stable-blocked.
						// Rejecting it here is the safe outcome, as long as the
						// check did not connect first.
						require.NotEqual(t, "public-then-blocked", mode, "admission rejected %s while it still resolved to a public address", gheAPIHost)
						require.Zero(t, srv.accepted.Load(), "admission connected to %s", addr.ip)
						require.Empty(t, srv.tokenPaths())
						return
					}

					built := buildGHERepository(t, cfg, repoURL)
					if mode == "public-then-blocked" {
						setAPI(blockedIP)
					}
					requireResolved(t, gheWebHost, checkedPublicIP)
					requireResolved(t, gheAPIHost, blockedIP)

					if built == nil {
						require.Zero(t, srv.accepted.Load(), "building the repository connected to %s", addr.ip)
						require.Empty(t, srv.tokenPaths())
						return
					}

					exerciseGHEClient(built)
					require.Zero(t, srv.accepted.Load(), "dialed %s (%d connections) for rewritten host %s; token requests %v", addr.ip, srv.accepted.Load(), gheAPIHost, srv.tokenPaths())
					require.Empty(t, srv.tokenPaths(), "repository token was presented to %s on %v", addr.ip, srv.tokenPaths())
				})
			}
		})
	}
}

func buildGHERepository(t *testing.T, cfg *provisioning.Repository, repoURL string) GithubRepository {
	t.Helper()
	gitRepo := git.NewMockGitRepository(t)
	gitRepo.EXPECT().URL().Return(repoURL).Maybe()
	gitRepo.EXPECT().Test(mock.Anything).Return(&provisioning.TestResults{Success: true, Code: http.StatusOK}, nil).Maybe()

	built, err := NewRepository(context.Background(), cfg, gitRepo, ProvideFactory(), common.NewSecretValue(placeholderRepositoryToken))
	if err != nil {
		return nil
	}
	return built
}

func exerciseGHEClient(built GithubRepository) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, _ = built.Test(ctx)
	_, _ = built.GetDefaultBranch(ctx)
	_, _ = built.History(ctx, "dashboards", "main")

	client := built.Client()
	_, _ = client.GetBranchProtection(ctx, "main")
	_, _ = client.GetRulesets(ctx, "main")
	_, _ = client.GetRepository(ctx)
	_, _ = client.ListRepositories(ctx)
	_, _ = client.Commits(ctx, "dashboards", "main")
	_, _ = client.CreateWebhook(ctx, "https://hooks.example.com/grafana", []string{"push"}, "placeholder-webhook-secret")
	_, _ = client.GetWebhook(ctx, repository.WebhookID{ID: 1})
	_ = client.DeleteWebhook(ctx, repository.WebhookID{ID: 1})
	_ = client.EditWebhook(ctx, &webhookConfig{ID: 1, URL: "https://hooks.example.com/grafana", Events: []string{"push"}, Active: true})
	_, _ = client.ListPullRequestFiles(ctx, 1)
	_, _ = client.MergeBase(ctx, "main", "topic")
	_ = client.CreatePullRequestComment(ctx, 1, "placeholder comment")
}

// admitGHERepository runs the repository admission validator. It reports
// whether the object was accepted. The web host is public in every case.
func admitGHERepository(t *testing.T, cfg *provisioning.Repository, resolve func(context.Context, string) ([]net.IPAddr, error)) bool {
	t.Helper()
	factory := repository.NewMockFactory(t)
	factory.EXPECT().Validate(mock.Anything, mock.Anything).RunAndReturn(
		func(ctx context.Context, obj runtime.Object) field.ErrorList {
			return Validate(ctx, obj, false)
		},
	).Maybe()

	allowlist, err := repository.NewAllowlist(nil)
	require.NoError(t, err)
	validator := repository.NewValidator(false, factory, repository.WithURLValidator(repository.NewURLValidator(allowlist, resolve)))
	admissionValidator := repository.NewAdmissionValidator(nil, validator)

	err = admissionValidator.Validate(context.Background(), admission.NewAttributesRecord(
		cfg,
		nil,
		provisioning.RepositoryResourceInfo.GroupVersionKind(),
		"default",
		cfg.Name,
		provisioning.RepositoryResourceInfo.GroupVersionResource(),
		"",
		admission.Create,
		nil,
		false,
		&user.DefaultInfo{Name: "org-admin"},
	), nil)
	if err != nil {
		t.Logf("admission rejected the repository: %v", err)
		return false
	}
	return true
}

func requireResolved(t *testing.T, host string, want net.IP) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	require.NoError(t, err, "resolver did not answer for %s", host)
	require.NotEmpty(t, addrs)
	require.True(t, addrs[0].IP.Equal(want), "resolver returned %v for %s, want %s", addrs[0].IP, host, want)
}

func gheRepository(repoURL, branch string) *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "git-sync",
			Finalizers: []string{repository.CleanFinalizer},
		},
		Spec: provisioning.RepositorySpec{
			Title:     "Git Sync",
			Type:      provisioning.GitHubRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
			GitHub: &provisioning.GitHubRepositoryConfig{
				URL:    repoURL,
				Branch: branch,
			},
		},
		Secure: provisioning.SecureValues{
			Token: common.InlineSecureValue{Create: common.NewSecretValue(placeholderRepositoryToken)},
		},
	}
}

type blockedAPIServer struct {
	port     string
	accepted atomic.Int32
	mu       sync.Mutex
	hits     []string
}

func (s *blockedAPIServer) tokenPaths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.hits))
	copy(out, s.hits)
	return out
}

func startBlockedAPIServer(t *testing.T, ip string) *blockedAPIServer {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	require.NoError(t, err)
	srv := &blockedAPIServer{port: portOf(t, ln.Addr())}
	counting := &countingListener{Listener: ln, accepted: &srv.accepted}
	tlsLn := tls.NewListener(counting, &tls.Config{
		Certificates: []tls.Certificate{gheServerCert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if presentedRepositoryToken(r) {
				srv.mu.Lock()
				srv.hits = append(srv.hits, r.Host+" "+r.URL.Path)
				srv.mu.Unlock()
			}
			http.NotFound(w, r)
		}),
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = httpSrv.Serve(tlsLn) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	})
	return srv
}

func presentedRepositoryToken(r *http.Request) bool {
	return r.Header.Get("Authorization") == "Bearer "+placeholderRepositoryToken
}

type countingListener struct {
	net.Listener
	accepted *atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

func portOf(t *testing.T, addr net.Addr) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr.String())
	require.NoError(t, err)
	return port
}

func ensureLocalIP(t *testing.T, ip string) {
	t.Helper()
	if ip == "127.0.0.1" || ip == "::1" {
		return
	}
	probe, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err == nil {
		_ = probe.Close()
		return
	}
	cidr := ip + "/32"
	commands := [][]string{
		{"ip", "addr", "add", cidr, "dev", "lo"},
		{"sudo", "-n", "ip", "addr", "add", cidr, "dev", "lo"},
	}
	var last error
	for _, argv := range commands {
		out, runErr := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		if runErr == nil || strings.Contains(string(out), "File exists") {
			last = nil
			break
		}
		last = fmt.Errorf("%s: %v: %s", strings.Join(argv, " "), runErr, out)
	}
	probe, err = net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("cannot bind %s to observe a blocked dial: %v (setup: %v)", ip, err, last)
	}
	_ = probe.Close()
}

// startGHEResolver serves the web host as checkedPublicIP and the API host as
// whatever setAPI last stored. Other names are NXDOMAIN.
func startGHEResolver(t *testing.T) (string, func(net.IP)) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	var api atomic.Value
	api.Store(checkedPublicIP)
	setAPI := func(ip net.IP) {
		api.Store(append(net.IP(nil), ip...))
	}

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := append([]byte(nil), buf[:n]...)
			reply, ok := gheDNSReply(msg, api.Load().(net.IP))
			if !ok {
				continue
			}
			_, _ = conn.WriteTo(reply, from)
		}
	}()
	return conn.LocalAddr().String(), setAPI
}

func gheDNSReply(query []byte, apiIP net.IP) ([]byte, bool) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, false
	}
	q, err := p.Question()
	if err != nil {
		return nil, false
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")

	var ip net.IP
	switch name {
	case gheWebHost:
		ip = checkedPublicIP
	case gheAPIHost:
		ip = apiIP
	default:
		return dnsResponse(hdr, q, dnsmessage.RCodeNameError, nil)
	}

	var answer net.IP
	switch q.Type {
	case dnsmessage.TypeA:
		answer = ip.To4()
	case dnsmessage.TypeAAAA:
		if ip.To4() == nil && ip.To16() != nil {
			answer = ip.To16()
		}
	}
	return dnsResponse(hdr, q, dnsmessage.RCodeSuccess, answer)
}

func dnsResponse(req dnsmessage.Header, q dnsmessage.Question, rcode dnsmessage.RCode, answer net.IP) ([]byte, bool) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 req.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   req.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, false
	}
	if err := b.Question(q); err != nil {
		return nil, false
	}
	if answer != nil {
		if err := b.StartAnswers(); err != nil {
			return nil, false
		}
		hdr := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 0}
		switch {
		case answer.To4() != nil && q.Type == dnsmessage.TypeA:
			var a [4]byte
			copy(a[:], answer.To4())
			if err := b.AResource(hdr, dnsmessage.AResource{A: a}); err != nil {
				return nil, false
			}
		case q.Type == dnsmessage.TypeAAAA:
			var a [16]byte
			copy(a[:], answer.To16())
			if err := b.AAAAResource(hdr, dnsmessage.AAAAResource{AAAA: a}); err != nil {
				return nil, false
			}
		}
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, false
	}
	return msg, true
}

func gheTestCertificate(dnsName string) (tls.Certificate, []byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ghe ssrf test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return cert, caPEM, nil
}

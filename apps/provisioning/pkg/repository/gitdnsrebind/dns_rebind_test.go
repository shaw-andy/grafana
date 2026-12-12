package gitdnsrebind

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
)

// rebindTokenUser and rebindTokenPlaceholder are stand-ins for a configured
// Git Sync credential. The placeholder is not a real secret.
const (
	rebindTokenUser        = "git"
	rebindTokenPlaceholder = "placeholder"

	// rebindHost is admitted while the admission resolver reports a public address.
	// The dial-time resolver, installed as net.DefaultResolver, answers with
	// 127.0.0.1 for every name. Repeating the admission lookup still returns the
	// public address, which is what a second call to that same check would see.
	rebindHost   = "git-sync-rebind.invalid"
	redirectHost = "git-sync-redirect.invalid"

	// publicAdmissionIP is TEST-NET-3 (RFC 5737). It is not loopback, private,
	// link-local, or unspecified, so URLValidator accepts it.
	publicAdmissionIP = "203.0.113.10"
)

func TestMain(m *testing.M) {
	// Force the pure-Go verifier to use the test CA even when the image has a
	// system bundle. SetFallbackRoots may be called only once.
	if err := os.Setenv("GODEBUG", "x509usefallbackroots=1"); err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(testCA())
	x509.SetFallbackRoots(pool)
	os.Exit(m.Run())
}

func TestGitSyncUnpinnedDNSRebinding(t *testing.T) {
	t.Run("latest ref sends the credential to the rebound address", func(t *testing.T) {
		hits := make(chan privateHit, 4)
		port := serveTLS(t, recordHits(hits, http.StatusOK))
		repo := admitGitRepository(t, port)
		fetch := func(ctx context.Context) error {
			versioned, ok := repo.(repository.Versioned)
			if !ok {
				t.Fatalf("git repository does not expose LatestRef")
			}
			_, err := versioned.LatestRef(ctx)
			return err
		}
		assertPrivateFetch(t, fetch, hits, true)
	})

	t.Run("connection test sends the credential to the rebound address", func(t *testing.T) {
		hits := make(chan privateHit, 4)
		port := serveTLS(t, recordHits(hits, http.StatusOK))
		repo := admitGitRepository(t, port)
		// The health checker runs the admission validator again and then calls
		// Test. The validator still uses the public admission answer.
		tester := repository.NewTester(admissionValidator(t))
		fetch := func(ctx context.Context) error {
			_, err := tester.Test(ctx, repo)
			return err
		}
		assertPrivateFetch(t, fetch, hits, true)
	})

	t.Run("redirect to an unchecked host is followed", func(t *testing.T) {
		redirectHits := make(chan privateHit, 4)
		redirectPort := serveTLS(t, recordHits(redirectHits, http.StatusOK))
		port := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			target := "https://" + redirectHost + ":" + redirectPort + "/unchecked"
			http.Redirect(w, r, target, http.StatusFound)
		}))
		repo := admitGitRepository(t, port)
		fetch := func(ctx context.Context) error {
			versioned := repo.(repository.Versioned)
			_, err := versioned.LatestRef(ctx)
			return err
		}
		assertPrivateFetch(t, fetch, redirectHits, false)
	})
}

func TestGitHubSyncUnpinnedDNSRebinding(t *testing.T) {
	t.Run("git fetch sends the credential to the rebound address", func(t *testing.T) {
		hits := make(chan privateHit, 4)
		port := serveTLS(t, recordHits(hits, http.StatusOK))
		repo := admitGitHubRepository(t, port, "main")
		fetch := func(ctx context.Context) error {
			versioned, ok := repo.(repository.Versioned)
			if !ok {
				t.Fatalf("github repository does not expose LatestRef")
			}
			_, err := versioned.LatestRef(ctx)
			return err
		}
		assertPrivateFetch(t, fetch, hits, true)
	})

	t.Run("api metadata request sends the credential to the rebound address", func(t *testing.T) {
		hits := make(chan privateHit, 4)
		port := serveTLS(t, recordHits(hits, http.StatusOK))
		// An empty branch makes the controller call GetDefaultBranch before the
		// health check. That call uses the GitHub API client built from the same URL.
		repo := admitGitHubRepository(t, port, "")
		fetch := func(ctx context.Context) error {
			branchHandler, ok := repo.(repository.BranchHandler)
			if !ok {
				t.Fatalf("github repository does not expose GetDefaultBranch")
			}
			_, err := branchHandler.GetDefaultBranch(ctx)
			return err
		}
		assertPrivateFetch(t, fetch, hits, true)
	})
}

type privateHit struct {
	method     string
	uri        string
	localAddr  string
	credential bool
}

func assertPrivateFetch(t *testing.T, fetch func(context.Context) error, hits <-chan privateHit, requireCredential bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		_ = fetch(ctx)
		close(done)
	}()
	fail := func(hit privateHit) {
		t.Helper()
		if requireCredential && !hit.credential {
			t.Errorf("request reached %s without the configured repository credential", hit.localAddr)
		}
		t.Fatalf("dial reached %s %s via %s after admission allowed %s", hit.method, hit.uri, hit.localAddr, rebindHost)
	}
	select {
	case hit := <-hits:
		cancel()
		fail(hit)
	case <-done:
		select {
		case hit := <-hits:
			fail(hit)
		default:
		}
	}
}

func recordHits(hits chan<- privateHit, status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		local := ""
		if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			local = la.String()
		}
		select {
		case hits <- privateHit{
			method:     r.Method,
			uri:        r.URL.RequestURI(),
			localAddr:  local,
			credential: credentialAttached(r),
		}:
		default:
		}
		w.WriteHeader(status)
	}
}

func credentialAttached(r *http.Request) bool {
	user, pass, ok := r.BasicAuth()
	if ok && user == rebindTokenUser && pass == rebindTokenPlaceholder {
		return true
	}
	bearer, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return found && bearer == rebindTokenPlaceholder
}

func admitGitRepository(t *testing.T, port string) repository.Repository {
	t.Helper()
	rawURL := "https://" + rebindHost + ":" + port + "/org/repo.git"
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "git-sync",
			Finalizers: []string{repository.CleanFinalizer},
		},
		Spec: provisioning.RepositorySpec{
			Title: "Git Sync",
			Type:  provisioning.GitRepositoryType,
			Git: &provisioning.GitRepositoryConfig{
				URL:       rawURL,
				Branch:    "main",
				TokenUser: rebindTokenUser,
			},
			Sync: provisioning.SyncOptions{
				Enabled: true,
				Target:  provisioning.SyncTargetTypeFolder,
			},
		},
	}
	return admit(t, cfg, git.Extra(placeholderDecrypter, false, nil, nil))
}

func admitGitHubRepository(t *testing.T, port, branch string) repository.Repository {
	t.Helper()
	rawURL := "https://" + rebindHost + ":" + port + "/example/widgets"
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "github-sync",
			Finalizers: []string{repository.CleanFinalizer},
		},
		Spec: provisioning.RepositorySpec{
			Title: "GitHub Sync",
			Type:  provisioning.GitHubRepositoryType,
			GitHub: &provisioning.GitHubRepositoryConfig{
				URL:    rawURL,
				Branch: branch,
			},
			Sync: provisioning.SyncOptions{
				Enabled: true,
				Target:  provisioning.SyncTargetTypeFolder,
			},
		},
	}
	extra := github.Extra(placeholderDecrypter, github.ProvideFactory(), nil, false, nil, nil)
	return admit(t, cfg, extra)
}

func admit(t *testing.T, cfg *provisioning.Repository, extra repository.Extra) repository.Repository {
	t.Helper()
	installDialResolver(t)
	validator := newRepositoryValidator(t, extra, publicAdmissionResolver)
	// The same URL is rejected when admission actually observes the dial address.
	blocked := newRepositoryValidator(t, extra, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	})
	if errs := blocked.Validate(context.Background(), cfg); len(errs) == 0 {
		t.Fatal("admission accepted a host that resolved to 127.0.0.1")
	}

	attrs := admission.NewAttributesRecord(
		cfg, nil,
		provisioning.RepositoryResourceInfo.GroupVersionKind(),
		"default", cfg.Name,
		provisioning.RepositoryResourceInfo.GroupVersionResource(),
		"", admission.Create, nil, false, &user.DefaultInfo{},
	)
	admissionHook := repository.NewAdmissionValidator(
		[]provisioning.SyncTargetType{provisioning.SyncTargetTypeFolder},
		validator,
	)
	if err := admissionHook.Validate(context.Background(), attrs, nil); err != nil {
		t.Fatalf("admission rejected the public resolution: %v", err)
	}
	// A second pass through the same validator still allows the URL. The dial
	// below is a separate resolution and returns 127.0.0.1.
	if errs := validator.Validate(context.Background(), cfg); len(errs) != 0 {
		t.Fatalf("repeating admission validation rejected the stored URL: %v", errs.ToAggregate())
	}

	factory := newFactory(t, extra)
	built, err := factory.Build(context.Background(), cfg)
	if err != nil {
		t.Fatalf("build repository: %v", err)
	}
	if errs := validator.Validate(context.Background(), cfg); len(errs) != 0 {
		t.Fatalf("admission resolver changed its answer before the fetch: %v", errs.ToAggregate())
	}
	return built
}

func admissionValidator(t *testing.T) repository.Validator {
	t.Helper()
	return newRepositoryValidator(t, git.Extra(placeholderDecrypter, false, nil, nil), publicAdmissionResolver)
}

func newRepositoryValidator(t *testing.T, extra repository.Extra, resolve func(context.Context, string) ([]net.IPAddr, error)) repository.Validator {
	t.Helper()
	allowlist, err := repository.NewAllowlist(nil)
	if err != nil {
		t.Fatalf("allowlist: %v", err)
	}
	urlValidator := repository.NewURLValidator(allowlist, resolve)
	return repository.NewValidator(false, newFactory(t, extra), repository.WithURLValidator(urlValidator))
}

func newFactory(t *testing.T, extra repository.Extra) repository.Factory {
	t.Helper()
	enabled := map[provisioning.RepositoryType]struct{}{extra.Type(): {}}
	factory, err := repository.ProvideFactory(enabled, []repository.Extra{extra}, noop.NewTracerProvider().Tracer("gitdnsrebind"))
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	return factory
}

func publicAdmissionResolver(_ context.Context, host string) ([]net.IPAddr, error) {
	if host != rebindHost && host != redirectHost {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []net.IPAddr{{IP: net.ParseIP(publicAdmissionIP)}}, nil
}

func installDialResolver(t *testing.T) {
	t.Helper()
	dnsAddr := startDNS(t, net.ParseIP("127.0.0.1"))
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			kind := "udp"
			if strings.HasPrefix(network, "tcp") {
				kind = "tcp"
			}
			return d.DialContext(ctx, kind, dnsAddr)
		},
	}
	t.Cleanup(func() {
		net.DefaultResolver = previous
		if transport, ok := http.DefaultTransport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	})
}

func startDNS(t *testing.T, answer net.IP) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dns listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			response := dnsAOrEmpty(buf[:n], answer.To4())
			if response == nil {
				continue
			}
			_, _ = conn.WriteTo(response, addr)
		}
	}()
	return conn.LocalAddr().String()
}

// dnsAOrEmpty answers an A query with ip and any other query with NOERROR and
// no answers. The question is copied from the request so the Go resolver accepts it.
func dnsAOrEmpty(query []byte, ip net.IP) []byte {
	if len(query) < 12 || ip == nil {
		return nil
	}
	nameEnd := walkDNSName(query, 12)
	if nameEnd < 0 || nameEnd+4 > len(query) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(query[nameEnd : nameEnd+2])
	question := append([]byte(nil), query[12:nameEnd+4]...)

	out := make([]byte, 0, len(question)+16)
	out = append(out, query[0], query[1])
	out = append(out, 0x85, 0x80) // QR, AA, RD, RA
	out = append(out, 0x00, 0x01) // QDCOUNT
	if qtype == 1 {
		out = append(out, 0x00, 0x01) // ANCOUNT
	} else {
		out = append(out, 0x00, 0x00)
	}
	out = append(out, 0x00, 0x00, 0x00, 0x00)
	out = append(out, question...)
	if qtype == 1 {
		out = append(out, 0xC0, 0x0C)       // pointer at the question name
		out = append(out, 0x00, 0x01)       // A
		out = append(out, 0x00, 0x01)       // IN
		out = append(out, 0x00, 0x00, 0, 0) // TTL
		out = append(out, 0x00, 0x04)
		out = append(out, ip...)
	}
	return out
}

func walkDNSName(packet []byte, offset int) int {
	for offset < len(packet) {
		length := int(packet[offset])
		if length == 0 {
			return offset + 1
		}
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(packet) {
				return -1
			}
			return offset + 2
		}
		offset += 1 + length
		if offset > len(packet) {
			return -1
		}
	}
	return -1
}

func serveTLS(t *testing.T, handler http.Handler) string {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{testLeaf()},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	return port
}

type placeholderSecrets struct{}

func (placeholderSecrets) Token(context.Context) (common.RawSecureValue, error) {
	return common.RawSecureValue(rebindTokenPlaceholder), nil
}

func (placeholderSecrets) WebhookSecret(context.Context) (common.RawSecureValue, error) {
	return "", nil
}

func (placeholderSecrets) CommitSigningKey(context.Context) (common.RawSecureValue, error) {
	return "", nil
}

func placeholderDecrypter(*provisioning.Repository) repository.SecureValues {
	return placeholderSecrets{}
}

var (
	testCertOnce sync.Once
	testCACert   *x509.Certificate
	testLeafCert tls.Certificate
)

func testCA() *x509.Certificate {
	testCertOnce.Do(generateTestCerts)
	return testCACert
}

func testLeaf() tls.Certificate {
	testCertOnce.Do(generateTestCerts)
	return testLeafCert
}

func generateTestCerts() {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "git-sync-rebind-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		panic(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: rebindHost},
		DNSNames:     []string{rebindHost, redirectHost},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		panic(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	leaf, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		panic(err)
	}
	testCACert = caCert
	testLeafCert = leaf
}

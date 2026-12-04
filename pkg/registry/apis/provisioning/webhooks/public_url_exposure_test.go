package webhooks

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v82/github"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	appcontroller "github.com/grafana/grafana/apps/provisioning/pkg/controller"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	provisioningapis "github.com/grafana/grafana/pkg/registry/apis/provisioning"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/setting"
)

// placeholderWebhookSecret is an obvious stand-in for the repository webhook
// secret. It is not a real credential.
const placeholderWebhookSecret = "placeholder-webhook-secret"

// hostAnswers is the DNS data a test resolver returns for one hostname.
// fail reports a negative answer. Otherwise v4 and v6 are the address records.
type hostAnswers struct {
	v4   []net.IP
	v6   []net.IP
	fail bool
}

func mustIPs(t *testing.T, addrs ...string) []net.IP {
	t.Helper()
	out := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		require.NotNil(t, ip, "test address %q", addr)
		out = append(out, ip)
	}
	return out
}

// useTestResolver installs a process resolver that answers from answers and
// never contacts the network. isPublicURL has to resolve through
// net.DefaultResolver (net.LookupIP) for these answers to matter. A lookup of
// a name that is not listed, or any lookup when dialFails is set, fails.
func useTestResolver(t *testing.T, answers map[string]hostAnswers, dialFails bool) {
	t.Helper()
	normalized := make(map[string]hostAnswers, len(answers))
	for name, ans := range answers {
		normalized[strings.TrimSuffix(strings.ToLower(name), ".")] = ans
	}
	previous := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = previous })
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			if dialFails {
				return nil, io.ErrClosedPipe
			}
			return &stubDNSConn{answers: normalized}, nil
		},
	}
}

// stubDNSConn speaks the TCP-framed DNS exchange Go's pure resolver uses when
// Resolver.Dial returns a stream connection. The client writes one query, then
// reads the response. See Resolver.exchange and dnsStreamRoundTrip in the Go
// net package shipped with this module's toolchain.
type stubDNSConn struct {
	answers map[string]hostAnswers
	resp    bytes.Reader
	wrote   bool
}

func (c *stubDNSConn) Read(p []byte) (int, error)       { return c.resp.Read(p) }
func (c *stubDNSConn) Close() error                     { return nil }
func (c *stubDNSConn) LocalAddr() net.Addr              { return stubDNSAddr{} }
func (c *stubDNSConn) RemoteAddr() net.Addr             { return stubDNSAddr{} }
func (c *stubDNSConn) SetDeadline(time.Time) error      { return nil }
func (c *stubDNSConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubDNSConn) SetWriteDeadline(time.Time) error { return nil }

func (c *stubDNSConn) Write(packet []byte) (int, error) {
	if c.wrote {
		return 0, io.ErrClosedPipe
	}
	c.wrote = true
	if len(packet) < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	declared := int(packet[0])<<8 | int(packet[1])
	req := packet[2:]
	if len(req) != declared {
		return 0, io.ErrUnexpectedEOF
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(req)
	if err != nil {
		return 0, err
	}
	question, err := parser.Question()
	if err != nil {
		return 0, err
	}
	name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
	ans, known := c.answers[name]

	response := header
	response.Response = true
	response.Authoritative = true
	response.RecursionAvailable = true
	response.RCode = dnsmessage.RCodeSuccess
	if !known || ans.fail {
		response.RCode = dnsmessage.RCodeNameError
	}

	// Two reserved bytes become the TCP length prefix, matching the framing
	// dnsStreamRoundTrip reads back.
	builder := dnsmessage.NewBuilder([]byte{0, 0}, response)
	if err := builder.StartQuestions(); err != nil {
		return 0, err
	}
	if err := builder.Question(question); err != nil {
		return 0, err
	}
	if err := builder.StartAnswers(); err != nil {
		return 0, err
	}
	if known && !ans.fail {
		if err := writeAnswerRecords(&builder, question, ans); err != nil {
			return 0, err
		}
	}
	msg, err := builder.Finish()
	if err != nil {
		return 0, err
	}
	n := len(msg) - 2
	msg[0] = byte(n >> 8)
	msg[1] = byte(n)
	c.resp.Reset(msg)
	return len(packet), nil
}

func writeAnswerRecords(builder *dnsmessage.Builder, question dnsmessage.Question, ans hostAnswers) error {
	switch question.Type {
	case dnsmessage.TypeA:
		for _, ip := range ans.v4 {
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			var addr [4]byte
			copy(addr[:], v4)
			err := builder.AResource(dnsmessage.ResourceHeader{
				Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60,
			}, dnsmessage.AResource{A: addr})
			if err != nil {
				return err
			}
		}
	case dnsmessage.TypeAAAA:
		for _, ip := range ans.v6 {
			raw := ip.To16()
			if raw == nil {
				continue
			}
			// A 4-byte IP's To16 form is an IPv4-mapped address. Keep that form
			// when the test listed it as an AAAA answer; skip plain IPv4
			// addresses that were only meant for the A section.
			if ip.To4() != nil && len(ip) == net.IPv4len {
				continue
			}
			var addr [16]byte
			copy(addr[:], raw)
			err := builder.AAAAResource(dnsmessage.ResourceHeader{
				Name: question.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60,
			}, dnsmessage.AAAAResource{AAAA: addr})
			if err != nil {
				return err
			}
		}
	default:
	}
	return nil
}

type stubDNSAddr struct{}

func (stubDNSAddr) Network() string { return "tcp" }
func (stubDNSAddr) String() string  { return "127.0.0.1:53" }

func privateHostFixture(t *testing.T) map[string]hostAnswers {
	t.Helper()
	return map[string]hostAnswers{
		"public.example.invalid":      {v4: mustIPs(t, "8.8.8.8")},
		"private.example.invalid":     {v4: mustIPs(t, "10.1.2.3")},
		"loopback.example.invalid":    {v4: mustIPs(t, "127.0.0.1")},
		"linklocal.example.invalid":   {v4: mustIPs(t, "169.254.169.254")},
		"cgnat.example.invalid":       {v4: mustIPs(t, "100.64.1.1")},
		"rfc1918-172.example.invalid": {v4: mustIPs(t, "172.16.5.5")},
		"rfc1918-192.example.invalid": {v4: mustIPs(t, "192.168.1.1")},
		"ula.example.invalid":         {v6: mustIPs(t, "fc00::1")},
		"v6linklocal.example.invalid": {v6: mustIPs(t, "fe80::1")},
		"mapped.example.invalid":      {v6: mustIPs(t, "::ffff:10.0.0.1")},
		"mixed.example.invalid":       {v4: mustIPs(t, "8.8.8.8", "10.0.0.1")},
		"nxdomain.example.invalid":    {fail: true},
	}
}

func TestWebhookPublicURLGate(t *testing.T) {
	answers := privateHostFixture(t)
	useTestResolver(t, answers, false)

	// The harness itself must resolve. Otherwise a later failure only shows
	// that the stub is broken, not how isPublicURL treats the answer.
	resolved, err := net.DefaultResolver.LookupIPAddr(context.Background(), "private.example.invalid")
	require.NoError(t, err)
	require.NotEmpty(t, resolved)
	assert.True(t, resolved[0].IP.Equal(net.ParseIP("10.1.2.3")))

	t.Run("hostname answers", func(t *testing.T) {
		cases := []struct {
			url    string
			public bool
		}{
			{"https://public.example.invalid/", true},
			{"https://public.example.invalid:8443/grafana", true},
			{"https://private.example.invalid/", false},
			{"https://loopback.example.invalid/", false},
			{"https://linklocal.example.invalid/", false},
			{"https://cgnat.example.invalid/", false},
			{"https://rfc1918-172.example.invalid/", false},
			{"https://rfc1918-192.example.invalid/", false},
			{"https://ula.example.invalid/", false},
			{"https://v6linklocal.example.invalid/", false},
			// An IPv4-mapped answer is a private IPv4 address and must not count
			// as a public result of resolving the hostname.
			{"https://mapped.example.invalid/", false},
			// Any private address in the set rejects the name.
			{"https://mixed.example.invalid/", false},
			// Resolution failure keeps webhook handling off.
			{"https://nxdomain.example.invalid/", false},
			{"https://missing.example.invalid/", false},
			// Scheme is still required. A public answer on http is not public.
			{"http://public.example.invalid/", false},
		}
		for _, tc := range cases {
			t.Run(tc.url, func(t *testing.T) {
				assert.Equal(t, tc.public, isPublicURL(tc.url))
			})
		}
	})

	t.Run("ipv4 mapped literals", func(t *testing.T) {
		// These literals are private IPv4 addresses written in IPv6 form.
		// They must not enable webhooks. A 16-byte comparison that skips the
		// IPv4 ranges accepts them.
		for _, raw := range []string{
			"https://[::ffff:10.0.0.1]/",
			"https://[::ffff:127.0.0.1]/",
			"https://[::ffff:192.168.1.1]/",
			"https://[::ffff:172.16.0.1]/",
			"https://[::ffff:169.254.169.254]/",
			"https://[::ffff:100.64.0.1]/",
			"https://[::ffff:8.8.8.8]/",
		} {
			want := !strings.Contains(raw, "8.8.8.8")
			assert.Equal(t, !want, isPublicURL(raw), raw)
		}
	})
}

func TestWebhookPublicURLGateResolutionFailure(t *testing.T) {
	useTestResolver(t, nil, true)
	assert.False(t, isPublicURL("https://unresolved.example.invalid/grafana"))
}

func TestWebhookConstructorsRejectPrivateHosts(t *testing.T) {
	useTestResolver(t, privateHostFixture(t), false)

	t.Run("root url hostname", func(t *testing.T) {
		images := imagesBuilder(t, "https://private.example.invalid/", "")
		plain := ProvideWebhooks("https://private.example.invalid/", prometheus.NewRegistry(), nil)
		assert.False(t, images.isPublic)
		assert.False(t, plain.isPublic)
		assert.False(t, connectorFrom(t, images).webhooksEnabled)
		assert.False(t, connectorFromProvideWebhooks(t, plain).webhooksEnabled)
		assert.Empty(t, images.WebhookURL(context.Background(), testRepo()))
	})

	t.Run("provisioning public root url overrides root url", func(t *testing.T) {
		images := imagesBuilder(t, "http://localhost:3000/", "https://linklocal.example.invalid/")
		assert.False(t, images.isPublic)
		assert.False(t, connectorFrom(t, images).webhooksEnabled)
		assert.Empty(t, images.WebhookURL(context.Background(), testRepo()))
	})

	t.Run("public address still enables webhooks", func(t *testing.T) {
		images := imagesBuilder(t, "https://private.example.invalid/", "https://8.8.8.8/")
		assert.True(t, images.isPublic)
		assert.True(t, connectorFrom(t, images).webhooksEnabled)
		assert.NotEmpty(t, images.WebhookURL(context.Background(), testRepo()))
	})

	t.Run("public hostname still enables webhooks", func(t *testing.T) {
		images := imagesBuilder(t, "https://public.example.invalid/", "")
		assert.True(t, images.isPublic)
		assert.True(t, connectorFrom(t, images).webhooksEnabled)
	})

	t.Run("resolution failure disables both constructors", func(t *testing.T) {
		useTestResolver(t, nil, true)
		images := imagesBuilder(t, "https://unresolved.example.invalid/", "")
		plain := ProvideWebhooks("https://unresolved.example.invalid/", prometheus.NewRegistry(), nil)
		assert.False(t, images.isPublic)
		assert.False(t, plain.isPublic)
	})
}

func TestWebhookHandlerDoesNotReadBodyForPrivateURL(t *testing.T) {
	useTestResolver(t, privateHostFixture(t), false)

	body := bytes.Repeat([]byte("x"), webhookMaxBodySize)
	cases := []struct {
		name    string
		appURL  string
		rootURL string
		read    bool
	}{
		{name: "private hostname root url", appURL: "https://private.example.invalid/", read: false},
		{name: "private provisioning public root url", appURL: "http://localhost:3000/", rootURL: "https://mapped.example.invalid/", read: false},
		{name: "ipv4 mapped literal", appURL: "https://[::ffff:10.0.0.1]/", read: false},
		{name: "unresolved hostname", appURL: "https://missing.example.invalid/", read: false},
		{name: "public ip literal", appURL: "https://8.8.8.8/", read: true},
		{name: "public hostname", appURL: "https://public.example.invalid/", read: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := connectorFrom(t, imagesBuilder(t, tc.appURL, tc.rootURL))
			decision, _, err := conn.Authorize(context.Background(), authorizer.AttributesRecord{
				Resource:    provisioning.RepositoryResourceInfo.GetName(),
				Subresource: "webhook",
				Verb:        "connect",
			})
			require.NoError(t, err)
			// The webhook authorizer allows the subresource and defers the
			// check to the handler. The public-URL flag is that check.
			assert.Equal(t, authorizer.DecisionAllow, decision)

			repo := &signatureCheckingRepo{cfg: testRepo(), secret: common.NewSecretValue(placeholderWebhookSecret)}
			core := &exposureCore{repo: repo}
			conn.core = core
			got := postWebhook(t, conn, body)

			if tc.read {
				assert.Equal(t, len(body), got.read, "signature check reads the delivery")
				assert.True(t, repo.verified)
				require.Error(t, got.err)
				assert.ErrorContains(t, got.err, "invalid signature")
				assert.Zero(t, core.inserted, "a delivery without a valid signature does not queue a job")
				return
			}
			assert.Zero(t, got.read, "refusing a non-public URL must not read the delivery")
			assert.False(t, repo.verified, "refusing a non-public URL must not reach signature verification")
			assert.Zero(t, core.inserted)
			require.Error(t, got.err)
			assert.ErrorContains(t, got.err, "webhooks are not enabled")
		})
	}
}

func TestProvideWebhooksHandlerRejectsPrivateHost(t *testing.T) {
	useTestResolver(t, privateHostFixture(t), false)
	conn := connectorFromProvideWebhooks(t, ProvideWebhooks("https://loopback.example.invalid/", prometheus.NewRegistry(), nil))
	repo := &signatureCheckingRepo{cfg: testRepo(), secret: common.NewSecretValue(placeholderWebhookSecret)}
	conn.core = &exposureCore{repo: repo}
	body := bytes.Repeat([]byte("y"), 256*1024)
	got := postWebhook(t, conn, body)
	assert.Zero(t, got.read)
	assert.False(t, repo.verified)
	require.Error(t, got.err)
	assert.ErrorContains(t, got.err, "webhooks are not enabled")
}

type webhookResultCapture struct {
	err  error
	read int
}

func postWebhook(t *testing.T, conn *webhookConnector, body []byte) webhookResultCapture {
	t.Helper()
	ctx := request.WithNamespace(context.Background(), "default")
	responder := &captureResponder{}
	handler, err := conn.Connect(ctx, "repo", nil, responder)
	require.NoError(t, err)
	counted := &countingBody{r: bytes.NewReader(body)}
	req := httptest.NewRequest(http.MethodPost, "https://grafana.example.invalid/apis/provisioning.grafana.app/v0alpha1/namespaces/default/repositories/repo/webhook", counted)
	req.Header.Set("Content-Type", "application/json")
	// A syntactically valid signature header that does not match the body.
	// The value is not a credential.
	req.Header.Set(github.SHA256SignatureHeader, "sha256="+strings.Repeat("0", 64))
	handler.ServeHTTP(httptest.NewRecorder(), req)
	return webhookResultCapture{err: responder.err, read: counted.n}
}

func imagesBuilder(t *testing.T, appURL, publicRoot string) *WebhookExtraBuilder {
	t.Helper()
	cfg := &setting.Cfg{
		AppURL:                    appURL,
		ProvisioningPublicRootURL: strings.TrimRight(publicRoot, "/"),
		IsFeatureToggleEnabled:    func(string) bool { return false },
	}
	return ProvideWebhooksWithImages(cfg, nil, nil, nil, prometheus.NewRegistry())
}

func connectorFrom(t *testing.T, builder *WebhookExtraBuilder) *webhookConnector {
	t.Helper()
	extra := builder.ExtraBuilder(&provisioningapis.APIBuilder{})
	withImages, ok := extra.(*WebhookExtraWithImages)
	require.True(t, ok)
	require.NotNil(t, withImages.webhook)
	return withImages.webhook
}

func connectorFromProvideWebhooks(t *testing.T, builder *WebhookExtraBuilder) *webhookConnector {
	t.Helper()
	extra := builder.ExtraBuilder(&provisioningapis.APIBuilder{})
	plain, ok := extra.(*WebhookExtra)
	require.True(t, ok)
	require.NotNil(t, plain.webhook)
	return plain.webhook
}

func testRepo() *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "repo", Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Type:   provisioning.GitHubRepositoryType,
			Sync:   provisioning.SyncOptions{Enabled: true},
			GitHub: &provisioning.GitHubRepositoryConfig{Branch: "main"},
		},
		Status: provisioning.RepositoryStatus{
			Webhook: &provisioning.WebhookStatus{},
		},
	}
}

// signatureCheckingRepo follows githubWebhookRepository.VerifyRequest: the
// secret is required, then github.ValidatePayload reads the body and only
// then checks the HMAC.
type signatureCheckingRepo struct {
	cfg      *provisioning.Repository
	secret   common.RawSecureValue
	verified bool
}

func (s *signatureCheckingRepo) Config() *provisioning.Repository { return s.cfg }
func (s *signatureCheckingRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return nil, nil
}
func (s *signatureCheckingRepo) Slug() string { return "example/repo" }
func (s *signatureCheckingRepo) VerifyRequest(req *http.Request) (*repository.VerifiedWebhookRequest, error) {
	s.verified = true
	if s.secret.IsZero() {
		return nil, io.ErrUnexpectedEOF
	}
	_, err := github.ValidatePayload(req, []byte(s.secret))
	if err != nil {
		return nil, errInvalidSignature()
	}
	return &repository.VerifiedWebhookRequest{}, nil
}
func (s *signatureCheckingRepo) ProcessRequest(context.Context, *repository.VerifiedWebhookRequest) (repository.WebhookEvent, error) {
	return repository.WebhookEvent{}, io.ErrUnexpectedEOF
}
func (s *signatureCheckingRepo) WebhookClient() repository.WebhookClient { return nil }
func (s *signatureCheckingRepo) WebhookURL() string                      { return "" }
func (s *signatureCheckingRepo) SubscribedEvents() []string              { return nil }

func errInvalidSignature() error {
	return &signatureError{msg: "invalid signature"}
}

type signatureError struct{ msg string }

func (e *signatureError) Error() string { return e.msg }

type countingBody struct {
	r io.Reader
	n int
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}
func (c *countingBody) Close() error { return nil }

type captureResponder struct{ err error }

func (c *captureResponder) Object(int, runtime.Object) {}
func (c *captureResponder) Error(err error)            { c.err = err }

type exposureCore struct {
	repo     repository.Repository
	inserted int
}

func (c *exposureCore) GetGroupVersion() schema.GroupVersion { return schema.GroupVersion{} }
func (c *exposureCore) GetHealthyRepository(context.Context, string) (repository.Repository, error) {
	return c.repo, nil
}
func (c *exposureCore) GetJobQueue() jobs.Queue { return rejectingQueue{inserted: &c.inserted} }
func (c *exposureCore) GetStatusPatcher() *appcontroller.RepositoryStatusPatcher {
	return nil
}
func (c *exposureCore) GetIncrementalPolicy() repository.IncrementalSyncPolicy {
	return repository.IncrementalSyncPolicy{}
}

// rejectingQueue records an insert. The handler must not reach it for an
// unverified delivery.
type rejectingQueue struct{ inserted *int }

func (q rejectingQueue) Insert(context.Context, string, provisioning.JobSpec) (*provisioning.Job, error) {
	*q.inserted++
	return nil, io.ErrUnexpectedEOF
}

func (q rejectingQueue) CleanupQueue(context.Context, string, string) (int, error) {
	return 0, nil
}

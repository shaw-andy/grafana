package webhooks

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/kube-openapi/pkg/spec3"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	provisioningapis "github.com/grafana/grafana/pkg/registry/apis/provisioning"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/webhooks/pullrequest"
	"github.com/grafana/grafana/pkg/services/apiserver"
	"github.com/grafana/grafana/pkg/services/rendering"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/prometheus/client_golang/prometheus"
)

// WebhookExtraBuilder is a function that returns an ExtraBuilder.
// It is used to add additional functionality for webhooks
type WebhookExtraBuilder struct {
	provisioningapis.ExtraBuilder
	isPublic    bool
	urlProvider func(ctx context.Context, namespace string) string
}

// FIXME: separate the URL provider from connector to simplify operators
func (b *WebhookExtraBuilder) WebhookURL(ctx context.Context, r *provisioning.Repository) string {
	if r.Spec.Webhook != nil && r.Spec.Webhook.BaseURL != "" {
		return buildWebhookURL(r.Spec.Webhook.BaseURL, r)
	}

	if !b.isPublic {
		return ""
	}

	return buildWebhookURL(b.urlProvider(ctx, r.GetNamespace()), r)
}

func buildWebhookURL(baseURL string, r *provisioning.Repository) string {
	gvr := provisioning.RepositoryResourceInfo.GroupVersionResource()
	return fmt.Sprintf(
		"%s/apis/%s/%s/namespaces/%s/%s/%s/webhook",
		strings.TrimRight(baseURL, "/"),
		gvr.Group,
		gvr.Version,
		r.GetNamespace(),
		gvr.Resource,
		r.GetName(),
	)
}

// privateNetworks are CIDR ranges that are not reachable from the public
// internet. Webhook providers (e.g. GitHub) cannot deliver to addresses in
// these ranges, so URLs resolving to them must not be treated as public.
var privateNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC1918
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC1918
	netip.MustParsePrefix("169.254.0.0/16"), // link-local / cloud metadata
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved / broadcast
	netip.MustParsePrefix("::/96"),          // unspecified, loopback, IPv4-compatible
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("fc00::/7"),       // IPv6 unique local (includes cloud metadata)
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour   = netip.MustParsePrefix("2002::/16")
)

// publicURLResolveTimeout bounds the hostname lookup isPublicURL does at
// startup so an unreachable resolver cannot stall Grafana boot.
const publicURLResolveTimeout = 5 * time.Second

// lookupHostAddrs reads net.DefaultResolver at call time so a process-wide
// resolver override is honored.
var lookupHostAddrs = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// isNonPublicAddr reports whether addr is in a range that webhook providers
// cannot deliver to. IPv6 forms that embed an IPv4 address (IPv4-mapped,
// NAT64, 6to4) are judged by the embedded IPv4 address as well.
func isNonPublicAddr(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() ||
		addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() {
		return true
	}
	for _, p := range privateNetworks {
		if p.Contains(addr) {
			return true
		}
	}
	if addr.Is6() {
		raw := addr.As16()
		switch {
		case nat64Prefix.Contains(addr):
			return isNonPublicAddr(netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]}))
		case sixToFour.Contains(addr):
			return isNonPublicAddr(netip.AddrFrom4([4]byte{raw[2], raw[3], raw[4], raw[5]}))
		}
	}
	return false
}

// isPublicURL reports whether rawURL is reachable from the public internet.
// It requires https and rejects localhost and Kubernetes-internal DNS
// suffixes. An IP literal must be outside every private/reserved range. A
// hostname is resolved once and every returned address must be outside those
// ranges; a failed or empty lookup is treated as not public so webhook
// handling stays off.
func isPublicURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return false
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}

	if strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".cluster.local") {
		return false
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		return !isNonPublicAddr(addr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), publicURLResolveTimeout)
	defer cancel()
	resolved, err := lookupHostAddrs(ctx, host)
	if err != nil || len(resolved) == 0 {
		return false
	}
	for _, r := range resolved {
		addr, ok := netip.AddrFromSlice(r.IP)
		if !ok || isNonPublicAddr(addr) {
			return false
		}
	}

	return true
}

func ProvideWebhooksWithImages(
	cfg *setting.Cfg,
	renderer rendering.Service,
	blobstore resource.ResourceClient,
	configProvider apiserver.RestConfigProvider,
	registry prometheus.Registerer,
) *WebhookExtraBuilder {
	// Webhook callbacks and screenshot images embedded in PR comments must be
	// reachable from the public internet (the Git provider fetches them
	// server-side). Prefer [provisioning] public_root_url when set; fall back
	// to AppURL. Clickable links stay on AppURL so internal reviewers reach
	// Grafana via the canonical, corp-network-friendly URL.
	publicURL := cfg.AppURL
	if cfg.ProvisioningPublicRootURL != "" {
		publicURL = cfg.ProvisioningPublicRootURL
	}
	urls := pullrequest.URLProvider{
		Internal: func(_ context.Context, _ string) string { return cfg.AppURL },
		Public:   func(_ context.Context, _ string) string { return publicURL },
	}
	isPublic := isPublicURL(publicURL)

	// Build the limiter once, outside the ExtraBuilder closure so multiple API versions (v0alpha, v1beta)
	// will still use the same rate limiter
	rateLimiter := NewConfiguredRateLimiter(cfg.ProvisioningWebhookRateLimitRPS, cfg.ProvisioningWebhookTrustedIPHeader)

	return &WebhookExtraBuilder{
		isPublic:    isPublic,
		urlProvider: urls.Public,
		ExtraBuilder: func(b *provisioningapis.APIBuilder) provisioningapis.Extra {
			clients := resources.NewClientFactory(configProvider)
			parsers := resources.NewParserFactory(clients, resources.IsFolderMetadataEnabled(cfg))

			screenshotRenderer := pullrequest.NewScreenshotRenderer(renderer, blobstore)
			render := NewRenderConnector(blobstore, b)
			webhook := NewWebhookConnector(
				isPublic,
				b,
				screenshotRenderer,
				registry,
				rateLimiter,
			)

			evaluator := pullrequest.NewEvaluator(screenshotRenderer, parsers, urls, registry)
			commenter := pullrequest.NewCommenter(cfg.ProvisioningAllowImageRendering, urls)
			pullRequestWorker := pullrequest.NewPullRequestWorker(evaluator, commenter, registry)

			return NewWebhookExtraWithImages(
				render,
				webhook,
				urls.Public,
				[]jobs.Worker{pullRequestWorker},
			)
		},
	}
}

func ProvideWebhooks(provisioningURL string, registry prometheus.Registerer, rateLimiter RateLimiter) *WebhookExtraBuilder {
	urlProvider := func(_ context.Context, _ string) string {
		return provisioningURL
	}

	isPublic := isPublicURL(urlProvider(context.Background(), ""))

	return &WebhookExtraBuilder{
		isPublic:    isPublic,
		urlProvider: urlProvider,
		ExtraBuilder: func(b *provisioningapis.APIBuilder) provisioningapis.Extra {
			screenshotRenderer := pullrequest.NewNoOpRenderer()
			webhook := NewWebhookConnector(isPublic, b, screenshotRenderer, registry, rateLimiter)

			return NewWebhookExtra(webhook)
		},
	}
}

// WebhookExtraWithImages implements the Extra interface for webhooks
// to wrap around
type WebhookExtraWithImages struct {
	render  *renderConnector
	webhook *webhookConnector
	workers []jobs.Worker
}

func NewWebhookExtraWithImages(
	render *renderConnector,
	webhook *webhookConnector,
	urlProvider func(ctx context.Context, namespace string) string,
	workers []jobs.Worker,
) *WebhookExtraWithImages {
	return &WebhookExtraWithImages{
		render:  render,
		webhook: webhook,
		workers: workers,
	}
}

// Authorize delegates authorization to the webhook connector
func (e *WebhookExtraWithImages) Authorize(ctx context.Context, a authorizer.Attributes) (decision authorizer.Decision, reason string, err error) {
	webhookDecision, webhookReason, webhookErr := e.webhook.Authorize(ctx, a)
	if webhookDecision != authorizer.DecisionNoOpinion {
		return webhookDecision, webhookReason, webhookErr
	}

	return e.render.Authorize(ctx, a)
}

// UpdateStorage updates the storage with both render and webhook connectors
func (e *WebhookExtraWithImages) UpdateStorage(storage map[string]rest.Storage) error {
	if err := e.webhook.UpdateStorage(storage); err != nil {
		return err
	}

	return e.render.UpdateStorage(storage)
}

// PostProcessOpenAPI processes OpenAPI specs for both connectors
func (e *WebhookExtraWithImages) PostProcessOpenAPI(oas *spec3.OpenAPI) error {
	if err := e.webhook.PostProcessOpenAPI(oas); err != nil {
		return err
	}

	return e.render.PostProcessOpenAPI(oas)
}

type WebhookExtra struct {
	webhook *webhookConnector
}

func NewWebhookExtra(webhook *webhookConnector) *WebhookExtra {
	return &WebhookExtra{webhook: webhook}
}

// Authorize delegates authorization to the webhook connector
func (e *WebhookExtra) Authorize(ctx context.Context, a authorizer.Attributes) (decision authorizer.Decision, reason string, err error) {
	return e.webhook.Authorize(ctx, a)
}

// UpdateStorage updates the storage with webhook connector
func (e *WebhookExtra) UpdateStorage(storage map[string]rest.Storage) error {
	return e.webhook.UpdateStorage(storage)
}

// PostProcessOpenAPI processes OpenAPI specs for webhook connectors
func (e *WebhookExtra) PostProcessOpenAPI(oas *spec3.OpenAPI) error {
	return e.webhook.PostProcessOpenAPI(oas)
}

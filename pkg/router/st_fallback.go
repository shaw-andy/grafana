package router

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/grafana/authlib/types"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sony/gobreaker/v2"
	"golang.org/x/sync/singleflight"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/util/errhttp"
)

// LoaderWithSingleTenantFallback supplies the standalone router's handler for unregistered API groups.
type LoaderWithSingleTenantFallback interface {
	SingleTenantFallback() http.Handler
}

const (
	// Bound stale routing after a rename, move, or deletion; cache hits do not extend this TTL.
	singleTenantCacheTTL = 6 * time.Hour
	// Retry unknown stacks sooner so newly created stacks can become reachable.
	singleTenantNotFoundTTL   = 30 * time.Second
	singleTenantLookupTimeout = 5 * time.Second
)

type singleTenantHost struct {
	host      *url.URL
	expiresAt time.Time
}

// singleTenantFallback forwards requests without a matching multi-tenant route to
// the single-tenant stack identified by the request namespace. Although this is
// not an ideal routing path, it gives clients a single entry point that will
// resolve ALL /apis requests regardless where they live (MT, or ST)
type singleTenantFallback struct {
	cache         *lru.Cache[int64, singleTenantHost]
	breakerMu     sync.Mutex
	breakers      *lru.Cache[string, *gobreaker.CircuitBreaker[struct{}]]
	lookups       singleflight.Group
	resolveHost   func(context.Context, int64) (string, error)
	discoveryHost *url.URL
	// authn verifies callers before anything is forwarded; nil rejects every request.
	authn authn.TokenAuthenticator
	// transport reaches the operator-configured discovery host.
	transport *http.Transport
	// stackTransport reaches stack URLs returned by Grafana.com and refuses
	// to connect to non-public addresses.
	stackTransport *http.Transport
}

type singleTenantFallbackOptions struct {
	cacheSize     int
	resolveHost   func(context.Context, int64) (string, error)
	discoveryHost *url.URL
	authn         authn.TokenAuthenticator
	transport     *http.Transport
}

func newSingleTenantFallback(opts singleTenantFallbackOptions) (*singleTenantFallback, error) {
	cache, err := lru.New[int64, singleTenantHost](opts.cacheSize)
	if err != nil {
		return nil, err
	}

	if opts.resolveHost == nil {
		return nil, fmt.Errorf("single-tenant host resolver is required")
	}
	if u := opts.discoveryHost; u != nil && ((u.Scheme != "http" && u.Scheme != "https") || u.Host == "") {
		return nil, fmt.Errorf("single-tenant discovery URL must be an absolute HTTP(S) URL")
	}

	if opts.transport == nil {
		opts.transport = http.DefaultTransport.(*http.Transport).Clone()
	}

	// The host cache above has already validated the capacity.
	breakers, _ := lru.New[string, *gobreaker.CircuitBreaker[struct{}]](opts.cacheSize)
	return &singleTenantFallback{
		breakers:       breakers,
		cache:          cache,
		resolveHost:    opts.resolveHost,
		discoveryHost:  opts.discoveryHost,
		authn:          opts.authn,
		transport:      opts.transport,
		stackTransport: newPublicOnlyTransport(opts.transport),
	}, nil
}

// newPublicOnlyTransport checks the address actually dialed, so a stack
// hostname that resolves to an internal address is refused as well. Proxies
// are disabled because the check would otherwise apply to the proxy address.
func newPublicOnlyTransport(base *http.Transport) *http.Transport {
	t := base.Clone()
	t.Proxy = nil
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			addrPort, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("single-tenant stack address %q: %w", address, err)
			}
			if !isPublicAddr(addrPort.Addr()) {
				return fmt.Errorf("single-tenant stack address %q is not a public address", address)
			}
			return nil
		},
	}
	t.DialContext = dialer.DialContext
	return t
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func isPublicStackHost(hostname string) bool {
	hostname = strings.TrimSuffix(strings.ToLower(hostname), ".")
	if hostname == "" || hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") {
		return false
	}
	if addr, err := netip.ParseAddr(hostname); err == nil {
		return isPublicAddr(addr)
	}
	return true
}

func (st *singleTenantFallback) cachedHost(stackID int64) (*url.URL, bool) {
	entry, ok := st.cache.Get(stackID)
	return entry.host, ok && time.Now().Before(entry.expiresAt)
}

func (st *singleTenantFallback) hostForNamespace(ctx context.Context, namespace string) (*url.URL, error) {
	info, err := types.ParseNamespace(namespace)
	if err != nil || info.StackID < 1 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if host, ok := st.cachedHost(info.StackID); ok {
		return host, nil
	}

	result := st.lookups.DoChan(strconv.FormatInt(info.StackID, 10), func() (any, error) {
		return st.lookupHost(ctx, info.StackID)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-result:
		if result.Err != nil {
			return nil, result.Err
		}
		return result.Val.(*url.URL), nil
	}
}

func (st *singleTenantFallback) lookupHost(ctx context.Context, stackID int64) (*url.URL, error) {
	if host, ok := st.cachedHost(stackID); ok {
		return host, nil
	}
	// One caller cancelling must not cancel the lookup shared by other callers.
	lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), singleTenantLookupTimeout)
	defer cancel()
	host, err := st.resolveHost(lookupCtx, stackID)
	if err != nil {
		return nil, err
	}
	var target *url.URL
	if host != "" {
		target, err = url.Parse(host)
		if err != nil {
			return nil, err
		}
		if (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil {
			return nil, fmt.Errorf("invalid stack host URL: %q", host)
		}
		if !isPublicStackHost(target.Hostname()) {
			return nil, fmt.Errorf("stack host URL is not a public host: %q", host)
		}
	}
	ttl := singleTenantCacheTTL
	if target == nil {
		ttl = singleTenantNotFoundTTL
	}
	st.cache.Add(stackID, singleTenantHost{host: target, expiresAt: time.Now().Add(ttl)})
	return target, nil
}

func (st *singleTenantFallback) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	parts := strings.Split(strings.TrimPrefix(req.URL.Path, "/"), "/")
	if len(parts) > 4 && parts[0] == "apis" && parts[1] != "" && parts[2] != "" && parts[3] == "namespaces" && parts[4] != "" {
		caller := authenticateAccessToken(w, req, st.authn, "router.singletenant.authenticate")
		if caller == nil {
			return
		}
		info, err := types.ParseNamespace(parts[4])
		if err != nil || info.StackID < 1 {
			http.NotFound(w, req)
			return
		}
		if !callerMayAccessStack(caller, info.StackID) {
			_ = errhttp.Write(req.Context(), apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, parts[4], fmt.Errorf("access token is not valid for this stack")), w)
			return
		}
		host, err := st.hostForNamespace(req.Context(), parts[4])
		if err != nil {
			http.Error(w, "stack lookup unavailable", http.StatusServiceUnavailable)
			return
		}
		if host == nil {
			http.NotFound(w, req)
			return
		}
		st.forward(host, parts[1], st.stackTransport, w, req)
		return
	}
	// The discovery host supplies metadata, never tenant resources or mutations.
	if st.discoveryHost != nil && (req.Method == http.MethodGet || req.Method == http.MethodHead) && isSingleTenantDiscoveryPath(req.URL.Path) {
		if authenticateAccessToken(w, req, st.authn, "router.singletenant.authenticate") == nil {
			return
		}
		// Namespaced requests require a nonempty group, so discovery cannot collide with them.
		st.forward(st.discoveryHost, "", st.transport, w, req)
		return
	}
	http.NotFound(w, req)
}

// callerMayAccessStack allows tokens issued for the stack itself or for all namespaces.
func callerMayAccessStack(caller identity.Requester, stackID int64) bool {
	namespace := caller.GetNamespace()
	if namespace == "*" {
		return true
	}
	info, err := types.ParseNamespace(namespace)
	return err == nil && info.StackID == stackID
}

func isSingleTenantDiscoveryPath(path string) bool {
	path = strings.TrimSuffix(path, "/")
	if path == apisPrefix || path == openapiV3Prefix {
		return true
	}
	if rest, ok := strings.CutPrefix(path, apisPrefix+"/"); ok {
		parts := strings.Split(rest, "/")
		return (len(parts) == 1 && parts[0] != "") || (len(parts) == 2 && parts[0] != "" && parts[1] != "")
	}
	_, _, ok := parseOpenAPIGroupVersionPath(path)
	return ok
}

func (st *singleTenantFallback) forward(host *url.URL, group string, transport *http.Transport, w http.ResponseWriter, req *http.Request) {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(host)
		},
		Transport:      newBackendTransport(transport),
		ModifyResponse: rejectBackendRedirects,
	}
	serveThroughBreaker(st.breakerForDestination(host, group), group, proxy, w, req)
}

// ST groups span multiple hosts, so their handler isolates breakers by destination and group.
func (*singleTenantFallback) managesCircuitBreaking() {}

func (st *singleTenantFallback) breakerForDestination(host *url.URL, group string) *gobreaker.CircuitBreaker[struct{}] {
	key := host.Scheme + "://" + host.Host + "#" + group
	st.breakerMu.Lock()
	defer st.breakerMu.Unlock()
	if breaker, ok := st.breakers.Get(key); ok {
		return breaker
	}
	breaker := newGroupBreaker(key)
	st.breakers.Add(key, breaker)
	return breaker
}

// Helper function called when the fallback is directly used as a loader (testing)
func (st *singleTenantFallback) SingleTenantFallback() http.Handler {
	return st
}

// Load implements [RoutesLoader].
func (st *singleTenantFallback) Load(ctx context.Context) ([]Backend, error) {
	if st.discoveryHost == nil {
		return nil, nil
	}
	client := &http.Client{Transport: st.transport, Timeout: singleTenantLookupTimeout}

	groups, err := discoverGroups(ctx, client, st.discoveryHost.String())
	if err != nil {
		return nil, err
	}

	backends := make([]Backend, 0, len(groups))
	for _, group := range groups {
		groupJSON, err := json.Marshal(group)
		if err != nil {
			return nil, fmt.Errorf("fingerprinting single-tenant discovery: %w", err)
		}
		backends = append(backends, &fallbackBackend{
			group: group,
			key:   "st:" + hashHex(string(groupJSON)),
			st:    st,
		})
	}
	return backends, nil
}

func (st *singleTenantFallback) Notify(ctx context.Context) (<-chan struct{}, error) {
	dirty := make(chan struct{}, 1)
	go func() {
		defer close(dirty)
		st.notifyDiscoveryChanges(ctx, dirty)
	}()
	return dirty, nil
}

func (st *singleTenantFallback) notifyDiscoveryChanges(ctx context.Context, dirty chan<- struct{}) {
	if st.discoveryHost == nil {
		<-ctx.Done()
		return
	}
	// Run performs the initial load; periodic signals retry failures and refresh group membership.
	ticker := time.NewTicker(defaultAggregatePollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			select {
			case dirty <- struct{}{}:
			default:
			}
		}
	}
}

var (
	_ RoutesLoader = (*singleTenantFallback)(nil)
	_ Backend      = (*fallbackBackend)(nil)
)

type fallbackBackend struct {
	group v1.APIGroup
	key   string
	st    http.Handler
}

// Group implements [Backend].
func (f *fallbackBackend) Group() v1.APIGroup {
	return f.group
}

// Key implements [Backend].
func (f *fallbackBackend) Key() string {
	return f.key
}

// Load implements [Backend].
func (f *fallbackBackend) Load(context.Context) (http.Handler, error) {
	return f.st, nil
}

// The results of this call are cached
func newGComURLResolver(gcomBaseURL string, gcomToken string) func(context.Context, int64) (string, error) {
	// mirroring grafana's pkg/services/gcom
	type instance struct {
		ID   int    `json:"id"`
		Slug string `json:"slug"`
		Name string `json:"name"`
		URL  string `json:"url"`
	}

	return func(ctx context.Context, stackID int64) (string, error) {
		url, err := url.JoinPath(gcomBaseURL, "instances", strconv.FormatInt(stackID, 10))
		if err != nil {
			return "", err
		}

		// #nosec G704 -- the base URL is operator-controlled Grafana configuration and stackID is an integer.
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", fmt.Errorf("creating gcom instance request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+gcomToken)
		// #nosec G704 -- req targets the operator-controlled Grafana.com API URL constructed above.
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("fetching gcom instance: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode == http.StatusNotFound {
			return "", nil
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("fetching gcom instance: unexpected status code %d", resp.StatusCode)
		}

		var result instance
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return "", fmt.Errorf("decoding gcom instance: %w", err)
		}
		return result.URL, nil
	}
}

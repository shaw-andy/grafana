package remote

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
	"time"

	amv2 "github.com/prometheus/alertmanager/api/v2/models"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	alertingModels "github.com/grafana/alerting/models"
	alertingNotify "github.com/grafana/alerting/notify"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/ngalert/remote/client"
	ngfakes "github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretsManager "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	orgA int64 = 1
	orgB int64 = 2

	orgAReceiver = "org-a-mail"
	orgBReceiver = "org-b-webhook"

	routeAlertName   = "route-check"
	silenceAlertName = "silence-check"
)

// TestRemotePrimaryIsolatesOrganizations runs the remote-primary Alertmanager
// factory for two organizations against one configured tenant. Each organization
// uploads its notification configuration, organization B creates a silence, and
// organization A's alerts are posted to the remote.
//
// The stand-in remote keeps one configuration and one silence set per tenant
// identity, which is how Grafana Mimir 3.0.9 applies a promoted Grafana
// configuration and serves the Alertmanager API (see the comments on the
// stand-in). Alerts are then matched with the root route and silence matchers
// of that tenant.
func TestRemotePrimaryIsolatesOrganizations(t *testing.T) {
	t.Run("tenant header", func(t *testing.T) {
		assertOrganizationsAreIsolated(t, "")
	})
	t.Run("basic auth username", func(t *testing.T) {
		// Placeholder only. The configured tenant is sent as the username.
		assertOrganizationsAreIsolated(t, "placeholder-password")
	})
}

func assertOrganizationsAreIsolated(t *testing.T, password string) {
	t.Helper()

	remote := newTenantIsolatingAlertmanager()
	server := httptest.NewServer(remote)
	t.Cleanup(server.Close)

	ctx := context.Background()
	secretsService := secretsManager.SetupTestService(t, fakes.NewFakeSecretsStore())
	crypto := notifier.NewCrypto(secretsService, nil, log.NewNopLogger())
	store := ngfakes.NewFakeKVStore(t)

	cfg := AlertmanagerConfig{
		URL:               server.URL,
		TenantID:          "shared-tenant",
		BasicAuthPassword: password,
		DefaultConfig:     setting.GetAlertmanagerDefaultConfiguration(),
		ExternalURL:       "http://127.0.0.1:3000",
		SyncInterval:      0,
	}
	factory := NewRemotePrimaryFactory(
		cfg,
		store,
		crypto,
		metrics.NewRemoteAlertmanagerMetrics(prometheus.NewRegistry()),
		tracing.InitializeTracerForTest(),
		featuremgmt.WithFeatures(),
	)(func(context.Context, int64) (notifier.Alertmanager, error) {
		return readyInternalAlertmanager{}, nil
	})

	amA, errA := factory(ctx, orgA)
	require.NoError(t, errA)
	t.Cleanup(amA.StopAndWait)

	amB, errB := factory(ctx, orgB)
	if errB == nil {
		t.Cleanup(amB.StopAndWait)
	}

	appliedA, err := applyReceiverConfig(ctx, amA, orgAReceiver)
	require.NoError(t, err)
	require.True(t, appliedA)
	appliedB := false
	if errB == nil {
		var applyErr error
		appliedB, applyErr = applyReceiverConfig(ctx, amB, orgBReceiver)
		if applyErr != nil {
			require.Empty(t, remote.tenantForReceiver(orgBReceiver), "a refused configuration must not be uploaded")
		}
	}

	alertmanagers := map[int64]notifier.Alertmanager{}
	if amA != nil {
		alertmanagers[orgA] = amA
	}
	if amB != nil {
		alertmanagers[orgB] = amB
	}
	moa := notifier.NewTestMultiOrgAlertmanager(t,
		notifier.WithSkipLoad(),
		notifier.WithOrgs([]int64{orgA, orgB}),
		notifier.WithAlertmanagers(alertmanagers),
	)

	silenceStored := false
	silenceID := ""
	if errB == nil && amB.Ready() {
		silence := models.SilenceGen()()
		silence.Matchers = amv2.Matchers{
			{Name: new("alertname"), Value: new(silenceAlertName), IsRegex: new(false), IsEqual: new(true)},
		}
		id, err := moa.CreateSilence(ctx, orgB, silence)
		if err != nil {
			require.NotEqual(t, remote.tenantForReceiver(orgAReceiver), remote.silenceTenant(), "a refused silence must not be stored for the other organization")
		} else {
			silenceStored = true
			silenceID = id
		}
	}

	if appliedA && amA.Ready() {
		waitForSender(t, amA)
		am, err := moa.AlertmanagerFor(orgA)
		require.NoError(t, err)
		require.NoError(t, am.PutAlerts(ctx, apimodels.PostableAlerts{PostableAlerts: []amv2.PostableAlert{
			genAlert(true, map[string]string{"alertname": routeAlertName}),
			genAlert(true, map[string]string{"alertname": silenceAlertName}),
		}}))
	}

	require.Eventually(t, func() bool {
		return remote.deliveryCount() >= expectedDeliveries(appliedA, amA)
	}, 15*time.Second, 50*time.Millisecond)
	if silenceStored {
		require.Empty(t, remote.badSilenceBodies(), "silence request could not be matched")
	}

	routeReceiver, routeTenant := remote.delivery(routeAlertName)
	silenceReceiver, silenceTenant := remote.delivery(silenceAlertName)

	assert.Equal(t, orgAReceiver, routeReceiver, "organization A's alert must follow organization A's route")
	assert.Equal(t, orgAReceiver, silenceReceiver, "organization B's silence must not suppress organization A's alert")
	assert.NotEmpty(t, routeTenant)
	assert.Equal(t, routeTenant, silenceTenant)

	if len(remote.stateTenantIDs()) > 1 {
		assert.NotEqual(t, 1, uniqueCount(remote.stateTenantIDs()), "organization state uploads must not share one tenant")
	}
	if appliedB {
		assert.NotEqual(t, routeTenant, remote.tenantForReceiver(orgBReceiver), "organization B's configuration must not be promoted onto the tenant that receives organization A's alerts")
	} else {
		assert.Empty(t, remote.tenantForReceiver(orgBReceiver), "a refused configuration must not be uploaded")
	}
	if silenceStored {
		assert.NotEmpty(t, remote.silenceTenants(), "organization B's silence did not reach the remote")
		assert.NotContains(t, remote.silenceTenants(), routeTenant, "organization B's silence must not be stored on organization A's tenant")
		deleteErr := moa.DeleteSilence(ctx, orgB, silenceID)
		if deleteErr != nil {
			assert.NotContains(t, remote.deletedSilenceTenants(), routeTenant, "a refused silence delete must not address organization A's tenant")
		} else {
			assert.NotContains(t, remote.deletedSilenceTenants(), routeTenant, "deleting organization B's silence must not address organization A's tenant")
		}
	}
}

func expectedDeliveries(applied bool, am notifier.Alertmanager) int {
	if applied && am != nil && am.Ready() {
		return 2
	}
	return 0
}

func applyReceiverConfig(ctx context.Context, am notifier.Alertmanager, receiver string) (bool, error) {
	raw := []byte(`{"template_files":{},"alertmanager_config":{"route":{"receiver":"` + receiver + `","group_by":["alertname"]},"receivers":[{"name":"` + receiver + `","grafana_managed_receiver_configs":[{"name":"email","type":"email","disableResolveMessage":false,"settings":{"addresses":"<notify@example.com>"}}]}]}}`)
	parsed, err := notifier.Load(raw)
	if err != nil {
		return false, err
	}
	cfg, err := notifier.PostableAPIConfigToNotificationsConfiguration(*parsed, alertingNotify.DynamicLimits{})
	if err != nil {
		return false, err
	}
	return am.ApplyConfig(ctx, cfg)
}

func waitForSender(t *testing.T, am notifier.Alertmanager) {
	t.Helper()
	forked, ok := am.(*RemotePrimaryForkedAlertmanager)
	require.True(t, ok)
	remoteAM, ok := forked.remote.(*Alertmanager)
	require.True(t, ok)
	require.Eventually(t, func() bool {
		return len(remoteAM.sender.Alertmanagers()) > 0
	}, 10*time.Second, 50*time.Millisecond)
}

// tenantIsolatingAlertmanager is a stand-in for the remote Alertmanager Grafana
// drives. Tenant identity is the X-Scope-OrgID header, which Mimir 3.0.9 copies
// into the request context (vendor/github.com/grafana/dskit/user/http.go
// ExtractOrgIDFromHTTPRequest) and then requires for every Grafana
// configuration and Alertmanager request (pkg/alertmanager/api_grafana.go
// SetUserGrafanaConfig and pkg/alertmanager/multitenant.go serveRequest).
// When Grafana is configured with a password it sends that tenant as the basic
// auth username instead of the header (MimirAuthRoundTripper); this stand-in
// uses that username as the same tenant key.
//
// A promoted Grafana configuration replaces the configuration for that tenant
// (multitenant.go computeConfig and setConfig). An alert is notified to the
// receiver of the matching route (prometheus-alertmanager dispatch/route.go
// Match, at the version pinned by go.mod) unless an active silence matches
// every matcher (pkg/labels/matcher.go Matchers.Matches), in which case
// MuteStage drops it (notify/notify.go MuteStage.Exec).
type tenantIsolatingAlertmanager struct {
	mu           sync.Mutex
	tenant       map[string]*remoteTenant
	badSilence   []string
	stateTenants []string
}

type remoteTenant struct {
	route           *postedRoute
	promoted        bool
	silences        [][]silenceMatcher
	deliveries      []alertDelivery
	deletedSilences bool
}

type silenceMatcher struct {
	name    string
	value   string
	isRegex bool
	isEqual bool
}

type alertDelivery struct {
	alertName string
	receiver  string
	silenced  bool
}

func newTenantIsolatingAlertmanager() *tenantIsolatingAlertmanager {
	return &tenantIsolatingAlertmanager{tenant: map[string]*remoteTenant{}}
}

func (s *tenantIsolatingAlertmanager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	identity := tenantIdentity(r)
	body, _ := io.ReadAll(r.Body)

	switch {
	case r.URL.Path == "/alertmanager/-/ready":
		w.WriteHeader(http.StatusOK)
		return
	case r.URL.Path == "/api/v1/grafana/config/status" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "success",
			"data":   map[string]any{"configuration_hash": "", "created": 0},
		})
		return
	case r.URL.Path == "/api/v1/grafana/config" && r.Method == http.MethodPost:
		s.storeConfig(identity, body)
		writeJSON(w, http.StatusOK, map[string]any{"status": "success"})
		return
	case r.URL.Path == "/api/v1/grafana/state" && r.Method == http.MethodPost:
		s.mu.Lock()
		s.stateTenants = append(s.stateTenants, identity)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": "success"})
		return
	case r.URL.Path == "/alertmanager/api/v2/silences" && r.Method == http.MethodPost:
		s.storeSilence(identity, body)
		writeJSON(w, http.StatusOK, map[string]any{"silenceID": "silence-from-org-b"})
		return
	case r.Method == http.MethodDelete && len(r.URL.Path) > len("/alertmanager/api/v2/silence/"):
		s.deleteSilences(identity)
		writeJSON(w, http.StatusOK, map[string]any{"status": "success"})
		return
	case r.URL.Path == "/alertmanager/api/v2/alerts" && r.Method == http.MethodPost:
		s.acceptAlerts(identity, body)
		w.WriteHeader(http.StatusOK)
		return
	default:
		http.NotFound(w, r)
	}
}

func tenantIdentity(r *http.Request) string {
	if id := r.Header.Get(client.MimirTenantHeader); id != "" {
		return "header:" + id
	}
	if user, _, ok := r.BasicAuth(); ok && user != "" {
		return "basic:" + user
	}
	return ""
}

func (s *tenantIsolatingAlertmanager) storeConfig(identity string, body []byte) {
	var payload struct {
		Promoted      bool `json:"promoted"`
		Configuration struct {
			AlertmanagerConfig struct {
				Route *postedRoute `json:"route"`
			} `json:"alertmanager_config"`
		} `json:"configuration"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Configuration.AlertmanagerConfig.Route == nil {
		return
	}
	// Unpromoted Grafana configuration is ignored and does not replace the
	// tenant's running configuration.
	if !payload.Promoted {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.stateLocked(identity)
	state.promoted = true
	state.route = payload.Configuration.AlertmanagerConfig.Route
}

type postedRoute struct {
	Receiver       string         `json:"receiver"`
	Continue       bool           `json:"continue"`
	ObjectMatchers [][3]string    `json:"object_matchers"`
	Routes         []*postedRoute `json:"routes"`
}

// leafReceiver walks the route the way dispatch.Route.Match does for an alert
// with the given labels. A nil label set matches only routes with no matchers,
// which is the root of the configurations this test uploads.
func (r *postedRoute) leafReceiver(labels map[string]string) string {
	if r == nil || !r.matches(labels) {
		return ""
	}
	for _, child := range r.Routes {
		if child == nil || !child.matches(labels) {
			continue
		}
		got := child.leafReceiver(labels)
		if !child.Continue {
			return got
		}
	}
	return r.Receiver
}

func (r *postedRoute) matches(labels map[string]string) bool {
	for _, matcher := range r.ObjectMatchers {
		if len(matcher) != 3 || !objectMatcherMatches(matcher[0], matcher[1], matcher[2], labels) {
			return false
		}
	}
	return true
}

func objectMatcherMatches(name, op, value string, labelSet map[string]string) bool {
	got := ""
	if labelSet != nil {
		got = labelSet[name]
	}
	// Operators are the ones prometheus-alertmanager MatchType.String returns
	// at the version pinned in go.mod: "=", "!=", "=~", "!~".
	switch op {
	case "=":
		return got == value
	case "!=":
		return got != value
	case "=~":
		re, err := regexp.Compile(value)
		return err == nil && re.MatchString(got)
	case "!~":
		re, err := regexp.Compile(value)
		return err == nil && !re.MatchString(got)
	default:
		return false
	}
}

func (s *tenantIsolatingAlertmanager) storeSilence(identity string, body []byte) {
	var payload struct {
		Matchers []struct {
			Name    string `json:"name"`
			Value   string `json:"value"`
			IsRegex bool   `json:"isRegex"`
			IsEqual *bool  `json:"isEqual"`
		} `json:"matchers"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || len(payload.Matchers) == 0 {
		s.mu.Lock()
		s.badSilence = append(s.badSilence, string(body))
		s.mu.Unlock()
		return
	}
	matchers := make([]silenceMatcher, 0, len(payload.Matchers))
	for _, matcher := range payload.Matchers {
		isEqual := true
		if matcher.IsEqual != nil {
			isEqual = *matcher.IsEqual
		}
		matchers = append(matchers, silenceMatcher{
			name:    matcher.Name,
			value:   matcher.Value,
			isRegex: matcher.IsRegex,
			isEqual: isEqual,
		})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.stateLocked(identity)
	state.silences = append(state.silences, matchers)
}

func (s *tenantIsolatingAlertmanager) deleteSilences(identity string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.stateLocked(identity)
	state.silences = nil
	state.deletedSilences = true
}

func (s *tenantIsolatingAlertmanager) acceptAlerts(identity string, body []byte) {
	var alerts []struct {
		Labels map[string]string `json:"labels"`
	}
	if err := json.Unmarshal(body, &alerts); err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.stateLocked(identity)
	for _, alert := range alerts {
		name := alert.Labels["alertname"]
		silenced := silenceMatches(state.silences, alert.Labels)
		receiver := ""
		if !silenced && state.route != nil {
			receiver = state.route.leafReceiver(alert.Labels)
		}
		state.deliveries = append(state.deliveries, alertDelivery{
			alertName: name,
			receiver:  receiver,
			silenced:  silenced,
		})
	}
}

func silenceMatches(silences [][]silenceMatcher, alertLabels map[string]string) bool {
	for _, silence := range silences {
		if len(silence) == 0 {
			continue
		}
		matched := true
		for _, matcher := range silence {
			got := alertLabels[matcher.name]
			var ok bool
			if matcher.isRegex {
				re, err := regexp.Compile(matcher.value)
				ok = err == nil && re.MatchString(got)
			} else {
				ok = got == matcher.value
			}
			if matcher.isEqual != ok {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func (s *tenantIsolatingAlertmanager) stateLocked(identity string) *remoteTenant {
	state, ok := s.tenant[identity]
	if !ok {
		state = &remoteTenant{}
		s.tenant[identity] = state
	}
	return state
}

func (s *tenantIsolatingAlertmanager) deliveryCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, state := range s.tenant {
		count += len(state.deliveries)
	}
	return count
}

func (s *tenantIsolatingAlertmanager) delivery(alertName string) (receiver, tenant string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, state := range s.tenant {
		for _, delivery := range state.deliveries {
			if delivery.alertName == alertName {
				if delivery.silenced {
					return "", id
				}
				return delivery.receiver, id
			}
		}
	}
	return "", ""
}

func (s *tenantIsolatingAlertmanager) tenantForReceiver(receiver string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, state := range s.tenant {
		if state.promoted && state.route != nil && state.route.leafReceiver(nil) == receiver {
			return id
		}
	}
	return ""
}

func (s *tenantIsolatingAlertmanager) stateTenantIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.stateTenants...)
}

func uniqueCount(ids []string) int {
	seen := map[string]struct{}{}
	for _, id := range ids {
		seen[id] = struct{}{}
	}
	return len(seen)
}

func (s *tenantIsolatingAlertmanager) badSilenceBodies() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.badSilence...)
}

func (s *tenantIsolatingAlertmanager) silenceTenant() string {
	ids := s.silenceTenants()
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

func (s *tenantIsolatingAlertmanager) silenceTenants() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id, state := range s.tenant {
		if len(state.silences) > 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *tenantIsolatingAlertmanager) deletedSilenceTenants() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id, state := range s.tenant {
		if state.deletedSilences {
			ids = append(ids, id)
		}
	}
	return ids
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// readyInternalAlertmanager is the per-organization Alertmanager that remote
// primary keeps beside the remote one. These tests only need it to accept the
// replicated configuration and report ready.
type readyInternalAlertmanager struct{}

func (readyInternalAlertmanager) ApplyConfig(context.Context, alertingNotify.NotificationsConfiguration) (bool, error) {
	return true, nil
}
func (readyInternalAlertmanager) GetStatus(context.Context) (apimodels.GettableStatus, error) {
	return apimodels.GettableStatus{}, nil
}
func (readyInternalAlertmanager) CreateSilence(context.Context, *apimodels.PostableSilence) (string, error) {
	return "", nil
}
func (readyInternalAlertmanager) DeleteSilence(context.Context, string) error { return nil }
func (readyInternalAlertmanager) GetSilence(context.Context, string) (apimodels.GettableSilence, error) {
	return apimodels.GettableSilence{}, nil
}
func (readyInternalAlertmanager) ListSilences(context.Context, []string) (apimodels.GettableSilences, error) {
	return nil, nil
}
func (readyInternalAlertmanager) SilenceState(context.Context) (alertingNotify.SilenceState, error) {
	return alertingNotify.SilenceState{}, nil
}
func (readyInternalAlertmanager) GetAlerts(context.Context, bool, bool, bool, []string, string) (apimodels.GettableAlerts, error) {
	return nil, nil
}
func (readyInternalAlertmanager) GetAlertGroups(context.Context, bool, bool, bool, []string, string) (apimodels.AlertGroups, error) {
	return nil, nil
}
func (readyInternalAlertmanager) PutAlerts(context.Context, apimodels.PostableAlerts) error {
	return nil
}
func (readyInternalAlertmanager) GetReceivers(context.Context) ([]alertingModels.ReceiverStatus, error) {
	return nil, nil
}
func (readyInternalAlertmanager) TestIntegration(context.Context, string, models.Integration, alertingModels.TestReceiversConfigAlertParams) (alertingModels.IntegrationStatus, error) {
	return alertingModels.IntegrationStatus{}, nil
}
func (readyInternalAlertmanager) TestTemplate(context.Context, apimodels.TestTemplatesConfigBodyParams) (*notifier.TestTemplatesResults, error) {
	return nil, nil
}
func (readyInternalAlertmanager) StopAndWait() {}
func (readyInternalAlertmanager) Ready() bool  { return true }

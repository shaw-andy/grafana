package notifier

import (
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	gokitlog "github.com/go-kit/log"
	"github.com/prometheus/alertmanager/nflog"
	nflogpb "github.com/prometheus/alertmanager/nflog/nflogpb"
	"github.com/prometheus/alertmanager/silence"
	silencepb "github.com/prometheus/alertmanager/silence/silencepb"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	amv2 "github.com/prometheus/alertmanager/api/v2/models"

	alertingCluster "github.com/grafana/alerting/cluster"

	"github.com/grafana/grafana/pkg/infra/log"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/alertmanager_mock"
	"github.com/grafana/grafana/pkg/setting"
)

// TestHAGossipRejectsUnauthenticatedPeer is the spec for alerting HA gossip.
// It fails while a peer that is not listed in ha_peers can join the memberlist
// listener with no TLS and no gossip encryption key, read silences and the
// notification log, and merge silences or broadcast alerts into the instance.
// ha_label is only a routing hint: knowing it must not be enough to join.
func TestHAGossipRejectsUnauthenticatedPeer(t *testing.T) {
	const orgID int64 = 1

	cases := []struct {
		name   string
		label  string
		listen string
	}{
		// Default listen address from conf/defaults.ini. Peer.Leave does not
		// close the memberlist socket, so the labeled case uses another port.
		{name: "default empty label", label: "", listen: ""},
		{name: "shared cluster label is not a credential", label: "prod", listen: "0.0.0.0:9095"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := loadHAGossipConfig(t, tc.label, tc.listen)
			if tc.listen == "" {
				require.Equal(t, "0.0.0.0:9094", cfg.UnifiedAlerting.HAListenAddr)
			} else {
				require.Equal(t, tc.listen, cfg.UnifiedAlerting.HAListenAddr)
			}
			require.Equal(t, tc.label, cfg.UnifiedAlerting.HALabel)
			require.NotContains(t, cfg.UnifiedAlerting.HAPeers, reachableDialAddr(cfg.UnifiedAlerting.HAListenAddr))

			listenAddr := cfg.UnifiedAlerting.HAListenAddr
			dialTarget := reachableDialAddr(listenAddr)
			// Fail closed if something else already owns the port, so a refused
			// startup is not mistaken for a free socket that belongs to us.
			probe, err := net.Listen("tcp", dialTarget)
			require.NoError(t, err, "listen address %s is already taken", dialTarget)
			require.NoError(t, probe.Close())

			moa := &MultiOrgAlertmanager{
				logger:        log.New("ngalert.multiorg.alertmanager"),
				metrics:       metrics.NewMultiOrgAlertmanagerMetrics(prometheus.NewRegistry()),
				settings:      cfg,
				alertmanagers: map[int64]Alertmanager{},
			}
			setupErr := moa.setupClustering(cfg)
			t.Cleanup(func() {
				if moa.peer != nil {
					moa.StopAndWait()
				}
			})

			if setupErr != nil {
				ln, listenErr := net.Listen("tcp", dialTarget)
				if listenErr != nil {
					t.Fatalf("clustering returned %v but %s is still bound", setupErr, dialTarget)
				}
				require.NoError(t, ln.Close())
				return
			}

			peer, ok := moa.peer.(*alertingCluster.Peer)
			require.True(t, ok, "HA peer is %T, want the memberlist peer started by setupClustering", moa.peer)

			moa.initAlertBroadcast()
			received := make(chan apimodels.PostableAlerts, 1)
			am := &alertmanager_mock.AlertmanagerMock{}
			am.On("Ready").Return(true)
			am.On("StopAndWait").Return().Maybe()
			am.On("PutAlerts", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
				received <- args.Get(1).(apimodels.PostableAlerts)
			}).Return(nil).Maybe()
			moa.alertmanagers[orgID] = am

			reg := prometheus.NewRegistry()
			victimSilences := newSilenceStore(t)
			victimNflog := newNotificationLog(t)
			require.NoError(t, victimSilences.Set(silenceWithComment("victim-silence", "VictimAlert")))
			recv := &nflogpb.Receiver{GroupName: "webhook", Integration: "webhook", Idx: 0}
			require.NoError(t, victimNflog.Log(recv, "victim-group", []uint64{7}, nil, 0))
			peer.AddState(fmt.Sprintf("silences:%d", orgID), victimSilences, reg)
			peer.AddState(fmt.Sprintf("notificationlog:%d", orgID), victimNflog, reg)

			alertBody, err := json.Marshal(AlertBroadcastPayload{
				OrgID: orgID,
				Alerts: apimodels.PostableAlerts{PostableAlerts: []amv2.PostableAlert{{
					Annotations: amv2.LabelSet{"summary": "forged"},
					Alert:       amv2.Alert{Labels: amv2.LabelSet{"alertname": "Injected"}},
				}}},
			})
			require.NoError(t, err)

			attackerReg := prometheus.NewRegistry()
			attacker, err := alertingCluster.Create(
				gokitlog.NewNopLogger(),
				attackerReg,
				"127.0.0.1:0",
				"",
				[]string{dialTarget},
				false,
				cfg.UnifiedAlerting.HAPushPullInterval,
				cfg.UnifiedAlerting.HAGossipInterval,
				3*time.Second,
				alertingCluster.DefaultProbeTimeout,
				alertingCluster.DefaultProbeInterval,
				nil, // no TLS, same as setupClustering
				true,
				cfg.UnifiedAlerting.HALabel,
			)
			require.NoError(t, err)
			t.Cleanup(func() {
				_ = attacker.Leave(time.Second)
			})

			attackerSilences := newSilenceStore(t)
			attackerNflog := newNotificationLog(t)
			require.NoError(t, attackerSilences.Set(silenceWithComment("injected-silence", "InjectedAlert")))
			attacker.AddState(fmt.Sprintf("silences:%d", orgID), attackerSilences, attackerReg)
			attacker.AddState(fmt.Sprintf("notificationlog:%d", orgID), attackerNflog, attackerReg)
			attacker.AddState(alertBroadcastKey, gossipPayload{body: alertBody}, attackerReg)

			joinErr := attacker.Join(0, 0)
			// The memberlist server merges the joiner's state after it writes
			// its own snapshot, so the victim can observe that merge slightly
			// after Join returns.
			deadline := time.Now().Add(2 * time.Second)
			var injectedSilence bool
			var acceptedAlert apimodels.PostableAlerts
			var alertAccepted bool
			for {
				injectedSilence = containsString(silenceComments(t, victimSilences), "injected-silence")
				select {
				case acceptedAlert = <-received:
					alertAccepted = true
				default:
				}
				if injectedSilence && alertAccepted || time.Now().After(deadline) {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}

			if joinErr == nil || attacker.ClusterSize() > 1 || peer.ClusterSize() > 1 {
				t.Errorf("unauthenticated memberlist client joined %s (ha_label %q): join error %v, attacker members %d, victim members %d", dialTarget, tc.label, joinErr, attacker.ClusterSize(), peer.ClusterSize())
			}
			if comments := silenceComments(t, attackerSilences); containsString(comments, "victim-silence") {
				t.Errorf("attacker read victim silence state: %v", comments)
			}
			if _, qerr := attackerNflog.Query(nflog.QGroupKey("victim-group"), nflog.QReceiver(recv)); qerr == nil {
				t.Errorf("attacker read the victim notification log for group %q", "victim-group")
			}
			if injectedSilence {
				t.Errorf("victim merged an attacker silence: %v", silenceComments(t, victimSilences))
			}
			if alertAccepted {
				t.Errorf("victim accepted a broadcast alert from an unauthenticated peer: %+v", acceptedAlert)
			}
		})
	}
}

func loadHAGossipConfig(t *testing.T, label, listen string) *setting.Cfg {
	t.Helper()
	ini := "[unified_alerting]\nha_peers = 127.0.0.1:1\n"
	if label != "" {
		ini += "ha_label = " + label + "\n"
	}
	if listen != "" {
		ini += "ha_listen_address = " + listen + "\n"
	}
	cfg, err := setting.NewCfgFromBytes([]byte(ini))
	require.NoError(t, err)
	return cfg
}

func reachableDialAddr(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return listenAddr
	}
	if host == "0.0.0.0" || host == "::" || host == "" {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return listenAddr
}

func newSilenceStore(t *testing.T) *silence.Silences {
	t.Helper()
	s, err := silence.New(silence.Options{Retention: time.Hour})
	require.NoError(t, err)
	return s
}

func newNotificationLog(t *testing.T) *nflog.Log {
	t.Helper()
	l, err := nflog.New(nflog.Options{Retention: time.Hour})
	require.NoError(t, err)
	return l
}

func silenceWithComment(comment, alertname string) *silencepb.Silence {
	now := time.Now()
	return &silencepb.Silence{
		Matchers: []*silencepb.Matcher{{
			Type:    silencepb.Matcher_EQUAL,
			Name:    "alertname",
			Pattern: alertname,
		}},
		StartsAt:  now,
		EndsAt:    now.Add(time.Hour),
		CreatedBy: "ha-gossip-auth-test",
		Comment:   comment,
	}
}

func silenceComments(t *testing.T, silences *silence.Silences) []string {
	t.Helper()
	found, _, err := silences.Query()
	require.NoError(t, err)
	comments := make([]string, 0, len(found))
	for _, sil := range found {
		comments = append(comments, sil.Comment)
	}
	return comments
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// gossipPayload is the attacker's copy of one cluster state key. The victim
// still decodes it with the product's delegate and alert broadcast merge.
type gossipPayload struct {
	body []byte
}

func (g gossipPayload) MarshalBinary() ([]byte, error) { return g.body, nil }

func (gossipPayload) Merge([]byte) error { return nil }

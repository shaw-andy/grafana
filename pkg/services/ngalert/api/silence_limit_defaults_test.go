package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	ngfakes "github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretsManager "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	// maxSafeSilenceCount is the largest silence count the shipped configuration
	// may allow. Zero means unlimited, and a higher ceiling still lets one org
	// grow the in-process Alertmanager without a safe bound.
	maxSafeSilenceCount = 1000
	// maxSafeSilenceSizeBytes is the largest single silence the shipped configuration
	// may store. The JSON request cap is 100 MiB and is not a silence cap.
	maxSafeSilenceSizeBytes = 64 * 1024

	silenceLimitOrgID int64 = 1
)

func TestSilenceLimits_ShippedConfigurationIsBounded(t *testing.T) {
	defaults := readSilenceLimitSettings(t, nil)
	explicitZero := readSilenceLimitSettings(t, map[string]string{
		"alertmanager_max_silences_count":     "0",
		"alertmanager_max_silence_size_bytes": "0",
	})

	require.True(t, defaults.IsEnabled(), "empty unified_alerting.enabled must keep alerting on")
	require.Equal(t, defaults.AlertmanagerMaxSilencesCount, explicitZero.AlertmanagerMaxSilencesCount,
		"an explicit zero count must resolve to the same cap as the shipped default, not to unlimited")
	require.Equal(t, defaults.AlertmanagerMaxSilenceSizeBytes, explicitZero.AlertmanagerMaxSilenceSizeBytes,
		"an explicit zero size must resolve to the same cap as the shipped default, not to unlimited")
	require.Greater(t, defaults.AlertmanagerMaxSilencesCount, 0)
	require.LessOrEqual(t, defaults.AlertmanagerMaxSilencesCount, maxSafeSilenceCount)
	require.Greater(t, defaults.AlertmanagerMaxSilenceSizeBytes, 0)
	require.LessOrEqual(t, defaults.AlertmanagerMaxSilenceSizeBytes, maxSafeSilenceSizeBytes)
}

func TestSilenceLimits_GrafanaSilenceAPIRejectsGrowthBeforeSnapshot(t *testing.T) {
	cases := []struct {
		name  string
		extra map[string]string
	}{
		{name: "defaults.ini", extra: nil},
		{name: "explicit zero", extra: map[string]string{
			"alertmanager_max_silences_count":     "0",
			"alertmanager_max_silence_size_bytes": "0",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings := readSilenceLimitSettings(t, tc.extra)
			countCap := settings.AlertmanagerMaxSilencesCount
			if countCap <= 0 || countCap > maxSafeSilenceCount {
				countCap = maxSafeSilenceCount
			}
			sizeCap := settings.AlertmanagerMaxSilenceSizeBytes
			if sizeCap <= 0 || sizeCap > maxSafeSilenceSizeBytes {
				sizeCap = maxSafeSilenceSizeBytes
			}
			t.Run("count", func(t *testing.T) {
				exerciseSilenceCountCap(t, settings, countCap)
			})
			t.Run("size", func(t *testing.T) {
				exerciseSilenceSizeCap(t, settings, sizeCap)
			})
			t.Run("replacement", func(t *testing.T) {
				exerciseSilenceReplacementAtCap(t, settings, countCap)
			})
		})
	}
}

// These exercises post silences through the Grafana Alertmanager handler using the
// limits ReadUnifiedAlertingSettings produced. The silence service is given the
// local-mode limits provider, which returns no remote limits.
func exerciseSilenceCountCap(t *testing.T, settings setting.UnifiedAlertingSettings, countCap int) {
	t.Helper()

	env := newSilenceLimitEnv(t, settings)
	editor := silenceLimitUser(org.RoleEditor)
	viewer := silenceLimitUser(org.RoleViewer)

	viewerResp := postGrafanaSilence(t, env.handler, viewer, newAPISilence("viewer-must-not-store", "viewer"))
	require.NotEqual(t, http.StatusAccepted, viewerResp.Status(), "viewer response: %s", viewerResp.Body())
	require.Empty(t, listSilenceComments(t, env.mam))
	require.False(t, snapshotContains(t, env.kv, "viewer-must-not-store"))

	first := "kept-" + strings.Repeat("n", 8) + "-0"
	for i := 0; i < countCap; i++ {
		comment := "kept-" + strings.Repeat("n", 8) + "-" + strconv.Itoa(i)
		resp := postGrafanaSilence(t, env.handler, editor, newAPISilence(comment, "editor"))
		require.Equal(t, http.StatusAccepted, resp.Status(), "create %d failed: %s", i, resp.Body())
	}
	require.Len(t, listSilenceComments(t, env.mam), countCap)
	require.True(t, bytes.Contains(snapshotBytes(t, env.kv), []byte(first)))

	kept := findSilenceByComment(t, env.mam, first)
	edited := first + "-edited"
	smallResp := postGrafanaSilence(t, env.handler, editor, ngmodels.CopySilenceWith(*kept, withSilenceComment(edited)))
	require.Equal(t, http.StatusAccepted, smallResp.Status(), "in-place update under the size cap failed: %s", smallResp.Body())
	require.Contains(t, listSilenceComments(t, env.mam), edited)

	beforeOverflow := snapshotBytes(t, env.kv)
	overflow := postGrafanaSilence(t, env.handler, editor, newAPISilence("overflow-not-stored", "editor"))
	require.NotEqual(t, http.StatusAccepted, overflow.Status(), "create past the silence count cap was stored: %s", overflow.Body())
	require.NotContains(t, listSilenceComments(t, env.mam), "overflow-not-stored")
	require.Len(t, listSilenceComments(t, env.mam), countCap)
	require.Equal(t, beforeOverflow, snapshotBytes(t, env.kv))
}

func exerciseSilenceSizeCap(t *testing.T, settings setting.UnifiedAlertingSettings, sizeCap int) {
	t.Helper()

	env := newSilenceLimitEnv(t, settings)
	editor := silenceLimitUser(org.RoleEditor)
	hugeComment := strings.Repeat("H", sizeCap+1)

	created := postGrafanaSilence(t, env.handler, editor, newAPISilence("size-base", "editor"))
	require.Equal(t, http.StatusAccepted, created.Status(), "small create failed: %s", created.Body())
	before := snapshotBytes(t, env.kv)
	require.True(t, bytes.Contains(before, []byte("size-base")))

	hugeUpdate := postGrafanaSilence(t, env.handler, editor, ngmodels.CopySilenceWith(
		*findSilenceByComment(t, env.mam, "size-base"),
		withSilenceComment(hugeComment),
	))
	require.NotEqual(t, http.StatusAccepted, hugeUpdate.Status(), "oversized update was stored: %s", hugeUpdate.Body())
	require.Equal(t, "size-base", *findSilenceByComment(t, env.mam, "size-base").Comment)
	require.Equal(t, before, snapshotBytes(t, env.kv))
	require.False(t, snapshotContains(t, env.kv, hugeComment))

	hugeCreate := postGrafanaSilence(t, env.handler, editor, newAPISilence(hugeComment, "editor"))
	require.NotEqual(t, http.StatusAccepted, hugeCreate.Status(), "oversized create was stored: %s", hugeCreate.Body())
	require.NotContains(t, listSilenceComments(t, env.mam), hugeComment)
	require.Equal(t, before, snapshotBytes(t, env.kv))
}

func exerciseSilenceReplacementAtCap(t *testing.T, settings setting.UnifiedAlertingSettings, countCap int) {
	t.Helper()

	env := newSilenceLimitEnv(t, settings)
	editor := silenceLimitUser(org.RoleEditor)
	first := "replace-base"
	resp := postGrafanaSilence(t, env.handler, editor, newAPISilence(first, "editor"))
	require.Equal(t, http.StatusAccepted, resp.Status(), "create failed: %s", resp.Body())
	for i := 1; i < countCap; i++ {
		comment := "replace-fill-" + strconv.Itoa(i)
		resp := postGrafanaSilence(t, env.handler, editor, newAPISilence(comment, "editor"))
		require.Equal(t, http.StatusAccepted, resp.Status(), "create %d failed: %s", i, resp.Body())
	}

	before := snapshotBytes(t, env.kv)
	original := findSilenceByComment(t, env.mam, first)
	originalValue := *original.Matchers[0].Value
	replaced := postGrafanaSilence(t, env.handler, editor, ngmodels.CopySilenceWith(*original, withMatcherValue("replaced-value")))
	require.NotEqual(t, http.StatusAccepted, replaced.Status(), "matcher change at the count cap stored another silence: %s", replaced.Body())
	require.Len(t, listSilenceComments(t, env.mam), countCap)
	kept := findSilenceByComment(t, env.mam, first)
	require.Equal(t, originalValue, *kept.Matchers[0].Value)
	require.Equal(t, before, snapshotBytes(t, env.kv))
}

type silenceLimitEnv struct {
	mam     *notifier.MultiOrgAlertmanager
	kv      *ngfakes.FakeKVStore
	handler *AlertmanagerApiHandler
}

func newSilenceLimitEnv(t *testing.T, settings setting.UnifiedAlertingSettings) silenceLimitEnv {
	t.Helper()

	settings.DefaultConfiguration = setting.GetAlertmanagerDefaultConfiguration()
	settings.AlertmanagerConfigPollInterval = 3 * time.Minute
	cfg := &setting.Cfg{
		DataPath:        t.TempDir(),
		UnifiedAlerting: settings,
	}

	kv := ngfakes.NewFakeKVStore(t)
	reg := prometheus.NewPedanticRegistry()
	m := metrics.NewNGAlert(reg)
	secretsService := secretsManager.SetupTestService(t, fakes.NewFakeSecretsStore())
	mam, err := notifier.NewMultiOrgAlertmanager(
		cfg,
		notifier.NewFakeConfigStore(t, map[int64]*ngmodels.AlertConfiguration{}),
		notifier.NewFakeOrgStore(t, []int64{silenceLimitOrgID}),
		kv,
		ngfakes.NewFakeProvisioningStore(),
		secretsService.GetDecryptedValue,
		m.GetMultiOrgAlertmanagerMetrics(),
		nil,
		ngfakes.NewFakeReceiverPermissionsService(),
		ngfakes.NewFakeRoutePermissionsService(),
		log.New("silence-limit-test"),
		secretsService,
		featuremgmt.WithFeatures(),
		nil,
		false,
		notifier.NewExternalAMSyncer(nil, nil, cfg, m.GetMultiOrgAlertmanagerMetrics(), log.New("silence-limit-test"), nil, nil, nil),
	)
	require.NoError(t, err)
	require.NoError(t, mam.LoadAndSyncAlertmanagersForOrgs(context.Background()))

	ac := acimpl.ProvideAccessControlTest()
	ruleStore := ngfakes.NewRuleStore(t)
	srv := &AlertmanagerSrv{
		log: log.NewNopLogger(),
		mam: mam,
		silenceSvc: notifier.NewSilenceService(
			ngaccesscontrol.NewSilenceService(ac, ruleStore),
			nil,
			log.NewNopLogger(),
			mam,
			ruleStore,
			ngaccesscontrol.NewRuleService(ac),
			&provisioning.NoopLimitsProvider{},
		),
	}
	return silenceLimitEnv{
		mam:     mam,
		kv:      kv,
		handler: NewForkingAM(nil, nil, srv),
	}
}

func postGrafanaSilence(t *testing.T, handler *AlertmanagerApiHandler, user *user.SignedInUser, silence ngmodels.Silence) *responseCapture {
	t.Helper()

	payload, err := json.Marshal(notifier.SilenceToPostableSilence(silence))
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/alertmanager/grafana/api/v2/silences", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	rc := &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: user,
	}
	resp := handler.RouteCreateGrafanaSilence(rc)
	return &responseCapture{status: resp.Status(), body: append([]byte(nil), resp.Body()...)}
}

type responseCapture struct {
	status int
	body   []byte
}

func (r *responseCapture) Status() int  { return r.status }
func (r *responseCapture) Body() []byte { return r.body }

func readSilenceLimitSettings(t *testing.T, extra map[string]string) setting.UnifiedAlertingSettings {
	t.Helper()

	file, err := ini.Load("../../../../conf/defaults.ini")
	require.NoError(t, err)
	section := file.Section("unified_alerting")
	for key, value := range extra {
		section.Key(key).SetValue(value)
	}
	cfg := setting.NewCfg()
	require.NoError(t, cfg.ReadUnifiedAlertingSettings(file))
	return cfg.UnifiedAlerting
}

func silenceLimitUser(role org.RoleType) *user.SignedInUser {
	return &user.SignedInUser{
		OrgID:   silenceLimitOrgID,
		OrgRole: role,
		Permissions: map[int64]map[string][]string{
			silenceLimitOrgID: permissionsGrantedToRole(role),
		},
	}
}

func permissionsGrantedToRole(role org.RoleType) map[string][]string {
	granted := map[string][]string{}
	for _, registration := range ngaccesscontrol.FixedRoleRegistrations() {
		for _, grant := range registration.Grants {
			if grant != string(role) {
				continue
			}
			for _, permission := range registration.Role.Permissions {
				granted[permission.Action] = append(granted[permission.Action], permission.Scope)
			}
		}
	}
	return granted
}

func newAPISilence(comment, createdBy string) ngmodels.Silence {
	return ngmodels.SilenceGen(
		ngmodels.SilenceMuts.WithEmptyId(),
		withSilenceComment(comment),
		withCreatedBy(createdBy),
		withMatcherName("alertname"),
	)()
}

func withSilenceComment(comment string) ngmodels.Mutator[ngmodels.Silence] {
	return func(silence *ngmodels.Silence) {
		silence.Comment = &comment
	}
}

func withCreatedBy(createdBy string) ngmodels.Mutator[ngmodels.Silence] {
	return func(silence *ngmodels.Silence) {
		silence.CreatedBy = &createdBy
	}
}

func withMatcherName(name string) ngmodels.Mutator[ngmodels.Silence] {
	return func(silence *ngmodels.Silence) {
		silence.Matchers[0].Name = &name
	}
}

func withMatcherValue(value string) ngmodels.Mutator[ngmodels.Silence] {
	return func(silence *ngmodels.Silence) {
		silence.Matchers[0].Value = &value
	}
}

func listSilenceComments(t *testing.T, mam *notifier.MultiOrgAlertmanager) []string {
	t.Helper()
	silences, err := mam.ListSilences(context.Background(), silenceLimitOrgID, nil)
	require.NoError(t, err)
	comments := make([]string, 0, len(silences))
	for _, silence := range silences {
		if silence.Comment != nil {
			comments = append(comments, *silence.Comment)
		}
	}
	return comments
}

func findSilenceByComment(t *testing.T, mam *notifier.MultiOrgAlertmanager, comment string) *ngmodels.Silence {
	t.Helper()
	silences, err := mam.ListSilences(context.Background(), silenceLimitOrgID, nil)
	require.NoError(t, err)
	for _, silence := range silences {
		if silence.Comment != nil && *silence.Comment == comment {
			return silence
		}
	}
	t.Fatalf("silence %q was not stored", comment)
	return nil
}

func snapshotBytes(t *testing.T, kv *ngfakes.FakeKVStore) []byte {
	t.Helper()
	encoded, ok, err := kv.Get(context.Background(), silenceLimitOrgID, notifier.KVNamespace, notifier.SilencesFilename)
	require.NoError(t, err)
	if !ok {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	return raw
}

func snapshotContains(t *testing.T, kv *ngfakes.FakeKVStore, text string) bool {
	t.Helper()
	return bytes.Contains(snapshotBytes(t, kv), []byte(text))
}

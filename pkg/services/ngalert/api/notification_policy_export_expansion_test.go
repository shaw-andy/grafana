package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	prometheus "github.com/prometheus/alertmanager/config"
	"github.com/prometheus/alertmanager/pkg/labels"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning/validation"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	fileprovisioning "github.com/grafana/grafana/pkg/services/provisioning/alerting"
	"github.com/grafana/grafana/pkg/setting"
)

// TestNotificationPolicyExportProvisioningDoesNotDiscloseMatcherSecrets checks the
// export → file provisioning → read path for notification policies.
//
// An editor-supplied matcher value that looks like an environment-variable or file
// reference must still be that reference after an administrator exports the policy
// and Grafana file-provisions the export. Provisioning must not replace it with the
// environment variable's value or the contents of a file the Grafana process can read,
// because that stored value is returned to anyone who can read the policy.
func TestNotificationPolicyExportProvisioningDoesNotDiscloseMatcherSecrets(t *testing.T) {
	const (
		envName      = "GRAFANA_NP_MATCHER_SENTINEL"
		envSentinel  = "env-sentinel-value"
		fileSentinel = "file-sentinel-value"
		receiver     = "test-receiver"
		envLabel     = "envlabel"
		fileLabel    = "filelabel"
		listLabel    = "listlabel"
		nestedLabel  = "nestedfile"
		legacyLabel  = "legacylabel"
	)

	t.Setenv(envName, envSentinel)
	secretFile := filepath.Join(t.TempDir(), "runtime-file")
	require.NoError(t, os.WriteFile(secretFile, []byte(fileSentinel+"\n"), 0o600))

	envRef := "$" + envName
	bracedEnvRef := "${" + envName + "}"
	fileRef := "$__file{" + secretFile + "}"

	envMatcher := mustMatcher(t, labels.MatchEqual, envLabel, envRef)
	fileMatcher := mustMatcher(t, labels.MatchEqual, fileLabel, fileRef)
	listMatcher := mustMatcher(t, labels.MatchEqual, listLabel, bracedEnvRef)
	nestedMatcher := mustMatcher(t, labels.MatchEqual, nestedLabel, fileRef)

	// Root routes cannot carry matchers. Child routes can, and that is the value an
	// editor saves on the default notification policy.
	planted := &v1.Route{
		Receiver: receiver,
		Routes: []*v1.Route{{
			Receiver: receiver,
			Match:    map[string]string{legacyLabel: bracedEnvRef},
			ObjectMatchers: v1.ObjectMatchers{
				envMatcher,
				fileMatcher,
			},
			Matchers: prometheus.Matchers{listMatcher},
			Routes: []*v1.Route{{
				Receiver:       receiver,
				ObjectMatchers: v1.ObjectMatchers{nestedMatcher},
			}},
		}},
	}
	require.NoError(t, planted.Validate())

	for _, format := range []string{"yaml", "json"} {
		t.Run(format, func(t *testing.T) {
			exportSrv := ProvisioningSrv{
				policies: &fakeNotificationPolicyService{
					config: legacy_storage.ConfigRevision{
						Config: &v1.AMConfigV1{
							AlertmanagerConfig: v1.PostableApiAlertingConfig{
								Config: v1.Config{Route: planted},
							},
						},
					},
				},
			}
			rc := createTestRequestCtx()
			rc.Req.Form.Set("format", format)
			rc.Req.Header.Set("Accept", "application/json")
			exported := exportSrv.RouteGetPolicyTreeExport(&rc)
			require.Equal(t, http.StatusOK, exported.Status(), string(exported.Body()))
			require.NotContains(t, string(exported.Body()), envSentinel)
			require.NotContains(t, string(exported.Body()), fileSentinel)

			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "policies."+format), exported.Body(), 0o644))

			policySvc, readBack := newRecordingPolicyService(t, receiver)
			err := fileprovisioning.Provision(context.Background(), fileprovisioning.ProvisionerConfig{
				Path:                       dir,
				NotificiationPolicyService: *policySvc,
			})
			require.NoError(t, err)

			stored, _, err := readBack(context.Background(), 1)
			require.NoError(t, err)

			// The policy a viewer reads must still hold the references the editor saved.
			assertMatcherValue(t, stored, envLabel, envRef, envSentinel)
			assertMatcherValue(t, stored, fileLabel, fileRef, fileSentinel)
			assertMatcherValue(t, stored, listLabel, bracedEnvRef, envSentinel)
			assertMatcherValue(t, stored, nestedLabel, fileRef, fileSentinel)
			assertMatcherValue(t, stored, legacyLabel, bracedEnvRef, envSentinel)

			body, err := json.Marshal(stored)
			require.NoError(t, err)
			require.NotContains(t, string(body), envSentinel)
			require.NotContains(t, string(body), fileSentinel)
		})
	}
}

func mustMatcher(t *testing.T, matchType labels.MatchType, name, value string) *labels.Matcher {
	t.Helper()
	matcher, err := labels.NewMatcher(matchType, name, value)
	require.NoError(t, err)
	return matcher
}

func assertMatcherValue(t *testing.T, route apimodels.Route, name, reference, secret string) {
	t.Helper()
	got, ok := findMatcherValue(route, name)
	require.Truef(t, ok, "matcher %s missing from provisioned policy", name)
	require.NotEqualf(t, secret, got, "matcher %s was expanded to a process secret", name)
	require.Equalf(t, reference, got, "matcher %s was not preserved across export and file provisioning", name)
}

func findMatcherValue(route apimodels.Route, name string) (string, bool) {
	if route.Match != nil {
		if value, ok := route.Match[name]; ok {
			return value, true
		}
	}
	for _, matcher := range route.ObjectMatchers {
		if matcher != nil && matcher.Name == name {
			return matcher.Value, true
		}
	}
	for _, matcher := range route.Matchers {
		if matcher != nil && matcher.Name == name {
			return matcher.Value, true
		}
	}
	for _, child := range route.Routes {
		if child == nil {
			continue
		}
		if value, ok := findMatcherValue(*child, name); ok {
			return value, true
		}
	}
	return "", false
}

func newRecordingPolicyService(t *testing.T, receiver string) (*provisioning.NotificationPolicyService, func(context.Context, int64) (apimodels.Route, string, error)) {
	t.Helper()
	current := &legacy_storage.ConfigRevision{
		Config: &v1.AMConfigV1{
			AlertmanagerConfig: v1.PostableApiAlertingConfig{
				Config: v1.Config{
					Route: &v1.Route{Receiver: receiver},
				},
			},
			Receivers: v1.ReceiversFromSlice([]*v1.PostableApiReceiver{{Name: receiver}}),
		},
	}
	store := &legacy_storage.AlertmanagerConfigStoreFake{
		GetFn: func(context.Context, int64) (*legacy_storage.ConfigRevision, error) {
			return current, nil
		},
		SaveFn: func(_ context.Context, revision *legacy_storage.ConfigRevision) error {
			current = revision
			return nil
		},
	}
	svc := provisioning.NewNotificationPolicyService(
		store,
		fakes.NewFakeProvisioningStore(),
		&provisioning.NopTransactionManager{},
		nil,
		setting.UnifiedAlertingSettings{},
		log.NewNopLogger(),
		validation.ValidateProvenanceRelaxed,
	)
	return svc, svc.GetPolicyTree
}

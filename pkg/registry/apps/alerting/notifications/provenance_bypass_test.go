package notifications_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	amtimeinterval "github.com/prometheus/alertmanager/timeinterval"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/alerting/notifications/pkg/apis/alertingnotifications/v1beta1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/notifications/inhibitionrule"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/notifications/receiver"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/notifications/templategroup"
	intervalstorage "github.com/grafana/grafana/pkg/registry/apps/alerting/notifications/timeinterval"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/inhibition_rules"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning/validation"
	ngfakes "github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/org"
	secretsfakes "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

func TestEditorRoleCanAttemptNotificationWritesWithoutProvisioningWrite(t *testing.T) {
	perms := permissionsForRole(org.RoleEditor)
	require.Contains(t, perms, accesscontrol.ActionAlertingProvisioningSetStatus)
	require.NotContains(t, perms, accesscontrol.ActionAlertingProvisioningWrite)
	require.NotContains(t, perms, accesscontrol.ActionAlertingNotificationsProvisioningWrite)
	for _, action := range []string{
		accesscontrol.ActionAlertingReceiversUpdate,
		accesscontrol.ActionAlertingReceiversDelete,
		accesscontrol.ActionAlertingNotificationsTemplatesWrite,
		accesscontrol.ActionAlertingNotificationsTemplatesDelete,
		accesscontrol.ActionAlertingNotificationsTimeIntervalsWrite,
		accesscontrol.ActionAlertingNotificationsTimeIntervalsDelete,
		accesscontrol.ActionAlertingNotificationsInhibitionRulesWrite,
		accesscontrol.ActionAlertingNotificationsInhibitionRulesDelete,
	} {
		require.Containsf(t, perms, action, "default Editor role is missing %s", action)
	}

	provenanceRole := provenanceWriterRegistration(t)
	for _, grant := range provenanceRole.Grants {
		if grant == string(org.RoleEditor) {
			require.Equal(t, accesscontrol.ActionAlertingProvisioningSetStatus, provenanceRole.Role.Permissions[0].Action)
		}
	}
	require.Contains(t, provenanceRole.Grants, string(org.RoleEditor))

	data, err := os.ReadFile("../../../../services/ngalert/accesscontrol/testdata/basic_role_grants.snapshot.json")
	require.NoError(t, err)
	var bindings []struct {
		Grant       string   `json:"grant"`
		Roles       []string `json:"roles"`
		Permissions []struct {
			Action string `json:"action"`
		} `json:"permissions"`
	}
	require.NoError(t, json.Unmarshal(data, &bindings))
	var editorActions []string
	var editorRoles []string
	for _, binding := range bindings {
		if binding.Grant == string(org.RoleEditor) {
			editorRoles = binding.Roles
			for _, permission := range binding.Permissions {
				editorActions = append(editorActions, permission.Action)
			}
		}
	}
	require.Contains(t, editorRoles, provenanceRole.Role.Name)
	require.Contains(t, editorActions, accesscontrol.ActionAlertingProvisioningSetStatus)
	require.NotContains(t, editorActions, accesscontrol.ActionAlertingProvisioningWrite)
	require.NotContains(t, editorActions, accesscontrol.ActionAlertingNotificationsProvisioningWrite)
}

func TestUnifiedAlertingIsEnabledWhenTheSettingIsOmitted(t *testing.T) {
	cfg := setting.NewCfg()
	file, err := ini.Load([]byte("[unified_alerting]\n"))
	require.NoError(t, err)
	require.NoError(t, cfg.ReadUnifiedAlertingSettings(file))
	require.True(t, cfg.UnifiedAlerting.IsEnabled())
}

func TestEditorCannotRewriteProvisionedNotificationResources(t *testing.T) {
	h := newNotificationHarness(t)
	editor := h.user(permissionsForRole(org.RoleEditor))
	provisioner := h.user(withProvisioningWrite(permissionsForRole(org.RoleEditor)))

	for _, provenance := range []models.Provenance{models.ProvenanceFile, models.ProvenanceAPI} {
		provenance := provenance
		t.Run("receiver/"+string(provenance), func(t *testing.T) {
			h.requireReceiverAuthorized(t, editor, "contact-"+string(provenance)+"-omit", "update")
			h.requireReceiverAuthorized(t, editor, "contact-"+string(provenance)+"-omit", "delete")
			for _, attack := range []string{"omit", "echo", "delete"} {
				t.Run(attack, func(t *testing.T) {
					name := "contact-" + string(provenance) + "-" + attack
					h.createReceiver(t, provisioner, name, provenance)
					original := h.getReceiver(t, editor, name)
					require.Equal(t, string(provenance), original.GetProvenanceStatus())
					switch attack {
					case "omit":
						updated := original.DeepCopy()
						delete(updated.Annotations, v1beta1.ProvenanceStatusAnnotationKey)
						flipResolveMessage(updated)
						h.updateReceiver(t, editor, updated)
					case "echo":
						updated := original.DeepCopy()
						flipResolveMessage(updated)
						h.updateReceiver(t, editor, updated)
					case "delete":
						h.deleteReceiver(t, editor, name)
					}
					require.Equal(t, original.Spec, h.getReceiver(t, editor, name).Spec)
				})
			}
			t.Run("provisioner", func(t *testing.T) {
				name := "contact-" + string(provenance) + "-provisioner"
				h.createReceiver(t, provisioner, name, provenance)
				original := h.getReceiver(t, provisioner, name)
				changed := original.DeepCopy()
				flipResolveMessage(changed)
				h.updateReceiver(t, provisioner, changed)
				require.NotEqual(t, original.Spec.Integrations[0].DisableResolveMessage, h.getReceiver(t, provisioner, name).Spec.Integrations[0].DisableResolveMessage)
				h.deleteReceiver(t, provisioner, name)
				_, err := h.receiverGet.Get(h.ctx(provisioner), receiverUID(t, name), &metav1.GetOptions{})
				require.Error(t, err)
			})
		})

		t.Run("template/"+string(provenance), func(t *testing.T) {
			nameFor := func(attack string) string {
				return string(v1.TemplateUID(v1.TemplateKindGrafana, "template-"+string(provenance)+"-"+attack))
			}
			h.requireTemplateAuthorized(t, editor, nameFor("omit"), "update")
			h.requireTemplateAuthorized(t, editor, nameFor("omit"), "delete")
			for _, attack := range []string{"omit", "echo", "delete"} {
				t.Run(attack, func(t *testing.T) {
					title := "template-" + string(provenance) + "-" + attack
					h.createTemplate(t, provisioner, title, "{{ define \"kept\" }}original{{ end }}", provenance)
					name := nameFor(attack)
					original := h.getTemplate(t, editor, name)
					require.Equal(t, string(provenance), original.GetProvenanceStatus())
					switch attack {
					case "omit":
						updated := original.DeepCopy()
						delete(updated.Annotations, v1beta1.ProvenanceStatusAnnotationKey)
						updated.Spec.Content = "{{ define \"kept\" }}replaced{{ end }}"
						h.updateTemplate(t, editor, updated)
					case "echo":
						updated := original.DeepCopy()
						updated.Spec.Content = "{{ define \"kept\" }}replaced{{ end }}"
						h.updateTemplate(t, editor, updated)
					case "delete":
						h.deleteTemplate(t, editor, name)
					}
					require.Equal(t, original.Spec.Content, h.getTemplate(t, editor, name).Spec.Content)
				})
			}
			t.Run("provisioner", func(t *testing.T) {
				title := "template-" + string(provenance) + "-provisioner"
				h.createTemplate(t, provisioner, title, "{{ define \"kept\" }}original{{ end }}", provenance)
				name := nameFor("provisioner")
				original := h.getTemplate(t, provisioner, name)
				changed := original.DeepCopy()
				changed.Spec.Content = "{{ define \"kept\" }}replaced{{ end }}"
				h.updateTemplate(t, provisioner, changed)
				require.NotEqual(t, original.Spec.Content, h.getTemplate(t, provisioner, name).Spec.Content)
				h.deleteTemplate(t, provisioner, name)
				_, err := h.templateGet.Get(h.ctx(provisioner), name, &metav1.GetOptions{})
				require.Error(t, err)
			})
		})

		t.Run("mute-timing/"+string(provenance), func(t *testing.T) {
			nameFor := func(attack string) string {
				return string(v1.TimeIntervalUID("window-" + string(provenance) + "-" + attack))
			}
			h.requireTimeIntervalAuthorized(t, editor, nameFor("omit"), "update")
			h.requireTimeIntervalAuthorized(t, editor, nameFor("omit"), "delete")
			for _, attack := range []string{"omit", "echo", "delete"} {
				t.Run(attack, func(t *testing.T) {
					title := "window-" + string(provenance) + "-" + attack
					h.createMuteTiming(t, provisioner, title, provenance)
					name := nameFor(attack)
					original := h.getTimeInterval(t, editor, name)
					require.Equal(t, string(provenance), original.GetProvenanceStatus())
					switch attack {
					case "omit":
						updated := original.DeepCopy()
						delete(updated.Annotations, v1beta1.ProvenanceStatusAnnotationKey)
						updated.Spec.TimeIntervals = []v1beta1.TimeIntervalInterval{{Weekdays: []string{"sunday"}}}
						h.updateTimeInterval(t, editor, updated)
					case "echo":
						updated := original.DeepCopy()
						updated.Spec.TimeIntervals = []v1beta1.TimeIntervalInterval{{Weekdays: []string{"sunday"}}}
						h.updateTimeInterval(t, editor, updated)
					case "delete":
						h.deleteTimeInterval(t, editor, name)
					}
					require.Equal(t, original.Spec, h.getTimeInterval(t, editor, name).Spec)
				})
			}
			t.Run("provisioner", func(t *testing.T) {
				title := "window-" + string(provenance) + "-provisioner"
				h.createMuteTiming(t, provisioner, title, provenance)
				name := nameFor("provisioner")
				original := h.getTimeInterval(t, provisioner, name)
				changed := original.DeepCopy()
				changed.Spec.TimeIntervals = []v1beta1.TimeIntervalInterval{{Weekdays: []string{"sunday"}}}
				h.updateTimeInterval(t, provisioner, changed)
				require.NotEqual(t, original.Spec, h.getTimeInterval(t, provisioner, name).Spec)
				h.deleteTimeInterval(t, provisioner, name)
				_, err := h.intervalGet.Get(h.ctx(provisioner), name, &metav1.GetOptions{})
				require.Error(t, err)
			})
		})

		t.Run("inhibition-rule/"+string(provenance), func(t *testing.T) {
			h.requireInhibitionAuthorized(t, editor, "inhibit-"+string(provenance)+"-omit", "update")
			h.requireInhibitionAuthorized(t, editor, "inhibit-"+string(provenance)+"-omit", "delete")
			for _, attack := range []string{"omit", "echo", "delete"} {
				t.Run(attack, func(t *testing.T) {
					uid := "inhibit-" + string(provenance) + "-" + attack
					h.createInhibition(t, provisioner, uid, []string{"instance"}, provenance)
					original := h.getInhibition(t, editor, uid)
					require.Equal(t, string(provenance), original.GetProvenanceStatus())
					switch attack {
					case "omit":
						updated := original.DeepCopy()
						delete(updated.Annotations, v1beta1.ProvenanceStatusAnnotationKey)
						updated.Spec.Equal = []string{"job"}
						h.updateInhibition(t, editor, updated)
					case "echo":
						updated := original.DeepCopy()
						updated.Spec.Equal = []string{"job"}
						h.updateInhibition(t, editor, updated)
					case "delete":
						h.deleteInhibition(t, editor, uid)
					}
					require.Equal(t, original.Spec, h.getInhibition(t, editor, uid).Spec)
				})
			}
			t.Run("provisioner", func(t *testing.T) {
				uid := "inhibit-" + string(provenance) + "-provisioner"
				h.createInhibition(t, provisioner, uid, []string{"instance"}, provenance)
				original := h.getInhibition(t, provisioner, uid)
				changed := original.DeepCopy()
				changed.Spec.Equal = []string{"job"}
				h.updateInhibition(t, provisioner, changed)
				require.Equal(t, []string{"job"}, h.getInhibition(t, provisioner, uid).Spec.Equal)
				h.deleteInhibition(t, provisioner, uid)
				_, err := h.inhibitGet.Get(h.ctx(provisioner), uid, &metav1.GetOptions{})
				require.Error(t, err)
			})
		})
	}

	t.Run("editor can still edit an unmanaged receiver", func(t *testing.T) {
		name := "contact-unmanaged"
		h.createReceiver(t, editor, name, models.ProvenanceNone)
		original := h.getReceiver(t, editor, name)
		updated := original.DeepCopy()
		flipResolveMessage(updated)
		h.updateReceiver(t, editor, updated)
		require.NotEqual(t, original.Spec.Integrations[0].DisableResolveMessage, h.getReceiver(t, editor, name).Spec.Integrations[0].DisableResolveMessage)
	})

	t.Run("imported inhibition rule stays blocked", func(t *testing.T) {
		const uid = "inhibit-converted"
		h.seedInhibition(t, uid, models.ProvenanceConvertedPrometheus)
		original := h.getInhibition(t, editor, uid)
		require.Equal(t, string(models.ProvenanceConvertedPrometheus), original.GetProvenanceStatus())

		echoed := original.DeepCopy()
		echoed.Spec.Equal = []string{"job"}
		h.updateInhibition(t, editor, echoed)
		h.updateInhibition(t, provisioner, echoed)
		h.deleteInhibition(t, editor, uid)
		h.deleteInhibition(t, provisioner, uid)
		require.Equal(t, original.Spec, h.getInhibition(t, provisioner, uid).Spec)
	})
}

type notificationHarness struct {
	t           *testing.T
	ac          accesscontrol.AccessControl
	raw         *ngfakes.FakeAlertmanagerConfigStore
	receivers   rest.GracefulDeleter
	receiverGet rest.Getter
	templates   rest.GracefulDeleter
	templateGet rest.Getter
	intervals   rest.GracefulDeleter
	intervalGet rest.Getter
	inhibitions rest.GracefulDeleter
	inhibitGet  rest.Getter
	receiverSvc *notifier.ReceiverService
	templateSvc *provisioning.TemplateService
	intervalSvc *provisioning.MuteTimingService
	inhibitSvc  *inhibition_rules.Service
}

func newNotificationHarness(t *testing.T) *notificationHarness {
	t.Helper()
	secretsSvc := secretsfakes.NewFakeSecretsService()
	raw := ngfakes.NewFakeAlertmanagerConfigStore(`{
		"template_files": {},
		"alertmanager_config": {
			"route": {"receiver": "empty", "group_by": ["grafana_folder", "alertname"]},
			"receivers": [{"name": "empty"}]
		}
	}`)
	cfgStore := legacy_storage.NewAlertmanagerConfigStore(raw, notifier.NewExtraConfigsCrypto(secretsSvc), featuremgmt.WithFeatures())
	provStore := ngfakes.NewFakeProvisioningStore()
	ac := acimpl.ProvideAccessControlTest()
	validator := validation.NewPermissionAwareValidator(ac)
	logger := log.NewNopLogger()
	xact := immediateTransaction{}
	rules := emptyNotificationRoutes{}
	routes := idleNotificationRoutes{}

	receiverSvc := notifier.NewReceiverService(
		ngac.NewReceiverAccess[*models.Receiver](ac, false),
		cfgStore,
		provStore,
		rules,
		routes,
		secretsSvc,
		xact,
		logger,
		ngfakes.NewFakeReceiverPermissionsService(),
		tracing.InitializeTracerForTest(),
		validator,
		false,
		nil,
		&notifier.NoopOrgEmailValidator{},
		notifier.NoopReceiverStatusFetcher{},
	)
	templateSvc := provisioning.NewTemplateService(cfgStore, provStore, xact, logger, validator)
	intervalSvc := provisioning.NewMuteTimingService(cfgStore, provStore, xact, logger, rules, routes, validator)
	inhibitSvc := inhibition_rules.NewService(cfgStore, logger, featuremgmt.WithFeatures(), validator)
	namespacer := authlib.OrgNamespaceFormatter

	return &notificationHarness{
		t:           t,
		ac:          ac,
		raw:         raw,
		receivers:   receiver.NewStorage(receiverSvc, namespacer, receiverSvc),
		receiverGet: receiver.NewStorage(receiverSvc, namespacer, receiverSvc),
		templates:   templategroup.NewStorage(templateSvc, namespacer),
		templateGet: templategroup.NewStorage(templateSvc, namespacer),
		intervals:   intervalstorage.NewStorage(intervalSvc, namespacer),
		intervalGet: intervalstorage.NewStorage(intervalSvc, namespacer),
		inhibitions: inhibitionrule.NewStorage(inhibitSvc, namespacer),
		inhibitGet:  inhibitionrule.NewStorage(inhibitSvc, namespacer),
		receiverSvc: receiverSvc,
		templateSvc: templateSvc,
		intervalSvc: intervalSvc,
		inhibitSvc:  inhibitSvc,
	}
}

func (h *notificationHarness) user(perms map[string][]string) *user.SignedInUser {
	return &user.SignedInUser{OrgID: 1, Permissions: map[int64]map[string][]string{1: perms}}
}

func (h *notificationHarness) ctx(u identity.Requester) context.Context {
	ctx := identity.WithRequester(context.Background(), u)
	return k8srequest.WithNamespace(ctx, authlib.OrgNamespaceFormatter(u.GetOrgID()))
}

func (h *notificationHarness) createReceiver(t *testing.T, u identity.Requester, name string, provenance models.Provenance) {
	t.Helper()
	receiver := models.ReceiverGen(
		models.ReceiverMuts.WithName(name),
		models.ReceiverMuts.WithValidIntegration("email"),
		models.ReceiverMuts.WithProvenance(provenance),
	)()
	_, err := h.receiverSvc.CreateReceiver(h.ctx(u), &receiver, u.GetOrgID(), u)
	require.NoError(t, err)
}

func (h *notificationHarness) getReceiver(t *testing.T, u identity.Requester, name string) *v1beta1.Receiver {
	t.Helper()
	obj, err := h.receiverGet.Get(h.ctx(u), receiverUID(t, name), &metav1.GetOptions{})
	require.NoError(t, err)
	got, ok := obj.(*v1beta1.Receiver)
	require.True(t, ok)
	return got
}

func (h *notificationHarness) updateReceiver(t *testing.T, u identity.Requester, obj *v1beta1.Receiver) {
	t.Helper()
	_, _, err := h.receivers.(rest.Updater).Update(h.ctx(u), obj.Name, rest.DefaultUpdatedObjectInfo(obj), nil, nil, false, &metav1.UpdateOptions{})
	if uHasProvisioningWrite(u) {
		require.NoError(t, err)
	}
}

func (h *notificationHarness) deleteReceiver(t *testing.T, u identity.Requester, name string) {
	t.Helper()
	_, _, err := h.receivers.Delete(h.ctx(u), receiverUID(t, name), nil, &metav1.DeleteOptions{})
	if uHasProvisioningWrite(u) {
		require.NoError(t, err)
	}
}

func (h *notificationHarness) createTemplate(t *testing.T, u identity.Requester, title, content string, provenance models.Provenance) {
	t.Helper()
	_, err := h.templateSvc.CreateTemplate(h.ctx(u), u.GetOrgID(), v1.NewTemplateGroup("", title, content, v1.TemplateKindGrafana, provenance))
	require.NoError(t, err)
}

func (h *notificationHarness) getTemplate(t *testing.T, u identity.Requester, name string) *v1beta1.TemplateGroup {
	t.Helper()
	obj, err := h.templateGet.Get(h.ctx(u), name, &metav1.GetOptions{})
	require.NoError(t, err)
	got, ok := obj.(*v1beta1.TemplateGroup)
	require.True(t, ok)
	return got
}

func (h *notificationHarness) updateTemplate(t *testing.T, u identity.Requester, obj *v1beta1.TemplateGroup) {
	t.Helper()
	_, _, err := h.templates.(rest.Updater).Update(h.ctx(u), obj.Name, rest.DefaultUpdatedObjectInfo(obj), nil, nil, false, &metav1.UpdateOptions{})
	if uHasProvisioningWrite(u) {
		require.NoError(t, err)
	}
}

func (h *notificationHarness) deleteTemplate(t *testing.T, u identity.Requester, name string) {
	t.Helper()
	_, _, err := h.templates.Delete(h.ctx(u), name, nil, &metav1.DeleteOptions{})
	if uHasProvisioningWrite(u) {
		require.NoError(t, err)
	}
}

func (h *notificationHarness) createMuteTiming(t *testing.T, u identity.Requester, title string, provenance models.Provenance) {
	t.Helper()
	_, err := h.intervalSvc.CreateMuteTiming(h.ctx(u), v1.NewTimeInterval(title, []amtimeinterval.TimeInterval{{
		Weekdays: []amtimeinterval.WeekdayRange{{InclusiveRange: amtimeinterval.InclusiveRange{Begin: 1, End: 5}}},
	}}, provenance), u.GetOrgID())
	require.NoError(t, err)
}

func (h *notificationHarness) getTimeInterval(t *testing.T, u identity.Requester, name string) *v1beta1.TimeInterval {
	t.Helper()
	obj, err := h.intervalGet.Get(h.ctx(u), name, &metav1.GetOptions{})
	require.NoError(t, err)
	got, ok := obj.(*v1beta1.TimeInterval)
	require.True(t, ok)
	return got
}

func (h *notificationHarness) updateTimeInterval(t *testing.T, u identity.Requester, obj *v1beta1.TimeInterval) {
	t.Helper()
	_, _, err := h.intervals.(rest.Updater).Update(h.ctx(u), obj.Name, rest.DefaultUpdatedObjectInfo(obj), nil, nil, false, &metav1.UpdateOptions{})
	if uHasProvisioningWrite(u) {
		require.NoError(t, err)
	}
}

func (h *notificationHarness) deleteTimeInterval(t *testing.T, u identity.Requester, name string) {
	t.Helper()
	_, _, err := h.intervals.Delete(h.ctx(u), name, nil, &metav1.DeleteOptions{})
	if uHasProvisioningWrite(u) {
		require.NoError(t, err)
	}
}

func (h *notificationHarness) createInhibition(t *testing.T, u identity.Requester, uid string, equal []string, provenance models.Provenance) {
	t.Helper()
	_, err := h.inhibitSvc.CreateInhibitionRule(h.ctx(u), sampleInhibition(uid, equal, provenance), u.GetOrgID())
	require.NoError(t, err)
}

func (h *notificationHarness) seedInhibition(t *testing.T, uid string, provenance models.Provenance) {
	t.Helper()
	dbCfg, err := legacy_storage.DeserializeAlertmanagerConfig([]byte(h.raw.Config.AlertmanagerConfiguration))
	require.NoError(t, err)
	model := v1.ToModel(dbCfg)
	rev := &legacy_storage.ConfigRevision{Config: model}
	rev.SetInhibitionRule(sampleInhibition(uid, []string{"instance"}, provenance))
	encoded, err := legacy_storage.SerializeAlertmanagerConfig(*model)
	require.NoError(t, err)
	h.raw.Config.AlertmanagerConfiguration = string(encoded)
}

func (h *notificationHarness) getInhibition(t *testing.T, u identity.Requester, name string) *v1beta1.InhibitionRule {
	t.Helper()
	obj, err := h.inhibitGet.Get(h.ctx(u), name, &metav1.GetOptions{})
	require.NoError(t, err)
	got, ok := obj.(*v1beta1.InhibitionRule)
	require.True(t, ok)
	return got
}

func (h *notificationHarness) updateInhibition(t *testing.T, u identity.Requester, obj *v1beta1.InhibitionRule) {
	t.Helper()
	_, _, err := h.inhibitions.(rest.Updater).Update(h.ctx(u), obj.Name, rest.DefaultUpdatedObjectInfo(obj), nil, nil, false, &metav1.UpdateOptions{})
	if uHasProvisioningWrite(u) && obj.GetProvenanceStatus() != string(models.ProvenanceConvertedPrometheus) {
		require.NoError(t, err)
	}
}

func (h *notificationHarness) deleteInhibition(t *testing.T, u identity.Requester, name string) {
	t.Helper()
	_, _, err := h.inhibitions.Delete(h.ctx(u), name, nil, &metav1.DeleteOptions{})
	if uHasProvisioningWrite(u) && name != "inhibit-converted" {
		require.NoError(t, err)
	}
}

func (h *notificationHarness) requireReceiverAuthorized(t *testing.T, u identity.Requester, name, verb string) {
	t.Helper()
	decision, reason, err := receiver.Authorize(h.ctx(u), ngac.NewReceiverAccess[*models.Receiver](h.ac, false), attributes(receiver.ResourceInfo.GroupResource().Resource, receiverUID(t, name), verb))
	require.NoError(t, err)
	require.Equalf(t, authorizer.DecisionAllow, decision, "receiver %s %s: %s", verb, name, reason)
}

func (h *notificationHarness) requireTemplateAuthorized(t *testing.T, u identity.Requester, name, verb string) {
	t.Helper()
	decision, reason, err := templategroup.Authorize(h.ctx(u), h.ac, attributes(templategroup.ResourceInfo.GroupResource().Resource, name, verb))
	require.NoError(t, err)
	require.Equalf(t, authorizer.DecisionAllow, decision, "template %s %s: %s", verb, name, reason)
}

func (h *notificationHarness) requireTimeIntervalAuthorized(t *testing.T, u identity.Requester, name, verb string) {
	t.Helper()
	decision, reason, err := intervalstorage.Authorize(h.ctx(u), h.ac, attributes(intervalstorage.ResourceInfo.GroupResource().Resource, name, verb))
	require.NoError(t, err)
	require.Equalf(t, authorizer.DecisionAllow, decision, "time interval %s %s: %s", verb, name, reason)
}

func (h *notificationHarness) requireInhibitionAuthorized(t *testing.T, u identity.Requester, name, verb string) {
	t.Helper()
	decision, reason, err := inhibitionrule.Authorize(h.ctx(u), ngac.NewInhibitionRuleAccess(h.ac), attributes(inhibitionrule.ResourceInfo.GroupResource().Resource, name, verb))
	require.NoError(t, err)
	require.Equalf(t, authorizer.DecisionAllow, decision, "inhibition rule %s %s: %s", verb, name, reason)
}

func attributes(resource, name, verb string) authorizer.AttributesRecord {
	return authorizer.AttributesRecord{Verb: verb, Resource: resource, Name: name, ResourceRequest: true}
}

func sampleInhibition(uid string, equal []string, provenance models.Provenance) v1.InhibitionRule {
	return v1.NewInhibitionRule(uid, []v1.Matcher{{
		Type: v1.MatcherEqual, Label: "alertname", Value: "Source",
	}}, []v1.Matcher{{
		Type: v1.MatcherEqual, Label: "alertname", Value: "Target",
	}}, equal, provenance)
}

func flipResolveMessage(receiver *v1beta1.Receiver) {
	current := false
	if receiver.Spec.Integrations[0].DisableResolveMessage != nil {
		current = *receiver.Spec.Integrations[0].DisableResolveMessage
	}
	next := !current
	receiver.Spec.Integrations[0].DisableResolveMessage = &next
}

func receiverUID(t *testing.T, name string) string {
	t.Helper()
	return string(v1.ReceiverUID(name))
}

func uHasProvisioningWrite(u identity.Requester) bool {
	perms := u.GetPermissions()
	_, write := perms[accesscontrol.ActionAlertingProvisioningWrite]
	_, notifications := perms[accesscontrol.ActionAlertingNotificationsProvisioningWrite]
	return write || notifications
}

func withProvisioningWrite(perms map[string][]string) map[string][]string {
	cloned := make(map[string][]string, len(perms)+2)
	for action, scopes := range perms {
		cloned[action] = scopes
	}
	cloned[accesscontrol.ActionAlertingProvisioningWrite] = nil
	cloned[accesscontrol.ActionAlertingNotificationsProvisioningWrite] = nil
	return cloned
}

func permissionsForRole(role org.RoleType) map[string][]string {
	perms := map[string][]string{}
	for _, registration := range ngac.FixedRoleRegistrations() {
		granted := false
		for _, grant := range registration.Grants {
			if grant == string(role) {
				granted = true
				break
			}
		}
		if !granted {
			continue
		}
		for _, permission := range registration.Role.Permissions {
			perms[permission.Action] = append(perms[permission.Action], permission.Scope)
		}
	}
	return perms
}

func provenanceWriterRegistration(t *testing.T) accesscontrol.RoleRegistration {
	t.Helper()
	for _, registration := range ngac.FixedRoleRegistrations() {
		for _, permission := range registration.Role.Permissions {
			if permission.Action == accesscontrol.ActionAlertingProvisioningSetStatus {
				return registration
			}
		}
	}
	t.Fatal("provenance writer role is not registered")
	return accesscontrol.RoleRegistration{}
}

type immediateTransaction struct{}

func (immediateTransaction) InTransaction(ctx context.Context, work func(context.Context) error) error {
	return work(ctx)
}

type emptyNotificationRoutes struct{}

func (emptyNotificationRoutes) RenameReceiverInNotificationSettings(context.Context, int64, string, string, func(models.Provenance) bool, bool) ([]models.AlertRuleKey, []models.AlertRuleKey, error) {
	return nil, nil, nil
}

func (emptyNotificationRoutes) ListContactPointRoutings(context.Context, models.ListContactPointRoutingsQuery) (map[models.AlertRuleKey]models.ContactPointRouting, error) {
	return nil, nil
}

func (emptyNotificationRoutes) RenameTimeIntervalInNotificationSettings(context.Context, int64, string, string, func(models.Provenance) bool, bool) ([]models.AlertRuleKey, []models.AlertRuleKey, error) {
	return nil, nil, nil
}

type idleNotificationRoutes struct{}

func (idleNotificationRoutes) ReceiverUseByName(context.Context, *legacy_storage.ConfigRevision) map[string]int {
	return nil
}

func (idleNotificationRoutes) ReceiverNameUsedByRoutes(context.Context, *legacy_storage.ConfigRevision, string) bool {
	return false
}

func (idleNotificationRoutes) RenameReceiverInRoutes(context.Context, *legacy_storage.ConfigRevision, string, string) map[*v1.Route]int {
	return nil
}

func (idleNotificationRoutes) RenameTimeIntervalInRoutes(context.Context, *legacy_storage.ConfigRevision, string, string) map[*v1.Route]int {
	return nil
}

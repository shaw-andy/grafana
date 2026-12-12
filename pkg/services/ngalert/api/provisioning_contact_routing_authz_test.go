package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/expr"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/log/logtest"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngaccess "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/web"
)

const (
	contactRoutingFolderUID = "rules-folder"
	contactRoutingOrgID     = int64(1)
	visibleReceiverName     = "visible-receiver"
	hiddenReceiverName      = "hidden-receiver"
	unknownReceiverName     = "missing-receiver"
)

// Two contact points exist in the alertmanager configuration. The validator accepts both names and
// rejects any other name. Callers below are not granted read on hidden-receiver.
const contactRoutingAlertmanagerConfig = `{
	"template_files": null,
	"alertmanager_config": {
		"route": {
			"receiver": "visible-receiver",
			"group_by": ["..."]
		},
		"receivers": [{
			"name": "visible-receiver",
			"grafana_managed_receiver_configs": [{
				"uid": "visible",
				"name": "visible-receiver",
				"type": "email",
				"disableResolveMessage": false,
				"settings": {"addresses": "visible@example.com"},
				"secureFields": {}
			}]
		}, {
			"name": "hidden-receiver",
			"grafana_managed_receiver_configs": [{
				"uid": "hidden",
				"name": "hidden-receiver",
				"type": "webhook",
				"disableResolveMessage": false,
				"settings": {"url": "https://example.com/hook"},
				"secureFields": {}
			}]
		}]
	}
}`

type fixedNotificationSettingsValidator struct {
	validator notifier.NotificationSettingsValidator
}

func (f fixedNotificationSettingsValidator) Validator(context.Context, int64) (notifier.NotificationSettingsValidator, error) {
	return f.validator, nil
}

type contactRoutingHarness struct {
	t       *testing.T
	ac      accesscontrol.AccessControl
	rules   *fakes.RuleStore
	srv     ProvisioningSrv
	authz   *ngaccess.ReceiverAccess[*models.ContactPointRouting]
	service *provisioning.AlertRuleService
}

func newContactRoutingHarness(t *testing.T) *contactRoutingHarness {
	t.Helper()

	cfg, err := notifier.Load([]byte(contactRoutingAlertmanagerConfig))
	require.NoError(t, err)
	validator := notifier.NewNotificationSettingsValidator(cfg)
	require.NoError(t, validator.Validate(contactPointSettings(visibleReceiverName)))
	require.NoError(t, validator.Validate(contactPointSettings(hiddenReceiverName)))
	require.Error(t, validator.Validate(contactPointSettings(unknownReceiverName)))

	ac := acimpl.ProvideAccessControlTest()
	ruleStore := fakes.NewRuleStore(t)
	provenanceStore := fakes.NewFakeProvisioningStore()
	folderService := foldertest.NewFakeService()
	folderService.AddFolder(&folder.Folder{UID: contactRoutingFolderUID, Title: "Rules", OrgID: contactRoutingOrgID})
	folderService.ExpectedError = dashboards.ErrFolderNotFound

	quotas := &provisioning.MockQuotaChecker{}
	quotas.EXPECT().LimitOK()

	rulesAuthz := ngaccess.NewRuleService(ac)
	alertRules := provisioning.NewAlertRuleService(
		ruleStore,
		provenanceStore,
		folderService,
		quotas,
		&provisioning.NopTransactionManager{},
		60,
		10,
		100,
		log.NewNopLogger(),
		fixedNotificationSettingsValidator{validator: validator},
		rulesAuthz,
		provisioning.NoopRuleMutationValidator{},
	)

	return &contactRoutingHarness{
		t:     t,
		ac:    ac,
		rules: ruleStore,
		srv: ProvisioningSrv{
			log:        log.NewNopLogger(),
			alertRules: alertRules,
		},
		authz:   ngaccess.NewReceiverAccess[*models.ContactPointRouting](ac, true),
		service: alertRules,
	}
}

func contactPointSettings(receiver string) models.NotificationSettings {
	return models.NotificationSettings{
		ContactPointRouting: &models.ContactPointRouting{Receiver: receiver},
	}
}

func receiverScope(name string) string {
	return models.ScopeReceiversProvider.GetResourceScopeUID(models.NameToUid(name))
}

func userWithPermissions(id int64, permissions map[string][]string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  id,
		OrgID:   contactRoutingOrgID,
		UserUID: "user",
		Permissions: map[int64]map[string][]string{
			contactRoutingOrgID: permissions,
		},
	}
}

func (h *contactRoutingHarness) requestContext(u *user.SignedInUser) *contextmodel.ReqContext {
	h.t.Helper()
	return &contextmodel.ReqContext{
		Context: &web.Context{
			Req: &http.Request{
				Header: make(http.Header),
				Form:   make(url.Values),
			},
			Resp: web.NewResponseWriter("GET", httptest.NewRecorder()),
		},
		SignedInUser: u,
		Logger:       &logtest.Fake{},
	}
}

func (h *contactRoutingHarness) allowed(ctx context.Context, u identity.Requester, eval accesscontrol.Evaluator) bool {
	h.t.Helper()
	ok, err := h.ac.Evaluate(ctx, u, eval)
	require.NoError(h.t, err)
	return ok
}

func provisionedRule(title, group, receiver string) definitions.ProvisionedAlertRule {
	rule := definitions.ProvisionedAlertRule{
		UID:       title,
		OrgID:     contactRoutingOrgID,
		Title:     title,
		Condition: "A",
		Data: []definitions.AlertQuery{{
			RefID:         "A",
			DatasourceUID: expr.DatasourceUID,
			Model:         json.RawMessage(`{}`),
			RelativeTimeRange: definitions.RelativeTimeRange{
				From: definitions.Duration(60),
				To:   definitions.Duration(0),
			},
		}},
		RuleGroup:    group,
		FolderUID:    contactRoutingFolderUID,
		For:          model.Duration(60),
		NoDataState:  definitions.OK,
		ExecErrState: definitions.OkErrState,
	}
	if receiver != "" {
		copied := contactPointSettings(receiver)
		rule.NotificationSettings = &definitions.AlertRuleNotificationSettings{
			Receiver: copied.ContactPointRouting.Receiver,
		}
	}
	return rule
}

// callerView is what a provisioning client can observe: the HTTP status and the body with the
// guessed receiver name removed. Existing and unknown receivers must look the same.
func callerView(resp response.Response, receiver string) (int, string) {
	body := strings.ReplaceAll(string(resp.Body()), receiver, "<receiver>")
	return resp.Status(), strings.Join(strings.Fields(body), " ")
}

func requireSameCallerView(t *testing.T, unknown, known response.Response, unknownName, knownName string) {
	t.Helper()
	unknownStatus, unknownBody := callerView(unknown, unknownName)
	knownStatus, knownBody := callerView(known, knownName)
	require.Equal(t, unknownStatus, knownStatus)
	require.Equal(t, unknownBody, knownBody)
}

func (h *contactRoutingHarness) persistedReceivers() []string {
	h.t.Helper()
	var names []string
	add := func(rule *models.AlertRule) {
		if rule == nil || rule.NotificationSettings == nil || rule.NotificationSettings.ContactPointRouting == nil {
			return
		}
		if name := rule.NotificationSettings.ContactPointRouting.Receiver; name != "" {
			names = append(names, name)
		}
	}
	for _, rules := range h.rules.Rules {
		for _, rule := range rules {
			add(rule)
		}
	}
	for _, op := range h.rules.RecordedOps {
		switch written := op.(type) {
		case []models.InsertRule:
			for i := range written {
				add(&written[i].AlertRule)
			}
		case []models.UpdateRule:
			for i := range written {
				add(&written[i].New)
			}
		}
	}
	return names
}

func (h *contactRoutingHarness) assertPersistedReceiversReadableBy(ctx context.Context, u identity.Requester) {
	h.t.Helper()
	for _, name := range h.persistedReceivers() {
		err := h.authz.AuthorizeRead(ctx, u, &models.ContactPointRouting{Receiver: name})
		require.NoError(h.t, err, "saved rule routes to %q, which this caller cannot read", name)
	}
}

func (h *contactRoutingHarness) seedRule(title, group string) {
	h.t.Helper()
	rule := models.AlertRule{
		UID:             title,
		OrgID:           contactRoutingOrgID,
		Title:           title,
		Condition:       "A",
		Version:         1,
		IntervalSeconds: 60,
		Data: []models.AlertQuery{{
			RefID:         "A",
			DatasourceUID: expr.DatasourceUID,
			Model:         json.RawMessage(`{}`),
			RelativeTimeRange: models.RelativeTimeRange{
				From: models.Duration(60),
				To:   models.Duration(0),
			},
		}},
		NamespaceUID: contactRoutingFolderUID,
		RuleGroup:    group,
		For:          time.Second * 60,
		NoDataState:  models.OK,
		ExecErrState: models.OkErrState,
	}
	h.rules.Rules[contactRoutingOrgID] = append(h.rules.Rules[contactRoutingOrgID], &rule)
}

// postAlertRulesGate is the permission check on POST /api/v1/provisioning/alert-rules.
func postAlertRulesGate() accesscontrol.Evaluator {
	return accesscontrol.EvalAny(
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningWrite),
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingRulesProvisioningWrite),
		accesscontrol.EvalAll(
			accesscontrol.EvalPermission(accesscontrol.ActionAlertingRuleCreate),
			accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningSetStatus),
		),
	)
}

func putAlertRulesGate() accesscontrol.Evaluator {
	return accesscontrol.EvalAny(
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningWrite),
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingRulesProvisioningWrite),
		accesscontrol.EvalAll(
			accesscontrol.EvalPermission(accesscontrol.ActionAlertingRuleUpdate),
			accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningSetStatus),
		),
	)
}

func putRuleGroupGate() accesscontrol.Evaluator {
	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(contactRoutingFolderUID)
	return accesscontrol.EvalAny(
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningWrite),
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingRulesProvisioningWrite),
		accesscontrol.EvalAll(
			accesscontrol.EvalPermission(accesscontrol.ActionAlertingRuleRead, scope),
			accesscontrol.EvalPermission(folder.ActionFoldersRead, scope),
			accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningSetStatus),
			accesscontrol.EvalAny(
				accesscontrol.EvalPermission(accesscontrol.ActionAlertingRuleUpdate, scope),
				accesscontrol.EvalPermission(accesscontrol.ActionAlertingRuleCreate, scope),
				accesscontrol.EvalPermission(accesscontrol.ActionAlertingRuleDelete, scope),
			),
		),
	)
}

func getContactPointsGate() accesscontrol.Evaluator {
	return accesscontrol.EvalAny(
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningRead),
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingNotificationsProvisioningRead),
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningReadSecrets),
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingNotificationsRead),
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingReceiversRead),
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingReceiversReadSecrets),
	)
}

func putPoliciesGate() accesscontrol.Evaluator {
	return accesscontrol.EvalAny(
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningWrite),
		accesscontrol.EvalPermission(accesscontrol.ActionAlertingNotificationsProvisioningWrite),
		accesscontrol.EvalAll(
			accesscontrol.EvalAny(
				accesscontrol.EvalPermission(accesscontrol.ActionAlertingNotificationsWrite),
				accesscontrol.EvalPermission(accesscontrol.ActionAlertingRoutesWrite),
				accesscontrol.EvalPermission(accesscontrol.ActionAlertingManagedRoutesWrite, models.ScopeRoutesProvider.GetResourceScopeUID(models.DefaultRoutingTreeName)),
			),
			accesscontrol.EvalPermission(accesscontrol.ActionAlertingProvisioningSetStatus),
		),
	)
}

func TestProvisioningWriteCannotAttachOrEnumerateUnreadableReceivers(t *testing.T) {
	ctx := context.Background()

	writeActions := []string{
		accesscontrol.ActionAlertingRulesProvisioningWrite,
		accesscontrol.ActionAlertingProvisioningWrite,
	}
	for _, action := range writeActions {
		t.Run(action, func(t *testing.T) {
			h := newContactRoutingHarness(t)
			caller := userWithPermissions(10, map[string][]string{action: {}})

			require.True(t, h.allowed(ctx, caller, postAlertRulesGate()), "provisioning alert-rule create must admit this permission")
			require.True(t, h.allowed(ctx, caller, putAlertRulesGate()))
			require.True(t, h.allowed(ctx, caller, putRuleGroupGate()))
			require.False(t, h.allowed(ctx, caller, getContactPointsGate()), "this caller cannot read contact points")
			require.Error(t, h.authz.AuthorizeRead(ctx, caller, &models.ContactPointRouting{Receiver: hiddenReceiverName}))
			require.Error(t, h.authz.AuthorizeRead(ctx, caller, &models.ContactPointRouting{Receiver: visibleReceiverName}))

			rc := h.requestContext(caller)
			t.Run("create", func(t *testing.T) {
				hiddenCreate := h.srv.RoutePostAlertRule(rc, provisionedRule("create-hidden", "group-create-hidden", hiddenReceiverName))
				unknownCreate := h.srv.RoutePostAlertRule(rc, provisionedRule("create-unknown", "group-create-unknown", unknownReceiverName))
				requireSameCallerView(t, unknownCreate, hiddenCreate, unknownReceiverName, hiddenReceiverName)
				require.NotContains(t, []int{http.StatusOK, http.StatusCreated}, hiddenCreate.Status())
			})
			t.Run("update", func(t *testing.T) {
				h.seedRule("update-existing", "group-update")
				hiddenUpdate := h.srv.RoutePutAlertRule(rc, provisionedRule("update-existing", "group-update", hiddenReceiverName), "update-existing")
				h.seedRule("update-unknown", "group-update-unknown")
				unknownUpdate := h.srv.RoutePutAlertRule(rc, provisionedRule("update-unknown", "group-update-unknown", unknownReceiverName), "update-unknown")
				requireSameCallerView(t, unknownUpdate, hiddenUpdate, unknownReceiverName, hiddenReceiverName)
				require.NotContains(t, []int{http.StatusOK, http.StatusCreated}, hiddenUpdate.Status())
			})
			t.Run("replace group", func(t *testing.T) {
				hiddenGroup := definitions.AlertRuleGroup{
					Title:    "group-replace-hidden",
					Interval: 60,
					Rules:    []definitions.ProvisionedAlertRule{provisionedRule("replace-hidden", "group-replace-hidden", hiddenReceiverName)},
				}
				unknownGroup := definitions.AlertRuleGroup{
					Title:    "group-replace-unknown",
					Interval: 60,
					Rules:    []definitions.ProvisionedAlertRule{provisionedRule("replace-unknown", "group-replace-unknown", unknownReceiverName)},
				}
				hiddenReplace := h.srv.RoutePutAlertRuleGroup(rc, hiddenGroup, contactRoutingFolderUID, hiddenGroup.Title)
				unknownReplace := h.srv.RoutePutAlertRuleGroup(rc, unknownGroup, contactRoutingFolderUID, unknownGroup.Title)
				requireSameCallerView(t, unknownReplace, hiddenReplace, unknownReceiverName, hiddenReceiverName)
				require.NotContains(t, []int{http.StatusOK, http.StatusCreated}, hiddenReplace.Status())
			})

			h.assertPersistedReceiversReadableBy(ctx, caller)
			require.NotContains(t, h.persistedReceivers(), hiddenReceiverName)
		})
	}

	t.Run("rules provisioning write cannot update notification policy", func(t *testing.T) {
		h := newContactRoutingHarness(t)
		caller := userWithPermissions(11, map[string][]string{
			accesscontrol.ActionAlertingRulesProvisioningWrite: {},
		})
		require.False(t, h.allowed(ctx, caller, putPoliciesGate()))
	})

	t.Run("read permission is limited to the receiver that was authorized", func(t *testing.T) {
		h := newContactRoutingHarness(t)
		caller := userWithPermissions(12, map[string][]string{
			accesscontrol.ActionAlertingRulesProvisioningWrite: {},
			accesscontrol.ActionAlertingReceiversRead:          {receiverScope(visibleReceiverName)},
		})
		require.NoError(t, h.authz.AuthorizeRead(ctx, caller, &models.ContactPointRouting{Receiver: visibleReceiverName}))
		require.Error(t, h.authz.AuthorizeRead(ctx, caller, &models.ContactPointRouting{Receiver: hiddenReceiverName}))

		rc := h.requestContext(caller)
		created := h.srv.RoutePostAlertRule(rc, provisionedRule("create-visible", "group-visible", visibleReceiverName))
		require.Equal(t, http.StatusCreated, created.Status())

		stored := findStoredRule(t, h.rules, "create-visible")
		require.NotNil(t, stored.NotificationSettings)
		require.NotNil(t, stored.NotificationSettings.ContactPointRouting)
		require.Equal(t, visibleReceiverName, stored.NotificationSettings.ContactPointRouting.Receiver)
		labels := stored.NotificationSettings.ToLabels(nil)
		require.Equal(t, visibleReceiverName, labels[models.AutogeneratedRouteReceiverNameLabel])
		h.seedRule("visible-sibling", "group-visible-sibling")

		t.Run("create another receiver", func(t *testing.T) {
			hiddenCreate := h.srv.RoutePostAlertRule(rc, provisionedRule("create-other", "group-other", hiddenReceiverName))
			unknownCreate := h.srv.RoutePostAlertRule(rc, provisionedRule("create-missing", "group-missing", unknownReceiverName))
			requireSameCallerView(t, unknownCreate, hiddenCreate, unknownReceiverName, hiddenReceiverName)
			require.NotEqual(t, http.StatusCreated, hiddenCreate.Status())
		})

		t.Run("update to another receiver", func(t *testing.T) {
			visibleUpdateRule := provisionedRule("create-visible", "group-visible", visibleReceiverName)
			visibleUpdateRule.Title = "updated-visible"
			require.Equal(t, http.StatusOK, h.srv.RoutePutAlertRule(rc, visibleUpdateRule, "create-visible").Status())

			hiddenUpdate := h.srv.RoutePutAlertRule(rc, provisionedRule("create-visible", "group-visible", hiddenReceiverName), "create-visible")
			require.Equal(t, http.StatusOK, h.srv.RoutePutAlertRule(rc, provisionedRule("visible-sibling", "group-visible-sibling", visibleReceiverName), "visible-sibling").Status())
			unknownSibling := h.srv.RoutePutAlertRule(rc, provisionedRule("visible-sibling", "group-visible-sibling", unknownReceiverName), "visible-sibling")
			requireSameCallerView(t, unknownSibling, hiddenUpdate, unknownReceiverName, hiddenReceiverName)
			require.NotEqual(t, http.StatusOK, hiddenUpdate.Status())
		})

		t.Run("replace group with another receiver", func(t *testing.T) {
			hiddenGroup := definitions.AlertRuleGroup{
				Title:    "group-visible",
				Interval: 60,
				Rules:    []definitions.ProvisionedAlertRule{provisionedRule("create-visible", "group-visible", hiddenReceiverName)},
			}
			unknownGroup := definitions.AlertRuleGroup{
				Title:    "group-visible-sibling",
				Interval: 60,
				Rules:    []definitions.ProvisionedAlertRule{provisionedRule("visible-sibling", "group-visible-sibling", unknownReceiverName)},
			}
			hiddenReplace := h.srv.RoutePutAlertRuleGroup(rc, hiddenGroup, contactRoutingFolderUID, hiddenGroup.Title)
			unknownReplace := h.srv.RoutePutAlertRuleGroup(rc, unknownGroup, contactRoutingFolderUID, unknownGroup.Title)
			requireSameCallerView(t, unknownReplace, hiddenReplace, unknownReceiverName, hiddenReceiverName)
			require.NotEqual(t, http.StatusOK, hiddenReplace.Status())
		})

		h.assertPersistedReceiversReadableBy(ctx, caller)
		require.NotContains(t, h.persistedReceivers(), hiddenReceiverName)
		require.NotContains(t, h.persistedReceivers(), unknownReceiverName)

		// The visible receiver remains the one attached to the rule that was authorized for it.
		// The fake rule store records updates without copying them back into Rules, so accept either place.
		require.Contains(t, h.persistedReceivers(), visibleReceiverName)
	})

	t.Run("provisioning read can attach an existing receiver and still learns nothing new from a missing name", func(t *testing.T) {
		h := newContactRoutingHarness(t)
		caller := userWithPermissions(13, map[string][]string{
			accesscontrol.ActionAlertingRulesProvisioningWrite: {},
			accesscontrol.ActionAlertingProvisioningRead:       {},
		})
		require.NoError(t, h.authz.AuthorizeRead(ctx, caller, &models.ContactPointRouting{Receiver: hiddenReceiverName}))

		rc := h.requestContext(caller)
		created := h.srv.RoutePostAlertRule(rc, provisionedRule("create-with-read", "group-with-read", hiddenReceiverName))
		require.Equal(t, http.StatusCreated, created.Status())
		stored := findStoredRule(t, h.rules, "create-with-read")
		require.Equal(t, hiddenReceiverName, stored.NotificationSettings.ContactPointRouting.Receiver)
		require.Equal(t, hiddenReceiverName, stored.NotificationSettings.ToLabels(nil)[models.AutogeneratedRouteReceiverNameLabel])

		missing := h.srv.RoutePostAlertRule(rc, provisionedRule("create-with-read-missing", "group-with-read-missing", unknownReceiverName))
		require.NotEqual(t, http.StatusCreated, missing.Status())
		require.NotContains(t, h.persistedReceivers(), unknownReceiverName)
	})
}

func findStoredRule(t *testing.T, store *fakes.RuleStore, uid string) *models.AlertRule {
	t.Helper()
	for _, rule := range store.Rules[contactRoutingOrgID] {
		if rule.UID == uid {
			return rule
		}
	}
	t.Fatalf("rule %s was not stored", uid)
	return nil
}

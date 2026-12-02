package rules

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/tests/testsuite"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"
	authuser "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"

	"github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	rulesAppConfig "github.com/grafana/grafana/apps/alerting/rules/pkg/app/config"
	rulesequenceapp "github.com/grafana/grafana/apps/alerting/rules/pkg/app/rulesequence"
	"github.com/grafana/grafana/apps/alerting/rules/pkg/app/validation"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	seqregistry "github.com/grafana/grafana/pkg/registry/apps/alerting/rules/rulesequence"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/ngalert"
	ngapi "github.com/grafana/grafana/pkg/services/ngalert/api"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	ngstore "github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

const (
	disclosureOrgID     int64 = 1
	disclosureNamespace       = "org-1"
	allowedFolderUID          = "allowedfolder"
	secretFolderUID           = "secretfolder"
	movedFolderUID            = "movedfolder"
	secretTitle               = "secrettitle"
	secretFullpath            = "secretfullpath"
	secretLabelKey            = "labelkeysecret"
	secretLabelVal            = "labelvalsecret"
	secretAnnotKey            = "annotkeysecret"
	secretAnnotVal            = "annotvalsecret"
	secretDashboard           = "secretdash"
	secretGUID                = "secretguid"
	secretMetric              = "secretmetric"
	movedTitle                = "movedtitle"
	movedFullpath             = "movedfullpath"
	movedLabelVal             = "movedlabelval"
	movedAnnotVal             = "movedannotval"
	movedDashboard            = "moveddash"
	movedGUID                 = "movedguid"
	movedMetric               = "movedmetric"
)

// permFolderService applies the folder read filter from folderimpl.Service.GetFolders
// before returning a folder. GetNamespaceByUID treats an empty result as access denied.
type permFolderService struct {
	*foldertest.FakeService
	byUID map[string]*folder.Folder
}

func (s *permFolderService) GetFolders(_ context.Context, q folder.GetFoldersQuery) ([]*folder.Folder, error) {
	if q.SignedInUser == nil {
		return nil, folder.ErrBadRequest.Errorf("missing signed in user")
	}
	folderPermissions := q.SignedInUser.GetPermissions()[folder.ActionFoldersRead]
	if len(folderPermissions) == 0 && !q.SignedInUser.GetIsGrafanaAdmin() {
		return nil, nil
	}
	all := q.SignedInUser.GetIsGrafanaAdmin() && len(folderPermissions) == 0
	allowed := map[string]struct{}{}
	for _, p := range folderPermissions {
		if p == folder.ScopeFoldersAll {
			all = true
			break
		}
		if uid, found := strings.CutPrefix(p, folder.ScopeFoldersPrefix); found {
			allowed[uid] = struct{}{}
		}
	}
	want := q.UIDs
	if len(want) == 0 {
		for uid := range s.byUID {
			want = append(want, uid)
		}
	}
	var out []*folder.Folder
	for _, uid := range want {
		f, ok := s.byUID[uid]
		if !ok || f.OrgID != q.OrgID {
			continue
		}
		if !all {
			if _, ok := allowed[uid]; !ok {
				continue
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// shiftingRuleStore serves GetAlertRuleByUID from the real store. A later call
// for the same UID first rewrites the stored row, so a check that reads the
// rule again acts on a different object than the one it saw first.
type shiftingRuleStore struct {
	*ngstore.DBstore
	mu    sync.Mutex
	hits  map[string]int
	later map[string]storedRuleFace
}

type storedRuleFace struct {
	namespaceUID string
	title        string
	fullpath     string
	guid         string
	dashboard    string
	labelVal     string
	annotVal     string
	metric       string
}

func (s *shiftingRuleStore) GetAlertRuleByUID(ctx context.Context, q *ngmodels.GetAlertRuleByUIDQuery) (*ngmodels.AlertRule, error) {
	s.mu.Lock()
	n := s.hits[q.UID]
	s.hits[q.UID] = n + 1
	face, rewrite := s.later[q.UID]
	s.mu.Unlock()
	if rewrite && n > 0 {
		annotations, err := json.Marshal(map[string]string{secretAnnotKey: face.annotVal})
		if err != nil {
			return nil, err
		}
		labels, err := json.Marshal(map[string]string{secretLabelKey: face.labelVal})
		if err != nil {
			return nil, err
		}
		err = s.SQLStore.WithDbSession(ctx, func(sess *db.Session) error {
			_, err := sess.Exec(
				"UPDATE alert_rule SET namespace_uid = ?, title = ?, folder_fullpath = ?, guid = ?, dashboard_uid = ?, annotations = ?, labels = ? WHERE org_id = ? AND uid = ?",
				face.namespaceUID, face.title, face.fullpath, face.guid, face.dashboard, string(annotations), string(labels), q.OrgID, q.UID,
			)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return s.DBstore.GetAlertRuleByUID(ctx, q)
}

type disclosureHarness struct {
	ng     *ngalert.AlertNG
	cfg    rulesAppConfig.RuntimeConfig
	store  *shiftingRuleStore
	access accesscontrol.AccessControl
}

func newDisclosureHarness(t *testing.T) *disclosureHarness {
	t.Helper()
	base := 10 * time.Second
	sqlStore := db.InitTestDB(t)
	folders := &permFolderService{
		FakeService: foldertest.NewFakeService(),
		byUID: map[string]*folder.Folder{
			allowedFolderUID: {UID: allowedFolderUID, OrgID: disclosureOrgID, Title: "Allowed"},
			secretFolderUID:  {UID: secretFolderUID, OrgID: disclosureOrgID, Title: "Secret"},
			movedFolderUID:   {UID: movedFolderUID, OrgID: disclosureOrgID, Title: "Moved"},
		},
	}
	ruleStore := &shiftingRuleStore{
		DBstore: &ngstore.DBstore{
			SQLStore:       sqlStore,
			FolderService:  folders,
			Logger:         log.NewNopLogger(),
			Cfg:            setting.UnifiedAlertingSettings{BaseInterval: base},
			Bus:            nopBus{},
			FeatureToggles: featuremgmt.WithFeatures(),
		},
		hits:  map[string]int{},
		later: map[string]storedRuleFace{},
	}
	ac := acimpl.ProvideAccessControlTest()
	ng := &ngalert.AlertNG{
		Cfg: &setting.Cfg{UnifiedAlerting: setting.UnifiedAlertingSettings{BaseInterval: base}},
		Api: &ngapi.API{RuleStore: ruleStore, AccessControl: ac},
	}
	cfg := rulesAppConfig.RuntimeConfig{
		FolderValidator:        newFolderValidator(ng),
		BaseEvaluationInterval: ng.Cfg.UnifiedAlerting.BaseInterval,
		ResolveRuleRef:         newRuleRefResolver(ng),
		MembershipResolver:     rulesequenceapp.NewMembershipIndex(),
	}
	return &disclosureHarness{ng: ng, cfg: cfg, store: ruleStore, access: ac}
}

type nopBus struct{}

func (nopBus) Publish(context.Context, bus.Msg) error { return nil }
func (nopBus) AddEventListener(bus.HandlerFunc)       {}

type rulePerms struct {
	read    []string
	create  []string
	update  []string
	folders []string
}

func (h *disclosureHarness) user(perms rulePerms) *user.SignedInUser {
	p := map[string][]string{}
	if len(perms.read) > 0 {
		p[accesscontrol.ActionAlertingRuleRead] = folderScopes(perms.read)
	}
	if len(perms.create) > 0 {
		p[accesscontrol.ActionAlertingRuleCreate] = folderScopes(perms.create)
	}
	if len(perms.update) > 0 {
		p[accesscontrol.ActionAlertingRuleUpdate] = folderScopes(perms.update)
	}
	if len(perms.folders) > 0 {
		p[folder.ActionFoldersRead] = folderScopes(perms.folders)
	}
	return &user.SignedInUser{
		UserUID:     "editor",
		OrgID:       disclosureOrgID,
		OrgRole:     identity.RoleEditor,
		Namespace:   disclosureNamespace,
		Permissions: map[int64]map[string][]string{disclosureOrgID: p},
	}
}

func folderScopes(uids []string) []string {
	out := make([]string, len(uids))
	for i, uid := range uids {
		out[i] = folder.ScopeFoldersProvider.GetResourceScopeUID(uid)
	}
	return out
}

func requesterContext(u identity.Requester) context.Context {
	ctx := identity.WithRequester(context.Background(), u)
	return request.WithNamespace(ctx, disclosureNamespace)
}

func (h *disclosureHarness) insertRule(t *testing.T, uid, folderUID string, recording bool, face storedRuleFace) *ngmodels.AlertRule {
	t.Helper()
	gen := ngmodels.RuleGen.With(ngmodels.RuleMuts.WithIntervalMatching(h.store.Cfg.BaseInterval))
	if recording {
		gen = gen.With(ngmodels.RuleMuts.WithAllRecordingRules())
	}
	rule := gen.Generate()
	rule.OrgID = disclosureOrgID
	rule.UID = uid
	rule.GUID = face.guid
	rule.Title = face.title
	rule.NamespaceUID = folderUID
	rule.FolderFullpath = face.fullpath
	rule.Labels = map[string]string{secretLabelKey: face.labelVal}
	rule.Annotations = map[string]string{secretAnnotKey: face.annotVal}
	dash := face.dashboard
	rule.DashboardUID = &dash
	rule.PanelID = nil
	if recording {
		rule.Record.Metric = face.metric
	}
	userUID := ngmodels.UserUID("editor")
	_, err := h.store.InsertAlertRules(context.Background(), &userUID, []ngmodels.InsertRule{{AlertRule: rule}})
	require.NoError(t, err)
	// Insert replaces the fullpath with whatever the folder service returns.
	// Put the stored sentinel back so a leaked column is visible to the test.
	err = h.store.SQLStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Exec(
			"UPDATE alert_rule SET folder_fullpath = ?, guid = ? WHERE org_id = ? AND uid = ?",
			face.fullpath, face.guid, disclosureOrgID, uid,
		)
		return err
	})
	require.NoError(t, err)
	got, err := h.store.DBstore.GetAlertRuleByUID(context.Background(), &ngmodels.GetAlertRuleByUIDQuery{OrgID: disclosureOrgID, UID: uid})
	require.NoError(t, err)
	return got
}

func secretFace() storedRuleFace {
	return storedRuleFace{
		namespaceUID: secretFolderUID,
		title:        secretTitle,
		fullpath:     secretFullpath,
		guid:         secretGUID,
		dashboard:    secretDashboard,
		labelVal:     secretLabelVal,
		annotVal:     secretAnnotVal,
		metric:       secretMetric,
	}
}

func movedFace() storedRuleFace {
	return storedRuleFace{
		namespaceUID: movedFolderUID,
		title:        movedTitle,
		fullpath:     movedFullpath,
		guid:         movedGUID,
		dashboard:    movedDashboard,
		labelVal:     movedLabelVal,
		annotVal:     movedAnnotVal,
		metric:       movedMetric,
	}
}

func leakedFields(rule *ngmodels.AlertRule) []string {
	vals := []string{
		rule.NamespaceUID,
		rule.Title,
		rule.FolderFullpath,
		rule.GUID,
		secretLabelKey,
		secretAnnotKey,
	}
	if rule.DashboardUID != nil {
		vals = append(vals, *rule.DashboardUID)
	}
	for k, v := range rule.Labels {
		vals = append(vals, k, v)
	}
	for k, v := range rule.Annotations {
		vals = append(vals, k, v)
	}
	if rule.Record != nil {
		vals = append(vals, rule.Record.Metric)
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if v != "" && v != rule.UID {
			out = append(out, v)
		}
	}
	return out
}

func sequenceReferring(name string, recording []string, alerting []string) *v0alpha1.RuleSequence {
	seq := &v0alpha1.RuleSequence{}
	seq.SetGroupVersionKind(v0alpha1.RuleSequenceKind().GroupVersionKind())
	seq.Name = name
	seq.Namespace = disclosureNamespace
	seq.Annotations = map[string]string{v0alpha1.FolderAnnotationKey: allowedFolderUID}
	rec := make([]v0alpha1.RuleSequenceRuleRef, len(recording))
	for i, uid := range recording {
		rec[i] = v0alpha1.RuleSequenceRuleRef{Name: v0alpha1.RuleSequenceRuleUID(uid)}
	}
	alerts := make([]v0alpha1.RuleSequenceRuleRef, len(alerting))
	for i, uid := range alerting {
		alerts[i] = v0alpha1.RuleSequenceRuleRef{Name: v0alpha1.RuleSequenceRuleUID(uid)}
	}
	seq.Spec = v0alpha1.RuleSequenceSpec{
		Trigger:        v0alpha1.RuleSequenceIntervalTrigger{Interval: v0alpha1.RuleSequencePromDuration("60s")},
		RecordingRules: rec,
		AlertingRules:  alerts,
	}
	return seq
}

// admissionStatus runs the same mutate-then-validate admission the rules app
// installs, then formats the validator error the way the apiserver returns it.
// An empty string means admission accepted the write.
func (h *disclosureHarness) admissionStatus(t *testing.T, ctx context.Context, seq *v0alpha1.RuleSequence, action resource.AdmissionAction) string {
	t.Helper()
	before := h.countRules(t)
	mutated := seq.DeepCopy()
	mutator := rulesequenceapp.NewMutator(h.cfg)
	resp, err := mutator.Mutate(ctx, &app.AdmissionRequest{Action: action, Object: mutated})
	require.NoError(t, err)
	obj := resp.UpdatedObject.(*v0alpha1.RuleSequence)

	validator, err := validation.NewBuilder[*v0alpha1.RuleSequence]().
		OnWrite(rulesequenceapp.ValidateWrite(h.cfg)).
		Build()
	require.NoError(t, err)
	var old resource.Object
	if action == resource.AdmissionActionUpdate {
		old = seq.DeepCopy()
	}
	err = validator.Validate(ctx, &app.AdmissionRequest{Action: action, Object: obj, OldObject: old})
	require.Equal(t, before, h.countRules(t), "admission must not create or delete a rule before it returns")
	if err == nil {
		return ""
	}

	op := admission.Create
	if action == resource.AdmissionActionUpdate {
		op = admission.Update
	}
	gvk := v0alpha1.RuleSequenceKind().GroupVersionKind()
	gvr := v0alpha1.RuleSequenceKind().GroupVersionResource()
	attrs := admission.NewAttributesRecord(
		obj, nil,
		schema.GroupVersionKind{Group: gvk.Group, Version: gvk.Version, Kind: gvk.Kind},
		obj.Namespace, obj.Name,
		schema.GroupVersionResource{Group: gvr.Group, Version: gvr.Version, Resource: gvr.Resource},
		"", op, nil, false, &authuser.DefaultInfo{Name: "editor"},
	)
	status := responsewriters.ErrorToAPIStatus(admission.NewForbidden(attrs, err))
	return status.Message
}

func (h *disclosureHarness) countRules(t *testing.T) int64 {
	t.Helper()
	var n int64
	err := h.store.SQLStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		n, err = sess.Table("alert_rule").Count()
		return err
	})
	require.NoError(t, err)
	return n
}

func requireSameAsMissing(t *testing.T, missingMsg, missingUID, gotMsg, gotUID string, hidden []string) {
	t.Helper()
	require.NotEmpty(t, missingMsg)
	require.Contains(t, missingMsg, missingUID)
	require.Contains(t, missingMsg, "does not exist")
	require.NotContains(t, strings.ReplaceAll(missingMsg, missingUID, ""), "folder")
	require.Equal(t,
		strings.ReplaceAll(missingMsg, missingUID, "RULE"),
		strings.ReplaceAll(gotMsg, gotUID, "RULE"),
		"an unreadable rule must be indistinguishable from a missing UID",
	)
	for _, secret := range hidden {
		require.NotContains(t, gotMsg, secret)
	}
}

func TestRuleSequenceCreateReachesAdmissionWithFolderScopedPermission(t *testing.T) {
	h := newDisclosureHarness(t)
	editor := h.user(rulePerms{
		read:    []string{allowedFolderUID},
		create:  []string{allowedFolderUID},
		update:  []string{allowedFolderUID},
		folders: []string{allowedFolderUID},
	})
	ctx := requesterContext(editor)
	resourceName := seqregistry.ResourceInfo.GroupResource().Resource

	for _, verb := range []string{"create", "update"} {
		t.Run(verb, func(t *testing.T) {
			decision, _, err := seqregistry.Authorize(ctx, h.access, authorizer.AttributesRecord{
				User:            &authuser.DefaultInfo{Name: "editor"},
				Verb:            verb,
				Namespace:       disclosureNamespace,
				Resource:        resourceName,
				Name:            "seq",
				ResourceRequest: true,
			})
			require.NoError(t, err)
			require.Equal(t, authorizer.DecisionAllow, decision)
		})
	}

	viewer := h.user(rulePerms{read: []string{allowedFolderUID}, folders: []string{allowedFolderUID}})
	decision, _, err := seqregistry.Authorize(requesterContext(viewer), h.access, authorizer.AttributesRecord{
		User:            &authuser.DefaultInfo{Name: "viewer"},
		Verb:            "create",
		Namespace:       disclosureNamespace,
		Resource:        resourceName,
		Name:            "seq",
		ResourceRequest: true,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionDeny, decision)
}

func TestRuleSequenceAdmissionDoesNotDiscloseUnreadableRule(t *testing.T) {
	h := newDisclosureHarness(t)
	allowed := h.insertRule(t, "allowedrule", allowedFolderUID, true, storedRuleFace{
		title: "allowedtitle", guid: "allowedguid", fullpath: "allowedpath",
		dashboard: "alloweddash", labelVal: "allowedlabel", annotVal: "allowedannot", metric: "allowedmetric",
	})
	recordingFace := secretFace()
	recordingFace.guid = "secretruleguid"
	alertFace := secretFace()
	alertFace.guid = "secretalertguid"
	secretRecording := h.insertRule(t, "secretrule", secretFolderUID, true, recordingFace)
	secretAlert := h.insertRule(t, "secretalert", secretFolderUID, false, alertFace)
	hiddenRecording := leakedFields(secretRecording)
	hiddenAlert := leakedFields(secretAlert)

	editor := h.user(rulePerms{
		read: []string{allowedFolderUID}, create: []string{allowedFolderUID},
		update: []string{allowedFolderUID}, folders: []string{allowedFolderUID},
	})
	folderReader := h.user(rulePerms{
		read: []string{allowedFolderUID}, create: []string{allowedFolderUID},
		update: []string{allowedFolderUID}, folders: []string{allowedFolderUID, secretFolderUID},
	})
	ruleReader := h.user(rulePerms{
		read: []string{allowedFolderUID, secretFolderUID}, create: []string{allowedFolderUID},
		update: []string{allowedFolderUID}, folders: []string{allowedFolderUID},
	})

	actions := []resource.AdmissionAction{resource.AdmissionActionCreate, resource.AdmissionActionUpdate}

	t.Run("recording rule in another folder", func(t *testing.T) {
		for _, action := range actions {
			t.Run(string(action), func(t *testing.T) {
				ctx := requesterContext(editor)
				missing := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{"missingrule"}, nil), action)
				got := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{secretRecording.UID}, nil), action)
				requireSameAsMissing(t, missing, "missingrule", got, secretRecording.UID, hiddenRecording)
			})
		}
	})

	t.Run("alerting rule in another folder", func(t *testing.T) {
		for _, action := range actions {
			t.Run(string(action), func(t *testing.T) {
				ctx := requesterContext(editor)
				missing := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{allowed.UID}, []string{"missingalert"}), action)
				got := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{allowed.UID}, []string{secretAlert.UID}), action)
				requireSameAsMissing(t, missing, "missingalert", got, secretAlert.UID, hiddenAlert)
			})
		}
	})

	t.Run("folder read without rule read", func(t *testing.T) {
		ctx := requesterContext(folderReader)
		missing := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{"missingrule"}, nil), resource.AdmissionActionCreate)
		got := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{secretRecording.UID}, nil), resource.AdmissionActionCreate)
		requireSameAsMissing(t, missing, "missingrule", got, secretRecording.UID, hiddenRecording)
	})

	t.Run("rule read without folder read", func(t *testing.T) {
		ctx := requesterContext(ruleReader)
		missing := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{"missingrule"}, nil), resource.AdmissionActionCreate)
		got := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{secretRecording.UID}, nil), resource.AdmissionActionCreate)
		requireSameAsMissing(t, missing, "missingrule", got, secretRecording.UID, hiddenRecording)
	})

	t.Run("second lookup is a different rule", func(t *testing.T) {
		for _, action := range actions {
			t.Run(string(action), func(t *testing.T) {
				uid := "shiftsecret" + string(action)
				face := secretFace()
				face.guid = "secretguid" + string(action)
				stored := h.insertRule(t, uid, secretFolderUID, true, face)
				moved := movedFace()
				moved.guid = "moved" + uid
				h.store.later[uid] = moved
				ctx := requesterContext(editor)
				missing := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{"missingrule"}, nil), action)
				got := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{uid}, nil), action)
				hidden := append(leakedFields(stored),
					movedFolderUID, movedTitle, movedFullpath, moved.guid, movedDashboard, movedLabelVal, movedAnnotVal, movedMetric,
				)
				requireSameAsMissing(t, missing, "missingrule", got, uid, hidden)
			})
		}
	})

	t.Run("authorized rule moved before a second lookup", func(t *testing.T) {
		for _, action := range actions {
			t.Run(string(action), func(t *testing.T) {
				uid := "shiftallowed" + string(action)
				stored := h.insertRule(t, uid, allowedFolderUID, true, storedRuleFace{
					title: "allowedtitle", guid: "allowedguid" + string(action), fullpath: "allowedpath",
					dashboard: "alloweddash", labelVal: "allowedlabel", annotVal: "allowedannot", metric: "allowedmetric",
				})
				moved := movedFace()
				moved.guid = "moved" + uid
				h.store.later[uid] = moved
				ctx := requesterContext(editor)
				missing := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{"missingrule"}, nil), action)
				got := h.admissionStatus(t, ctx, sequenceReferring("seq", []string{uid}, nil), action)
				hidden := []string{movedFolderUID, movedTitle, movedFullpath, moved.guid, movedDashboard, movedLabelVal, movedAnnotVal, movedMetric}
				if got == "" {
					for _, secret := range hidden {
						require.NotContains(t, got, secret)
					}
					return
				}
				requireSameAsMissing(t, missing, "missingrule", got, uid, append(hidden, leakedFields(stored)...))
			})
		}
	})
}

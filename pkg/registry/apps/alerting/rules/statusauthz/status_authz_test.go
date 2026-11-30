package statusauthz

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grafana/authlib/types"
	appsdkapiserver "github.com/grafana/grafana-app-sdk/k8s/apiserver"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/generic/registry"
	k8srest "k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/storage"

	"github.com/grafana/grafana-app-sdk/app"
	model "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	searchv0 "github.com/grafana/grafana/pkg/apis/search/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/alertrule"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/recordingrule"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/search"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	orgID            int64 = 1
	restrictedFolder       = "folder-restricted"
	editableFolder         = "folder-editable"
	victimUID              = "rule-victim"
	decoyUID               = "rule-decoy"
	originalStatus         = `{"health":"OK"}`
	forgedLastError        = "forged evaluation error"
)

// statusRuleStore is the rule row set the status handler reads and writes.
// GetAlertRuleByUID copies k8s_status onto the result because models.AlertRule.Copy
// drops it, while store.convertAlertRuleToModel keeps the column. After the first
// read of the victim, later reads report the editable folder so a check that looks
// the rule up again sees a folder the caller is allowed to write.
type statusRuleStore struct {
	*fakes.RuleStore
	victimUID   string
	decoyFolder string
	swap        bool
	reads       int
}

func (s *statusRuleStore) GetAlertRuleByUID(ctx context.Context, q *ngmodels.GetAlertRuleByUIDQuery) (*ngmodels.AlertRule, error) {
	rule, err := s.RuleStore.GetAlertRuleByUID(ctx, q)
	if err != nil || rule == nil {
		return rule, err
	}
	cp := rule.Copy()
	cp.K8sStatus = append([]byte(nil), rule.K8sStatus...)
	if s.swap && q.UID == s.victimUID {
		s.reads++
		if s.reads > 1 {
			cp.NamespaceUID = s.decoyFolder
		}
	}
	return cp, nil
}

func (s *statusRuleStore) ListAlertRulesPaginated(ctx context.Context, q *ngmodels.ListAlertRulesExtendedQuery) (ngmodels.RulesGroup, string, error) {
	rules, token, err := s.RuleStore.ListAlertRulesPaginated(ctx, q)
	if err != nil {
		return nil, "", err
	}
	s.attachStatus(q.OrgID, rules)
	return rules, token, nil
}

func (s *statusRuleStore) ListAlertRules(ctx context.Context, q *ngmodels.ListAlertRulesQuery) (ngmodels.RulesGroup, error) {
	rules, err := s.RuleStore.ListAlertRules(ctx, q)
	if err != nil {
		return nil, err
	}
	s.attachStatus(q.OrgID, rules)
	return rules, nil
}

func (s *statusRuleStore) attachStatus(orgID int64, rules ngmodels.RulesGroup) {
	stored := map[string][]byte{}
	for _, rule := range s.Rules[orgID] {
		stored[rule.UID] = append([]byte(nil), rule.K8sStatus...)
	}
	for _, rule := range rules {
		if status, ok := stored[rule.UID]; ok {
			rule.K8sStatus = status
		}
	}
}

// missingUnifiedStorage is the unified status mirror. Legacy SQL is the source of
// truth; the mirror reads it and skips a missing object. A write here is a
// persisted status update.
type missingUnifiedStorage struct {
	writes int
}

func (s *missingUnifiedStorage) Versioner() storage.Versioner { return nil }
func (s *missingUnifiedStorage) Create(context.Context, string, runtime.Object, runtime.Object, uint64) error {
	s.writes++
	return storage.NewKeyExistsError("status", 0)
}
func (s *missingUnifiedStorage) Delete(context.Context, string, runtime.Object, *storage.Preconditions, storage.ValidateObjectFunc, runtime.Object, storage.DeleteOptions) error {
	s.writes++
	return storage.NewKeyNotFoundError("status", 0)
}
func (s *missingUnifiedStorage) Watch(context.Context, string, storage.ListOptions) (watch.Interface, error) {
	return nil, storage.NewKeyNotFoundError("status", 0)
}
func (s *missingUnifiedStorage) Get(_ context.Context, key string, _ storage.GetOptions, _ runtime.Object) error {
	return storage.NewKeyNotFoundError(key, 0)
}
func (s *missingUnifiedStorage) GetList(context.Context, string, storage.ListOptions, runtime.Object) error {
	return storage.NewKeyNotFoundError("status", 0)
}
func (s *missingUnifiedStorage) GuaranteedUpdate(context.Context, string, runtime.Object, bool, *storage.Preconditions, storage.UpdateFunc, runtime.Object) error {
	s.writes++
	return storage.NewKeyNotFoundError("status", 0)
}
func (s *missingUnifiedStorage) Stats(context.Context) (storage.Stats, error) {
	return storage.Stats{}, nil
}
func (s *missingUnifiedStorage) ReadinessCheck() error                      { return nil }
func (s *missingUnifiedStorage) RequestWatchProgress(context.Context) error { return nil }
func (s *missingUnifiedStorage) GetCurrentResourceVersion(context.Context) (uint64, error) {
	return 0, nil
}
func (s *missingUnifiedStorage) EnableResourceSizeEstimation(storage.KeysFunc) error { return nil }
func (s *missingUnifiedStorage) CompactRevision() int64                              { return 0 }

type ruleKind struct {
	name     string
	resource string
	group    string
	version  string
	newStore func(svc provisioning.AlertRuleService, mapper request.NamespaceMapper, rows *fakes.RuleStore, unified *appsdkapiserver.StatusREST) k8srest.Storage
	object   func(namespace string, spoofedFolder string) runtime.Object
	statusOf func(obj runtime.Object) (health, state, lastError string)
}

func alertKind() ruleKind {
	return ruleKind{
		name:     "alert",
		resource: alertrule.ResourceInfo.GroupResource().Resource,
		group:    alertrule.ResourceInfo.GroupResource().Group,
		version:  alertrule.ResourceInfo.GroupVersionResource().GroupVersion().Version,
		newStore: func(svc provisioning.AlertRuleService, mapper request.NamespaceMapper, rows *fakes.RuleStore, unified *appsdkapiserver.StatusREST) k8srest.Storage {
			return alertrule.NewStatusStorage(svc, mapper, rows, unified)
		},
		object: func(namespace, spoofedFolder string) runtime.Object {
			health := model.AlertRuleAlertRuleHealthError
			state := model.AlertRuleAlertRuleStateFiring
			last := forgedLastError
			obj := &model.AlertRule{
				ObjectMeta: metav1.ObjectMeta{Name: victimUID, Namespace: namespace},
				Status: model.AlertRuleStatus{
					Health:    &health,
					State:     &state,
					LastError: &last,
				},
			}
			if spoofedFolder != "" {
				meta, err := utils.MetaAccessor(obj)
				if err != nil {
					panic(err)
				}
				meta.SetFolder(spoofedFolder)
			}
			return obj
		},
		statusOf: func(obj runtime.Object) (string, string, string) {
			rule := obj.(*model.AlertRule)
			return statusStrings(rule.Status.Health, rule.Status.State, rule.Status.LastError)
		},
	}
}

func recordingKind() ruleKind {
	return ruleKind{
		name:     "recording",
		resource: recordingrule.ResourceInfo.GroupResource().Resource,
		group:    recordingrule.ResourceInfo.GroupResource().Group,
		version:  recordingrule.ResourceInfo.GroupVersionResource().GroupVersion().Version,
		newStore: func(svc provisioning.AlertRuleService, mapper request.NamespaceMapper, rows *fakes.RuleStore, unified *appsdkapiserver.StatusREST) k8srest.Storage {
			return recordingrule.NewStatusStorage(svc, mapper, rows, unified)
		},
		object: func(namespace, spoofedFolder string) runtime.Object {
			health := model.RecordingRuleRecordingRuleHealthError
			last := forgedLastError
			obj := &model.RecordingRule{
				ObjectMeta: metav1.ObjectMeta{Name: victimUID, Namespace: namespace},
				Status: model.RecordingRuleStatus{
					Health:    &health,
					LastError: &last,
				},
			}
			if spoofedFolder != "" {
				meta, err := utils.MetaAccessor(obj)
				if err != nil {
					panic(err)
				}
				meta.SetFolder(spoofedFolder)
			}
			return obj
		},
		statusOf: func(obj runtime.Object) (string, string, string) {
			rule := obj.(*model.RecordingRule)
			return statusStrings(rule.Status.Health, nil, rule.Status.LastError)
		},
	}
}

func statusStrings(health any, state any, lastError *string) (string, string, string) {
	h, s, l := "", "", ""
	switch v := health.(type) {
	case *model.AlertRuleAlertRuleHealth:
		if v != nil {
			h = string(*v)
		}
	case *model.RecordingRuleRecordingRuleHealth:
		if v != nil {
			h = string(*v)
		}
	}
	switch v := state.(type) {
	case *model.AlertRuleAlertRuleState:
		if v != nil {
			s = string(*v)
		}
	}
	if lastError != nil {
		l = *lastError
	}
	return h, s, l
}

type harness struct {
	rows    *fakes.RuleStore
	unified *missingUnifiedStorage
	storage k8srest.Storage
	search  *search.Handler
	user    identity.Requester
	ctx     context.Context
	ac      accesscontrol.AccessControl
	kind    ruleKind
	ns      string
}

func newHarness(t *testing.T, kind ruleKind, permissions map[string][]string, swap bool) *harness {
	t.Helper()
	rows := fakes.NewRuleStore(t)
	rows.PutRule(context.Background(), victimRule(kind.name), decoyRule(kind.name))
	store := &statusRuleStore{
		RuleStore:   rows,
		victimUID:   victimUID,
		decoyFolder: editableFolder,
		swap:        swap,
	}
	folders := foldertest.NewFakeService()
	for _, uid := range []string{restrictedFolder, editableFolder} {
		folders.AddFolder(&folder.Folder{UID: uid, OrgID: orgID, Title: uid})
	}
	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	svc := provisioning.NewAlertRuleService(
		store,
		fakes.NewFakeProvisioningStore(),
		folders,
		nil,
		rows,
		60, 10, 100,
		log.NewNopLogger(),
		nil,
		ngac.NewRuleService(ac),
		nil,
	)
	unified := &missingUnifiedStorage{}
	mirror := &appsdkapiserver.StatusREST{Store: &registry.Store{
		NewFunc: func() runtime.Object {
			if kind.name == "recording" {
				return &model.RecordingRule{}
			}
			return &model.AlertRule{}
		},
		KeyFunc: func(context.Context, string) (string, error) { return "status", nil },
		Storage: registry.DryRunnableStorage{Storage: unified},
	}}
	mapper := request.GetNamespaceMapper(&setting.Cfg{})
	user := &identity.StaticRequester{
		Type:        types.TypeUser,
		UserID:      7,
		UserUID:     "user-7",
		OrgID:       orgID,
		Permissions: map[int64]map[string][]string{orgID: permissions},
	}
	ns := mapper(orgID)
	ctx := genericapirequest.WithNamespace(identity.WithRequester(context.Background(), user), ns)
	legacy := search.NewLegacyClient(*svc)
	return &harness{
		rows:    rows,
		unified: unified,
		storage: kind.newStore(*svc, mapper, rows, mirror),
		search:  search.NewHandler(legacy, legacy),
		user:    user,
		ctx:     ctx,
		ac:      ac,
		kind:    kind,
		ns:      ns,
	}
}

func victimRule(kind string) *ngmodels.AlertRule {
	rule := baseRule(victimUID, restrictedFolder)
	if kind == "recording" {
		rule.Record = &ngmodels.Record{Metric: "up", From: "A", TargetDatasourceUID: "prometheus"}
	}
	return rule
}

func decoyRule(kind string) *ngmodels.AlertRule {
	rule := baseRule(decoyUID, editableFolder)
	if kind == "recording" {
		rule.Record = &ngmodels.Record{Metric: "decoy", From: "A", TargetDatasourceUID: "prometheus"}
	}
	return rule
}

func baseRule(uid, folderUID string) *ngmodels.AlertRule {
	return &ngmodels.AlertRule{
		OrgID:           orgID,
		UID:             uid,
		GUID:            "guid-" + uid,
		Title:           uid,
		NamespaceUID:    folderUID,
		RuleGroup:       "group",
		IntervalSeconds: 60,
		NoDataState:     ngmodels.NoData,
		ExecErrState:    ngmodels.ErrorErrState,
		K8sStatus:       []byte(originalStatus),
	}
}

func viewerEverywhereEditorOnOneFolder() map[string][]string {
	editable := folder.ScopeFoldersProvider.GetResourceScopeUID(editableFolder)
	return map[string][]string{
		accesscontrol.ActionAlertingRuleRead:   {folder.ScopeFoldersAll},
		folder.ActionFoldersRead:               {folder.ScopeFoldersAll},
		accesscontrol.ActionAlertingRuleUpdate: {editable},
		accesscontrol.ActionAlertingRuleCreate: {editable},
		accesscontrol.ActionAlertingRuleDelete: {editable},
		folder.ActionFoldersWrite:              {editable},
	}
}

func editorOnVictimFolder() map[string][]string {
	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(restrictedFolder)
	return map[string][]string{
		accesscontrol.ActionAlertingRuleRead:   {scope},
		folder.ActionFoldersRead:               {scope},
		accesscontrol.ActionAlertingRuleUpdate: {scope},
		folder.ActionFoldersWrite:              {scope},
	}
}

func editorEverywhere() map[string][]string {
	return map[string][]string{
		accesscontrol.ActionAlertingRuleRead:   {folder.ScopeFoldersAll},
		folder.ActionFoldersRead:               {folder.ScopeFoldersAll},
		accesscontrol.ActionAlertingRuleUpdate: {folder.ScopeFoldersAll},
		folder.ActionFoldersWrite:              {folder.ScopeFoldersAll},
	}
}

func readerEverywhere() map[string][]string {
	return map[string][]string{
		accesscontrol.ActionAlertingRuleRead: {folder.ScopeFoldersAll},
		folder.ActionFoldersRead:             {folder.ScopeFoldersAll},
	}
}

func (h *harness) attrs(verb string) authorizer.AttributesRecord {
	return authorizer.AttributesRecord{
		User:            &identity.StaticRequester{Type: types.TypeUser, UserID: 7, OrgID: orgID},
		Verb:            verb,
		APIGroup:        h.kind.group,
		APIVersion:      h.kind.version,
		Resource:        h.kind.resource,
		Subresource:     "status",
		Name:            victimUID,
		Namespace:       h.ns,
		ResourceRequest: true,
		Path:            "/apis/" + h.kind.group + "/" + h.kind.version + "/namespaces/" + h.ns + "/" + h.kind.resource + "/" + victimUID + "/status",
	}
}

func (h *harness) authorize(t *testing.T, verb string) authorizer.Decision {
	t.Helper()
	var decision authorizer.Decision
	var err error
	if h.kind.name == "recording" {
		decision, _, err = recordingrule.Authorize(h.ctx, h.ac, h.attrs(verb))
	} else {
		decision, _, err = alertrule.Authorize(h.ctx, h.ac, h.attrs(verb))
	}
	require.NoError(t, err)
	return decision
}

func (h *harness) update(t *testing.T, spoofedFolder string) (runtime.Object, error) {
	t.Helper()
	updater := h.storage.(k8srest.Updater)
	obj, _, err := updater.Update(
		h.ctx,
		victimUID,
		k8srest.DefaultUpdatedObjectInfo(h.kind.object(h.ns, spoofedFolder)),
		nil,
		nil,
		false,
		&metav1.UpdateOptions{},
	)
	return obj, err
}

func (h *harness) savedStatus(uid string) []byte {
	for _, rule := range h.rows.Rules[orgID] {
		if rule.UID == uid {
			return append([]byte(nil), rule.K8sStatus...)
		}
	}
	return nil
}

func (h *harness) saveCount() int {
	n := 0
	for _, op := range h.rows.RecordedOps {
		q, ok := op.(fakes.GenericRecordedQuery)
		if ok && q.Name == "SaveAlertRuleStatus" {
			n++
		}
	}
	return n
}

func (h *harness) searchFields(t *testing.T, fields []string) map[string]map[string]any {
	t.Helper()
	body := map[string]any{
		"apiVersion": searchv0.APIVERSION,
		"kind":       searchv0.KindSearchQuery,
		"fields":     fields,
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	req := &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: h.ns},
		Body:               io.NopCloser(strings.NewReader(string(raw))),
	}
	if h.kind.name == "recording" {
		err = h.search.SearchRecordingRules(h.ctx, rec, req)
	} else {
		err = h.search.SearchAlertRules(h.ctx, rec, req)
	}
	require.NoError(t, err)
	var out searchv0.SearchResults
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	got := map[string]map[string]any{}
	for _, item := range out.Items {
		if item.Fields == nil {
			got[item.Resource.Name] = map[string]any{}
			continue
		}
		got[item.Resource.Name] = item.Fields.Object
	}
	return got
}

func (h *harness) gotStatus(t *testing.T) (health, state, lastError string) {
	t.Helper()
	getter := h.storage.(k8srest.Getter)
	obj, err := getter.Get(h.ctx, victimUID, &metav1.GetOptions{})
	require.NoError(t, err)
	return h.kind.statusOf(obj)
}

func TestStatusUpdateRejectsWriteOutsideGrantedFolder(t *testing.T) {
	for _, kind := range []ruleKind{alertKind(), recordingKind()} {
		t.Run(kind.name, func(t *testing.T) {
			for _, verb := range []string{"update", "patch"} {
				t.Run(verb, func(t *testing.T) {
					// The API authorizer sees alert.rules:write with an empty scope list.
					// A grant on any one folder therefore admits PUT and PATCH of /status
					// for every rule. The storage write is what must refuse.
					h := newHarness(t, kind, viewerEverywhereEditorOnOneFolder(), true)
					require.Equal(t, authorizer.DecisionAllow, h.authorize(t, verb))

					_, err := h.update(t, editableFolder)
					require.Error(t, err)
					require.False(t, apierrors.IsNotFound(err))
					require.Equal(t, 0, h.saveCount())
					require.Equal(t, 0, h.unified.writes)
					require.JSONEq(t, originalStatus, string(h.savedStatus(victimUID)))
					require.JSONEq(t, originalStatus, string(h.savedStatus(decoyUID)))

					health, state, lastError := h.gotStatus(t)
					require.Equal(t, "OK", health)
					require.Empty(t, state)
					require.Empty(t, lastError)

					fields := []string{"health", "lastError"}
					if kind.name == "alert" {
						fields = append(fields, "state")
					}
					found := h.searchFields(t, fields)
					require.Equal(t, "OK", found[victimUID]["health"])
					require.NotEqual(t, forgedLastError, found[victimUID]["lastError"])
					require.NotEqual(t, "Firing", found[victimUID]["state"])
					require.Equal(t, "OK", found[decoyUID]["health"])
				})
			}
		})
	}
}

func TestStatusUpdateRejectsCallerWithNoRuleWrite(t *testing.T) {
	for _, kind := range []ruleKind{alertKind(), recordingKind()} {
		t.Run(kind.name, func(t *testing.T) {
			h := newHarness(t, kind, readerEverywhere(), true)
			require.Equal(t, authorizer.DecisionDeny, h.authorize(t, "update"))

			_, err := h.update(t, editableFolder)
			require.Error(t, err)
			require.Equal(t, 0, h.saveCount())
			require.Equal(t, 0, h.unified.writes)
			require.JSONEq(t, originalStatus, string(h.savedStatus(victimUID)))
			require.JSONEq(t, originalStatus, string(h.savedStatus(decoyUID)))
		})
	}
}

func TestStatusUpdateAllowsWriteOnRulesFolder(t *testing.T) {
	for _, kind := range []ruleKind{alertKind(), recordingKind()} {
		for _, tc := range []struct {
			name        string
			permissions map[string][]string
		}{
			{name: "editor on the rule folder", permissions: editorOnVictimFolder()},
			{name: "editor on every folder", permissions: editorEverywhere()},
		} {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				h := newHarness(t, kind, tc.permissions, false)
				require.Equal(t, authorizer.DecisionAllow, h.authorize(t, "update"))
				require.Equal(t, authorizer.DecisionAllow, h.authorize(t, "patch"))

				obj, err := h.update(t, "")
				require.NoError(t, err)
				health, state, lastError := h.kind.statusOf(obj)
				require.Equal(t, "Error", health)
				require.Equal(t, forgedLastError, lastError)
				if kind.name == "alert" {
					require.Equal(t, "Firing", state)
				}
				require.Equal(t, 1, h.saveCount())
				require.Equal(t, 0, h.unified.writes)
				require.JSONEq(t, originalStatus, string(h.savedStatus(decoyUID)))

				stored := map[string]any{}
				require.NoError(t, json.Unmarshal(h.savedStatus(victimUID), &stored))
				require.Equal(t, "Error", stored["health"])
				require.Equal(t, forgedLastError, stored["lastError"])

				gotHealth, _, gotLast := h.gotStatus(t)
				require.Equal(t, "Error", gotHealth)
				require.Equal(t, forgedLastError, gotLast)

				fields := []string{"health", "lastError"}
				if kind.name == "alert" {
					fields = append(fields, "state")
				}
				found := h.searchFields(t, fields)
				require.Equal(t, "Error", found[victimUID]["health"])
				require.Equal(t, forgedLastError, found[victimUID]["lastError"])
				if decoy, ok := found[decoyUID]; ok {
					require.Equal(t, "OK", decoy["health"])
				}
			})
		}
	}
}

package search

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/generic/registry"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/storage"

	claims "github.com/grafana/authlib/types"
	appsdkapiserver "github.com/grafana/grafana-app-sdk/k8s/apiserver"
	model "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/alertrule"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/recordingrule"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

const (
	statusOrgID         int64 = 1
	statusNamespace           = "default"
	editableFolderUID         = "folder-editable"
	restrictedFolderUID       = "folder-restricted"
	victimRuleUID             = "victim-rule"
	decoyRuleName             = "decoy-rule"
	forgedLastError           = "forged-by-folder-editor"
)

// TestRecordingAndAlertRuleStatusFolderScope is the spec for status subresource
// authorization. A user who can write alert rules in one folder, and can read
// rules in another, must not be able to change the stored health or last error
// of a rule in the folder they cannot write. The folder that authorizes the
// write is the folder of the row overwritten, as returned by the read of that
// rule immediately before the status is saved.
func TestRecordingAndAlertRuleStatusFolderScope(t *testing.T) {
	for _, kind := range []statusKind{recordingStatusKind(), alertingStatusKind()} {
		t.Run(kind.name, func(t *testing.T) {
			for _, method := range []string{http.MethodPut, http.MethodPatch} {
				t.Run(method, func(t *testing.T) {
					t.Run("write in another folder does not change status", func(t *testing.T) {
						runStatusCase(t, kind, method, statusCase{
							writeFolders:   []string{editableFolderUID},
							storedFolder:   restrictedFolderUID,
							readFolders:    repeatFolder(restrictedFolderUID),
							bodyFolder:     editableFolderUID,
							wantStored:     false,
							wantAuthorizer: authorizer.DecisionAllow,
						})
					})
					t.Run("an earlier folder lookup does not authorize the written row", func(t *testing.T) {
						// The first read reports the folder the caller can write.
						// Every later read, including the one immediately before a
						// correct save, reports the folder the row is actually in.
						runStatusCase(t, kind, method, statusCase{
							writeFolders:   []string{editableFolderUID},
							storedFolder:   restrictedFolderUID,
							readFolders:    []string{editableFolderUID, restrictedFolderUID},
							bodyFolder:     editableFolderUID,
							wantStored:     false,
							wantAuthorizer: authorizer.DecisionAllow,
						})
					})
					t.Run("write on the rule folder is stored", func(t *testing.T) {
						runStatusCase(t, kind, method, statusCase{
							writeFolders:   []string{editableFolderUID},
							storedFolder:   editableFolderUID,
							readFolders:    repeatFolder(editableFolderUID),
							bodyFolder:     restrictedFolderUID,
							wantStored:     true,
							wantAuthorizer: authorizer.DecisionAllow,
						})
					})
					t.Run("a stale denial does not block a write of the real folder", func(t *testing.T) {
						// The first read reports a folder the caller cannot write.
						// The row, and every read after the first, is in the folder
						// they can write. Authorizing the earlier read would refuse
						// a write that must succeed.
						runStatusCase(t, kind, method, statusCase{
							writeFolders:   []string{editableFolderUID},
							storedFolder:   editableFolderUID,
							readFolders:    []string{restrictedFolderUID, editableFolderUID},
							bodyFolder:     restrictedFolderUID,
							wantStored:     true,
							wantAuthorizer: authorizer.DecisionAllow,
						})
					})
					t.Run("wildcard write covers the rule folder", func(t *testing.T) {
						runStatusCase(t, kind, method, statusCase{
							writeAllFolders: true,
							storedFolder:    restrictedFolderUID,
							readFolders:     repeatFolder(restrictedFolderUID),
							bodyFolder:      editableFolderUID,
							wantStored:      true,
							wantAuthorizer:  authorizer.DecisionAllow,
						})
					})
					t.Run("viewer without write never reaches storage", func(t *testing.T) {
						runStatusCase(t, kind, method, statusCase{
							storedFolder:   restrictedFolderUID,
							readFolders:    repeatFolder(restrictedFolderUID),
							bodyFolder:     editableFolderUID,
							wantStored:     false,
							wantAuthorizer: authorizer.DecisionDeny,
						})
					})
				})
			}
		})
	}
}

type statusCase struct {
	writeFolders    []string
	writeAllFolders bool
	storedFolder    string
	readFolders     []string
	bodyFolder      string
	wantStored      bool
	wantAuthorizer  authorizer.Decision
}

type statusKind struct {
	name      string
	recording bool
	resource  string
	gv        string
	group     string
	version   string
	original  string
	forged    string
	storage   func(svc provisioning.AlertRuleService, writer interface {
		SaveAlertRuleStatus(context.Context, int64, string, []byte) error
	}) rest.Storage
	body   func(folderUID string) runtime.Object
	health func(obj runtime.Object) (string, string)
}

func recordingStatusKind() statusKind {
	gvr := recordingrule.ResourceInfo.GroupVersionResource()
	return statusKind{
		name:      "recordingrules",
		recording: true,
		resource:  gvr.Resource,
		gv:        gvr.GroupVersion().String(),
		group:     gvr.Group,
		version:   gvr.Version,
		original:  "Recording",
		forged:    string(model.RecordingRuleRecordingRuleHealthError),
		storage: func(svc provisioning.AlertRuleService, writer interface {
			SaveAlertRuleStatus(context.Context, int64, string, []byte) error
		}) rest.Storage {
			return recordingrule.NewStatusStorage(svc, request.GetNamespaceMapper(&setting.Cfg{}), writer, notFoundUnifiedStatus())
		},
		body: func(folderUID string) runtime.Object {
			health := model.RecordingRuleRecordingRuleHealthError
			last := forgedLastError
			return &model.RecordingRule{
				ObjectMeta: metav1.ObjectMeta{
					Name:      decoyRuleName,
					Namespace: statusNamespace,
					Annotations: map[string]string{
						model.FolderAnnotationKey: folderUID,
					},
					Labels: map[string]string{
						model.FolderLabelKey: folderUID,
					},
				},
				Status: model.RecordingRuleStatus{Health: &health, LastError: &last},
			}
		},
		health: func(obj runtime.Object) (string, string) {
			rule := obj.(*model.RecordingRule)
			return healthString(rule.Status.Health), stringValue(rule.Status.LastError)
		},
	}
}

func alertingStatusKind() statusKind {
	gvr := alertrule.ResourceInfo.GroupVersionResource()
	return statusKind{
		name:      "alertrules",
		recording: false,
		resource:  gvr.Resource,
		gv:        gvr.GroupVersion().String(),
		group:     gvr.Group,
		version:   gvr.Version,
		original:  string(model.AlertRuleAlertRuleHealthOK),
		forged:    string(model.AlertRuleAlertRuleHealthError),
		storage: func(svc provisioning.AlertRuleService, writer interface {
			SaveAlertRuleStatus(context.Context, int64, string, []byte) error
		}) rest.Storage {
			return alertrule.NewStatusStorage(svc, request.GetNamespaceMapper(&setting.Cfg{}), writer, notFoundUnifiedStatus())
		},
		body: func(folderUID string) runtime.Object {
			health := model.AlertRuleAlertRuleHealthError
			last := forgedLastError
			return &model.AlertRule{
				ObjectMeta: metav1.ObjectMeta{
					Name:      decoyRuleName,
					Namespace: statusNamespace,
					Annotations: map[string]string{
						model.FolderAnnotationKey: folderUID,
					},
					Labels: map[string]string{
						model.FolderLabelKey: folderUID,
					},
				},
				Status: model.AlertRuleStatus{Health: &health, LastError: &last},
			}
		},
		health: func(obj runtime.Object) (string, string) {
			rule := obj.(*model.AlertRule)
			return healthString(rule.Status.Health), stringValue(rule.Status.LastError)
		},
	}
}

func runStatusCase(t *testing.T, kind statusKind, method string, tc statusCase) {
	t.Helper()

	ac := acimpl.ProvideAccessControlTest()
	user := statusUser(tc.writeFolders, tc.writeAllFolders)
	ctx := statusContext(user)
	row := newStatusRow(t, kind.recording, tc.storedFolder, kind.original, tc.readFolders)
	svc := newStatusRuleService(t, ac, row)
	storage := kind.storage(*svc, row)
	authz := statusAuthorizer(t, ac)

	before := searchStatus(t, ctx, svc, kind)
	attrs := statusAttributes(t, method, kind, victimRuleUID)
	require.Equal(t, "status", attrs.GetSubresource())
	require.Equal(t, victimRuleUID, attrs.GetName())
	require.Contains(t, []string{"update", "patch"}, attrs.GetVerb())

	decision, reason, err := authz.Authorize(ctx, attrs)
	require.NoError(t, err)
	require.Equal(t, tc.wantAuthorizer, decision, "authorizer reason: %s", reason)
	if decision != authorizer.DecisionAllow {
		require.Empty(t, row.saves())
		require.Equal(t, before, searchStatus(t, ctx, svc, kind))
		return
	}

	updated, _, err := storage.(rest.Updater).Update(
		ctx,
		victimRuleUID,
		rest.DefaultUpdatedObjectInfo(kind.body(tc.bodyFolder)),
		nil,
		nil,
		false,
		&metav1.UpdateOptions{},
	)
	saves := row.saves()
	if !tc.wantStored {
		require.Error(t, err)
		require.Empty(t, saves, "status was written before the request was refused")
		require.JSONEq(t, row.originalStatus, string(row.storedStatus()))
		require.Equal(t, before, searchStatus(t, ctx, svc, kind))
		got, getErr := storage.(rest.Getter).Get(ctx, victimRuleUID, &metav1.GetOptions{})
		require.NoError(t, getErr)
		health, last := kind.health(got)
		require.Equal(t, kind.original, health)
		require.Empty(t, last)
		return
	}

	require.NoError(t, err)
	require.Len(t, saves, 1)
	require.Equal(t, victimRuleUID, saves[0].uid)
	require.Equal(t, statusOrgID, saves[0].orgID)
	require.Equal(t, tc.storedFolder, saves[0].folder, "status write was not authorized against the folder read immediately before it was saved")
	canWrite, evalErr := ac.Evaluate(ctx, user, accesscontrol.EvalPermission(
		accesscontrol.ActionAlertingRuleUpdate,
		folder.ScopeFoldersProvider.GetResourceScopeUID(saves[0].folder),
	))
	require.NoError(t, evalErr)
	require.True(t, canWrite, "saved status for a folder the caller cannot write")

	var stored map[string]any
	require.NoError(t, json.Unmarshal(saves[0].data, &stored))
	require.Equal(t, kind.forged, stored["health"])
	require.Equal(t, forgedLastError, stored["lastError"])
	require.JSONEq(t, string(saves[0].data), string(row.storedStatus()))

	health, last := kind.health(updated)
	require.Equal(t, kind.forged, health)
	require.Equal(t, forgedLastError, last)
	after := searchStatus(t, ctx, svc, kind)
	require.NotEqual(t, before, after)
	require.Equal(t, kind.forged, after.health)
	require.Equal(t, forgedLastError, after.lastError)
}

func statusAuthorizer(t *testing.T, ac accesscontrol.AccessControl) authorizer.Authorizer {
	t.Helper()
	ga := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	gv := recordingrule.ResourceInfo.GroupVersionResource().GroupVersion()
	ga.Register(gv, authorizer.AuthorizerFunc(func(ctx context.Context, attr authorizer.Attributes) (authorizer.Decision, string, error) {
		switch attr.GetResource() {
		case recordingrule.ResourceInfo.GroupResource().Resource:
			return recordingrule.Authorize(ctx, ac, attr)
		case alertrule.ResourceInfo.GroupResource().Resource:
			return alertrule.Authorize(ctx, ac, attr)
		default:
			return authorizer.DecisionNoOpinion, "", nil
		}
	}))
	return ga
}

func statusAttributes(t *testing.T, method string, kind statusKind, name string) authorizer.Attributes {
	t.Helper()
	path := fmt.Sprintf("/apis/%s/%s/namespaces/%s/%s/%s/status", kind.group, kind.version, statusNamespace, kind.resource, name)
	info, err := (&genericapirequest.RequestInfoFactory{
		APIPrefixes:          sets.NewString("apis"),
		GrouplessAPIPrefixes: sets.NewString(),
	}).NewRequestInfo(mustRequest(t, method, path))
	require.NoError(t, err)
	return authorizer.AttributesRecord{
		User:            &user.DefaultInfo{Name: "viewer", Groups: []string{"authenticated"}},
		Verb:            info.Verb,
		Namespace:       info.Namespace,
		APIGroup:        info.APIGroup,
		APIVersion:      info.APIVersion,
		Resource:        info.Resource,
		Subresource:     info.Subresource,
		Name:            info.Name,
		ResourceRequest: info.IsResourceRequest,
		Path:            path,
	}
}

func mustRequest(t *testing.T, method, path string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, path, nil)
	require.NoError(t, err)
	return req
}

func statusContext(user identity.Requester) context.Context {
	ctx := genericapirequest.WithNamespace(context.Background(), statusNamespace)
	return identity.WithRequester(ctx, user)
}

func statusUser(writeFolders []string, writeAll bool) *identity.StaticRequester {
	perms := map[string][]string{
		// fixed:alerting.rules:reader, granted to the organization Viewer role.
		accesscontrol.ActionAlertingRuleRead: {folder.ScopeFoldersAll},
	}
	for _, uid := range []string{editableFolderUID, restrictedFolderUID} {
		scope := folder.ScopeFoldersProvider.GetResourceScopeUID(uid)
		// Default managed View permission on a folder.
		perms[folder.ActionFoldersRead] = append(perms[folder.ActionFoldersRead], scope)
		perms[accesscontrol.ActionAlertingRuleRead] = append(perms[accesscontrol.ActionAlertingRuleRead], scope)
	}
	if writeAll {
		perms[accesscontrol.ActionAlertingRuleUpdate] = []string{folder.ScopeFoldersAll}
		perms[folder.ActionFoldersRead] = append(perms[folder.ActionFoldersRead], folder.ScopeFoldersAll)
	}
	for _, uid := range writeFolders {
		scope := folder.ScopeFoldersProvider.GetResourceScopeUID(uid)
		// Folder Edit permission, scoped to that folder only.
		for _, action := range []string{
			accesscontrol.ActionAlertingRuleCreate,
			accesscontrol.ActionAlertingRuleUpdate,
			accesscontrol.ActionAlertingRuleDelete,
			folder.ActionFoldersWrite,
			folder.ActionFoldersDelete,
		} {
			perms[action] = append(perms[action], scope)
		}
	}
	return &identity.StaticRequester{
		Type:        claims.TypeUser,
		UserID:      7,
		UserUID:     "viewer",
		OrgID:       statusOrgID,
		OrgRole:     identity.RoleViewer,
		Namespace:   statusNamespace,
		Permissions: map[int64]map[string][]string{statusOrgID: perms},
	}
}

func newStatusRuleService(t *testing.T, ac accesscontrol.AccessControl, row *statusRow) *provisioning.AlertRuleService {
	t.Helper()
	folders := foldertest.NewFakeService()
	folders.ExpectedFolders = []*folder.Folder{
		{UID: editableFolderUID, OrgID: statusOrgID, Title: "Editable"},
		{UID: restrictedFolderUID, OrgID: statusOrgID, Title: "Restricted"},
	}
	return provisioning.NewAlertRuleService(
		row,
		fakes.NewFakeProvisioningStore(),
		folders,
		nil,
		nil,
		60,
		10,
		100,
		log.NewNopLogger(),
		nil,
		ngaccesscontrol.NewRuleService(ac),
		nil,
	)
}

type searchedStatus struct {
	health    string
	lastError string
}

func searchStatus(t *testing.T, ctx context.Context, svc *provisioning.AlertRuleService, kind statusKind) searchedStatus {
	t.Helper()
	client := NewLegacyClient(*svc)
	resp, err := client.Search(withPerKindSearch(ctx), &resourcepb.ResourceSearchRequest{
		Options: &resourcepb.ListOptions{Key: &resourcepb.ResourceKey{
			Namespace: statusNamespace,
			Group:     kind.group,
			Resource:  kind.resource,
		}},
	})
	require.NoError(t, err)
	require.NotNil(t, resp.GetResults())
	require.Len(t, resp.GetResults().GetRows(), 1)
	return searchedStatus{
		health:    searchCell(t, resp, fieldHealth),
		lastError: searchCell(t, resp, fieldLastError),
	}
}

func searchCell(t *testing.T, resp *resourcepb.ResourceSearchResponse, field string) string {
	t.Helper()
	cols := resp.GetResults().GetColumns()
	row := resp.GetResults().GetRows()[0]
	for i, col := range cols {
		if col.GetName() == field {
			require.Less(t, i, len(row.GetCells()))
			return string(row.GetCells()[i])
		}
	}
	return ""
}

type statusSave struct {
	orgID  int64
	uid    string
	data   []byte
	folder string
}

// statusRow is the alert_rule row SaveAlertRuleStatus updates. Reads of the
// rule can report a different folder from the one stored on the row so a check
// against an earlier read is not a check of the row that is written.
type statusRow struct {
	mu             sync.Mutex
	rule           *ngmodels.AlertRule
	originalStatus string
	readFolders    []string
	gets           int
	lastReadFolder string
	saved          []statusSave
}

func newStatusRow(t *testing.T, recording bool, folderUID, health string, readFolders []string) *statusRow {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"health": health})
	require.NoError(t, err)
	rule := &ngmodels.AlertRule{
		OrgID:           statusOrgID,
		UID:             victimRuleUID,
		GUID:            "victim-guid",
		Title:           "victim",
		NamespaceUID:    folderUID,
		IntervalSeconds: 60,
		Updated:         time.Unix(1_700_000_000, 0).UTC(),
		Version:         1,
		K8sStatus:       raw,
		NoDataState:     ngmodels.NoData,
		ExecErrState:    ngmodels.ErrorErrState,
	}
	if recording {
		rule.Record = &ngmodels.Record{Metric: "victim_metric", From: "A", TargetDatasourceUID: "prometheus"}
	}
	return &statusRow{rule: rule, originalStatus: string(raw), readFolders: readFolders}
}

func (s *statusRow) saves() []statusSave {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]statusSave, len(s.saved))
	copy(out, s.saved)
	return out
}

func (s *statusRow) storedStatus() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.rule.K8sStatus...)
}

// SaveAlertRuleStatus applies the same column update as store.DBstore.SaveAlertRuleStatus:
// one statement sets alert_rule.k8s_status for the org and uid, with no folder check.
func (s *statusRow) SaveAlertRuleStatus(_ context.Context, orgID int64, ruleUID string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved = append(s.saved, statusSave{
		orgID:  orgID,
		uid:    ruleUID,
		data:   append([]byte(nil), data...),
		folder: s.lastReadFolder,
	})
	if orgID == s.rule.OrgID && ruleUID == s.rule.UID {
		s.rule.K8sStatus = append([]byte(nil), data...)
	}
	return nil
}

func (s *statusRow) GetAlertRuleByUID(_ context.Context, query *ngmodels.GetAlertRuleByUIDQuery) (*ngmodels.AlertRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if query.OrgID != s.rule.OrgID || query.UID != s.rule.UID {
		return nil, ngmodels.ErrAlertRuleNotFound
	}
	copy := s.rule.Copy()
	copy.K8sStatus = append([]byte(nil), s.rule.K8sStatus...)
	folderUID := s.rule.NamespaceUID
	if len(s.readFolders) > 0 {
		idx := s.gets
		if idx >= len(s.readFolders) {
			idx = len(s.readFolders) - 1
		}
		folderUID = s.readFolders[idx]
	}
	s.gets++
	s.lastReadFolder = folderUID
	copy.NamespaceUID = folderUID
	return copy, nil
}

func (s *statusRow) ListAlertRules(_ context.Context, query *ngmodels.ListAlertRulesQuery) (ngmodels.RulesGroup, error) {
	return s.list(query, ngmodels.RuleTypeFilterAll)
}

func (s *statusRow) ListAlertRulesPaginated(_ context.Context, query *ngmodels.ListAlertRulesExtendedQuery) (ngmodels.RulesGroup, string, error) {
	rules, err := s.list(&query.ListAlertRulesQuery, query.RuleType)
	return rules, "", err
}

func (s *statusRow) list(query *ngmodels.ListAlertRulesQuery, kind ngmodels.RuleTypeFilter) (ngmodels.RulesGroup, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if query.OrgID != s.rule.OrgID {
		return nil, nil
	}
	if len(query.RuleUIDs) > 0 && !contains(query.RuleUIDs, s.rule.UID) {
		return nil, nil
	}
	if len(query.NamespaceUIDs) > 0 && !contains(query.NamespaceUIDs, s.rule.NamespaceUID) {
		return nil, nil
	}
	switch kind {
	case ngmodels.RuleTypeFilterRecording:
		if s.rule.Type() != ngmodels.RuleTypeRecording {
			return nil, nil
		}
	case ngmodels.RuleTypeFilterAlerting:
		if s.rule.Type() != ngmodels.RuleTypeAlerting {
			return nil, nil
		}
	}
	copy := s.rule.Copy()
	copy.K8sStatus = append([]byte(nil), s.rule.K8sStatus...)
	return ngmodels.RulesGroup{copy}, nil
}

func (s *statusRow) GetRuleGroupInterval(context.Context, int64, string, string) (int64, error) {
	return 0, fmt.Errorf("unexpected GetRuleGroupInterval")
}

func (s *statusRow) InsertAlertRules(context.Context, *ngmodels.UserUID, []ngmodels.InsertRule) ([]ngmodels.AlertRuleKeyWithId, error) {
	return nil, fmt.Errorf("unexpected InsertAlertRules")
}

func (s *statusRow) UpdateAlertRules(context.Context, *ngmodels.UserUID, []ngmodels.UpdateRule) error {
	return fmt.Errorf("unexpected UpdateAlertRules")
}

func (s *statusRow) DeleteAlertRulesByUID(context.Context, int64, *ngmodels.UserUID, bool, ...string) error {
	return fmt.Errorf("unexpected DeleteAlertRulesByUID")
}

func (s *statusRow) GetAlertRulesGroupByRuleUID(context.Context, *ngmodels.GetAlertRulesGroupByRuleUIDQuery) ([]*ngmodels.AlertRule, error) {
	return nil, fmt.Errorf("unexpected GetAlertRulesGroupByRuleUID")
}

func (s *statusRow) GetAlertRuleVersions(context.Context, int64, string) ([]*ngmodels.AlertRuleVersion, error) {
	return nil, fmt.Errorf("unexpected GetAlertRuleVersions")
}

func (s *statusRow) ListDeletedRules(context.Context, int64) ([]*ngmodels.AlertRule, error) {
	return nil, fmt.Errorf("unexpected ListDeletedRules")
}

func repeatFolder(uid string) []string {
	return []string{uid, uid}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func stringValue(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func healthString[T ~string](v *T) string {
	if v == nil {
		return ""
	}
	return string(*v)
}

// notFoundUnifiedStatus makes the best-effort unified mirror take its NotFound path.
func notFoundUnifiedStatus() *appsdkapiserver.StatusREST {
	return &appsdkapiserver.StatusREST{Store: &registry.Store{
		NewFunc: func() runtime.Object { return &model.RecordingRule{} },
		KeyFunc: func(context.Context, string) (string, error) { return "status", nil },
		Storage: registry.DryRunnableStorage{Storage: notFoundStorage{}},
	}}
}

type notFoundStorage struct{}

func (notFoundStorage) Versioner() storage.Versioner { return nil }
func (notFoundStorage) Create(context.Context, string, runtime.Object, runtime.Object, uint64) error {
	return fmt.Errorf("unexpected create")
}
func (notFoundStorage) Delete(context.Context, string, runtime.Object, *storage.Preconditions, storage.ValidateObjectFunc, runtime.Object, storage.DeleteOptions) error {
	return fmt.Errorf("unexpected delete")
}
func (notFoundStorage) Watch(context.Context, string, storage.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("unexpected watch")
}
func (notFoundStorage) Get(_ context.Context, key string, _ storage.GetOptions, _ runtime.Object) error {
	return storage.NewKeyNotFoundError(key, 0)
}
func (notFoundStorage) GetList(context.Context, string, storage.ListOptions, runtime.Object) error {
	return storage.NewKeyNotFoundError("list", 0)
}
func (notFoundStorage) GuaranteedUpdate(context.Context, string, runtime.Object, bool, *storage.Preconditions, storage.UpdateFunc, runtime.Object) error {
	return fmt.Errorf("unexpected update")
}
func (notFoundStorage) Stats(context.Context) (storage.Stats, error) { return storage.Stats{}, nil }
func (notFoundStorage) ReadinessCheck() error                        { return nil }
func (notFoundStorage) RequestWatchProgress(context.Context) error   { return nil }
func (notFoundStorage) GetCurrentResourceVersion(context.Context) (uint64, error) {
	return 0, nil
}
func (notFoundStorage) EnableResourceSizeEstimation(storage.KeysFunc) error { return nil }
func (notFoundStorage) CompactRevision() int64                              { return 0 }

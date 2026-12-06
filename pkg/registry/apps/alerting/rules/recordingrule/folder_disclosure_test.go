package recordingrule

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	hiddenFolderUID  = "secretfolder9f3c"
	allowedFolderUID = "visiblefolder1a2b"
	hiddenRuleUID    = "secretruleuid"
	allowedRuleUID   = "visibleruleuid"
	missingRuleUID   = "missingruleuid"
)

func limitedFolderReader() *user.SignedInUser {
	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(allowedFolderUID)
	return &user.SignedInUser{
		OrgID:   1,
		UserUID: "folder-reader",
		Permissions: map[int64]map[string][]string{
			1: {
				ac.ActionAlertingRuleRead: {scope},
				folder.ActionFoldersRead:  {scope},
			},
		},
	}
}

func disclosureStorage(t *testing.T) (*legacyStorage, *ngmodels.AlertRule, *ngmodels.AlertRule) {
	t.Helper()
	ruleStore := fakes.NewRuleStore(t)
	gen := ngmodels.RuleGen.With(
		ngmodels.RuleGen.WithOrgID(1),
		ngmodels.RuleGen.WithRecordFrom("A"),
		ngmodels.RuleGen.WithMetric("recorded_metric"),
	)
	hidden := gen.With(gen.WithNamespaceUID(hiddenFolderUID), gen.WithUID(hiddenRuleUID)).GenerateRef()
	allowed := gen.With(gen.WithNamespaceUID(allowedFolderUID), gen.WithUID(allowedRuleUID)).GenerateRef()
	ruleStore.PutRule(context.Background(), hidden, allowed)

	svc := provisioning.NewAlertRuleService(
		ruleStore,
		fakes.NewFakeProvisioningStore(),
		nil,
		nil,
		nil,
		60,
		10,
		100,
		log.NewNopLogger(),
		nil,
		ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
		provisioning.NoopRuleMutationValidator{},
	)
	return &legacyStorage{service: *svc, namespacer: request.GetNamespaceMapper(&setting.Cfg{})}, hidden, allowed
}

func readerContext(user *user.SignedInUser) context.Context {
	ctx := genericapirequest.WithNamespace(context.Background(), "default")
	return identity.WithRequester(ctx, user)
}

func getAttributes(name string) authorizer.AttributesRecord {
	gr := ResourceInfo.GroupResource()
	return authorizer.AttributesRecord{
		Verb:            "get",
		APIGroup:        gr.Group,
		Resource:        gr.Resource,
		Name:            name,
		Namespace:       "default",
		ResourceRequest: true,
	}
}

func listAttributes() authorizer.AttributesRecord {
	attrs := getAttributes("")
	attrs.Verb = "list"
	return attrs
}

func visibleGetStatus(t *testing.T, ctx context.Context, access ac.AccessControl, storage *legacyStorage, name string) metav1.Status {
	t.Helper()
	attrs := getAttributes(name)
	decision, reason, err := Authorize(ctx, access, attrs)
	require.NoError(t, err)
	if decision != authorizer.DecisionAllow {
		return *responsewriters.ErrorToAPIStatus(responsewriters.ForbiddenStatusError(attrs, reason))
	}
	_, getErr := storage.Get(ctx, name, &metav1.GetOptions{})
	require.Error(t, getErr)
	return *responsewriters.ErrorToAPIStatus(getErr)
}

func visibleHistoryStatus(t *testing.T, ctx context.Context, access ac.AccessControl, storage *legacyStorage, name string) metav1.Status {
	t.Helper()
	attrs := listAttributes()
	decision, reason, err := Authorize(ctx, access, attrs)
	require.NoError(t, err)
	if decision != authorizer.DecisionAllow {
		return *responsewriters.ErrorToAPIStatus(responsewriters.ForbiddenStatusError(attrs, reason))
	}
	selector, err := labels.Parse(utils.LabelKeyGetHistory + "=true")
	require.NoError(t, err)
	fieldSelector, err := fields.ParseSelector("metadata.name=" + name)
	require.NoError(t, err)
	_, listErr := storage.List(ctx, &internalversion.ListOptions{
		LabelSelector: selector,
		FieldSelector: fieldSelector,
	})
	require.Error(t, listErr)
	return *responsewriters.ErrorToAPIStatus(listErr)
}

func requireNoFolderDisclosure(t *testing.T, got metav1.Status) {
	t.Helper()
	require.Equal(t, int32(http.StatusNotFound), got.Code)
	encoded, err := json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), hiddenFolderUID)
	require.NotContains(t, got.Message, hiddenFolderUID)
}

func TestFolderDisclosureRecordingRule(t *testing.T) {
	storage, hidden, allowed := disclosureStorage(t)
	reader := limitedFolderReader()
	ctx := readerContext(reader)
	access := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())

	t.Run("get returns the rule the caller can read", func(t *testing.T) {
		attrs := getAttributes(allowed.UID)
		decision, _, err := Authorize(ctx, access, attrs)
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionAllow, decision)
		obj, err := storage.Get(ctx, allowed.UID, &metav1.GetOptions{})
		require.NoError(t, err)
		require.NotNil(t, obj)
	})

	t.Run("get of a rule in another folder matches not found", func(t *testing.T) {
		missing := visibleGetStatus(t, ctx, access, storage, missingRuleUID)
		require.Equal(t, int32(http.StatusNotFound), missing.Code)

		got := visibleGetStatus(t, ctx, access, storage, hidden.UID)
		require.Equal(t, missing.Code, got.Code)
		requireNoFolderDisclosure(t, got)
	})

	t.Run("history list returns versions the caller can read", func(t *testing.T) {
		attrs := listAttributes()
		decision, _, err := Authorize(ctx, access, attrs)
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionAllow, decision)

		selector, err := labels.Parse(utils.LabelKeyGetHistory + "=true")
		require.NoError(t, err)
		fieldSelector, err := fields.ParseSelector("metadata.name=" + allowed.UID)
		require.NoError(t, err)
		obj, err := storage.List(ctx, &internalversion.ListOptions{
			LabelSelector: selector,
			FieldSelector: fieldSelector,
		})
		require.NoError(t, err)
		require.NotNil(t, obj)
	})

	t.Run("history list of a rule in another folder matches not found", func(t *testing.T) {
		missing := visibleHistoryStatus(t, ctx, access, storage, missingRuleUID)
		require.Equal(t, int32(http.StatusNotFound), missing.Code)

		got := visibleHistoryStatus(t, ctx, access, storage, hidden.UID)
		require.Equal(t, missing.Code, got.Code)
		requireNoFolderDisclosure(t, got)
	})
}

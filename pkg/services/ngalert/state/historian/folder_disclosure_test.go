package historian

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
)

const (
	lokiHiddenFolder  = "secretfolder9f3c"
	lokiAllowedFolder = "visiblefolder1a2b"
	lokiHiddenRule    = "secretruleuid"
	lokiMissingRule   = "missingruleuid"
)

func TestFolderDisclosureLokiHistoryQuery(t *testing.T) {
	orgID := int64(1)
	store := fakes.NewRuleStore(t)
	gen := models.RuleGen.With(models.RuleGen.WithOrgID(orgID))
	hidden := gen.With(gen.WithNamespaceUID(lokiHiddenFolder), gen.WithUID(lokiHiddenRule)).GenerateRef()
	store.PutRule(context.Background(), hidden)

	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(lokiAllowedFolder)
	reader := &user.SignedInUser{
		OrgID: orgID,
		Permissions: map[int64]map[string][]string{
			orgID: {
				"alert.rules:read":       {scope},
				folder.ActionFoldersRead: {scope},
			},
		},
	}

	// client stays unset: folder authorization returns before any remote query.
	backend := &RemoteLokiBackend{
		log:       log.NewNopLogger(),
		ac:        ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
		ruleStore: store,
	}

	query := func(ruleUID string) (int, []byte) {
		t.Helper()
		_, err := backend.Query(context.Background(), models.HistoryQuery{
			RuleUID:      ruleUID,
			OrgID:        orgID,
			SignedInUser: reader,
			From:         time.Unix(0, 0),
			To:           time.Unix(60, 0),
		})
		require.Error(t, err)
		// HistorySrv.RouteQueryStateHistory forwards this error unchanged.
		resp := response.ErrOrFallback(http.StatusInternalServerError, err.Error(), err)
		return resp.Status(), resp.Body()
	}

	missingStatus, missingBody := query(lokiMissingRule)
	gotStatus, gotBody := query(lokiHiddenRule)
	require.Equal(t, missingStatus, gotStatus)
	require.Equal(t, string(missingBody), string(gotBody))
	require.NotContains(t, string(gotBody), lokiHiddenFolder)
}

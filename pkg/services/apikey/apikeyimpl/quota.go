package apikeyimpl

import (
	"context"
	"fmt"
	"reflect"
	"sync"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/storage/unified/sql/sqltemplate"
)

// quotaServices maps a database to the quota service the api key service was
// created with, so writers of the api_key table outside this package enforce
// the same limits as AddAPIKey.
var quotaServices sync.Map // db.DB -> quota.Service

func registerQuotaService(sql legacysql.LegacyDatabaseProvider, quotaService quota.Service) {
	if sql == nil || quotaService == nil {
		return
	}
	dbHelper, err := sql(context.Background())
	if err != nil || dbHelper == nil || dbHelper.DB == nil {
		return
	}
	if !reflect.TypeOf(dbHelper.DB).Comparable() {
		return
	}
	quotaServices.Store(dbHelper.DB, quotaService)
}

// EnforceQuota checks the api_key quota for orgID before a row is inserted into
// the api_key table. ctx must carry the transaction that performs the insert
// (see db.DB.InTransaction) and nothing may be written to api_key before the
// call, so that concurrent inserts are serialized behind the check.
func EnforceQuota(ctx context.Context, dbHelper *legacysql.LegacyDatabaseHelper, orgID int64) error {
	if dbHelper == nil || dbHelper.DB == nil || !reflect.TypeOf(dbHelper.DB).Comparable() {
		return nil
	}
	quotaService, ok := quotaServices.Load(dbHelper.DB)
	if !ok {
		return nil
	}
	return enforceQuota(ctx, dbHelper, quotaService.(quota.Service), orgID)
}

type lockOrgAPIKeysQuery struct {
	sqltemplate.SQLTemplate
	OrgTable string
	OrgID    int64
}

func (q lockOrgAPIKeysQuery) Validate() error { return nil }

func enforceQuota(ctx context.Context, dbHelper *legacysql.LegacyDatabaseHelper, quotaService quota.Service, orgID int64) error {
	if quotaService == nil {
		return nil
	}

	// The usage count must not be read until this transaction holds a lock that
	// every other api_key insert for the org also takes, otherwise concurrent
	// inserts can all observe the same free slot.
	query := lockOrgAPIKeysQuery{
		SQLTemplate: sqltemplate.New(dbHelper.DialectForDriver()),
		OrgTable:    dbHelper.Table("org"),
		OrgID:       orgID,
	}
	rawSQL, err := sqltemplate.Execute(lockOrgAPIKeysTemplate, query)
	if err != nil {
		return fmt.Errorf("execute template %q: %w", lockOrgAPIKeysTemplate.Name(), err)
	}
	if err := dbHelper.DB.WithDbSession(ctx, func(sess *db.Session) error {
		_, err := sess.Exec(append([]any{rawSQL}, query.GetArgs()...)...)
		return err
	}); err != nil {
		return err
	}

	reached, err := quotaService.CheckQuotaReached(ctx, apikey.QuotaTargetSrv, &quota.ScopeParameters{OrgID: orgID})
	if err != nil {
		return err
	}
	if reached {
		return apikey.ErrQuotaReached.Errorf("api_key quota reached for organization %d", orgID)
	}
	return nil
}

package migrations

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/xorm"

	_ "github.com/grafana/grafana/pkg/util/sqlite"
)

// folderPayload is a folder annotation value that closes the SQL string literal
// the key-path migrations build and appends an expression. The resource server
// stores this annotation as the history folder column. A fixed migration keeps
// the characters as data: the probe row is unchanged and the saved key_path
// still contains the payload text.
const folderPayload = "x' || (SELECT marker FROM sqli_probe) || '"

func TestResourceHistoryKeyPathBackfill_FolderValueIsData(t *testing.T) {
	engine := openFolderSQLiDB(t)
	require.NoError(t, insertHistoryFolderRow(engine, historyFolderRow{
		GUID: "guid-backfill", Group: "dashboard.grafana.app", Resource: "dashboards",
		Namespace: "default", Name: "dash-a", RV: 10, Action: 1, Folder: folderPayload,
	}))

	require.NoError(t, runMigration(t, engine, &ResourceHistoryKeyPathBackfillMigration{}))

	assertFolderStoredAsData(t, engine, "guid-backfill")
}

func TestSmallRVFixMigration_FolderValueIsData(t *testing.T) {
	engine := openFolderSQLiDB(t)
	require.NoError(t, insertHistoryFolderRow(engine, historyFolderRow{
		GUID: "guid-small-rv", Group: "dashboard.grafana.app", Resource: "dashboards",
		Namespace: "default", Name: "dash-b", RV: 1, Action: 1, Folder: folderPayload,
	}))

	require.NoError(t, runMigration(t, engine, &SmallRVFixMigration{}))

	assertFolderStoredAsData(t, engine, "guid-small-rv")
}

func TestSmallRVFixMigration_CeilingFolderValueIsData(t *testing.T) {
	engine := openFolderSQLiDB(t)
	require.NoError(t, insertHistoryFolderRow(engine, historyFolderRow{
		GUID: "guid-old", Group: "dashboard.grafana.app", Resource: "dashboards",
		Namespace: "default", Name: "dash-old", RV: 1, Action: 1, Folder: "plain",
	}))
	require.NoError(t, insertHistoryFolderRow(engine, historyFolderRow{
		GUID: "guid-ceiling", Group: "dashboard.grafana.app", Resource: "dashboards",
		Namespace: "default", Name: "dash-ceiling", RV: rvFloor, Action: 1, Folder: folderPayload,
	}))
	// A later history row gives the slot scan a gap above the reserved range so the
	// ceiling row is rewritten. That rewrite is the statement that embeds folder.
	require.NoError(t, insertHistoryFolderRow(engine, historyFolderRow{
		GUID: "guid-later", Group: "dashboard.grafana.app", Resource: "dashboards",
		Namespace: "default", Name: "dash-later", RV: rvFloor + 10, Action: 1, Folder: "plain",
	}))

	require.NoError(t, runMigration(t, engine, &SmallRVFixMigration{}))

	assertFolderStoredAsData(t, engine, "guid-ceiling")
}

type historyFolderRow struct {
	GUID      string
	Group     string
	Resource  string
	Namespace string
	Name      string
	RV        int64
	Action    int64
	Folder    string
}

func openFolderSQLiDB(t *testing.T) *xorm.Engine {
	t.Helper()
	engine, err := xorm.NewEngine("sqlite3", "file::memory:?cache=shared")
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, engine.Close())
	})

	_, err = engine.Exec(`
CREATE TABLE resource_history (
	guid TEXT PRIMARY KEY,
	resource_version BIGINT,
	"group" TEXT NOT NULL,
	resource TEXT NOT NULL,
	namespace TEXT NOT NULL,
	name TEXT NOT NULL,
	action INTEGER NOT NULL,
	folder TEXT,
	previous_resource_version BIGINT,
	key_path TEXT NOT NULL DEFAULT ''
)`)
	require.NoError(t, err)
	_, err = engine.Exec(`
CREATE TABLE resource (
	guid TEXT PRIMARY KEY,
	resource_version BIGINT,
	"group" TEXT NOT NULL,
	resource TEXT NOT NULL,
	namespace TEXT NOT NULL,
	name TEXT NOT NULL,
	previous_resource_version BIGINT
)`)
	require.NoError(t, err)
	_, err = engine.Exec(`CREATE TABLE sqli_probe (marker TEXT NOT NULL)`)
	require.NoError(t, err)
	_, err = engine.Exec(`INSERT INTO sqli_probe (marker) VALUES ('SENTINEL')`)
	require.NoError(t, err)
	return engine
}

func insertHistoryFolderRow(engine *xorm.Engine, row historyFolderRow) error {
	_, err := engine.Exec(`
INSERT INTO resource_history
	(guid, resource_version, "group", resource, namespace, name, action, folder, previous_resource_version, key_path)
VALUES
	(?, ?, ?, ?, ?, ?, ?, ?, 0, '')`,
		row.GUID, row.RV, row.Group, row.Resource, row.Namespace, row.Name, row.Action, row.Folder)
	return err
}

func runMigration(t *testing.T, engine *xorm.Engine, mig migrator.CodeMigration) error {
	t.Helper()
	mg := migrator.NewMigrator(engine, &setting.Cfg{})
	sess := engine.NewSession()
	t.Cleanup(func() {
		sess.Close()
	})
	if err := sess.Begin(); err != nil {
		return err
	}
	if err := mig.Exec(sess, mg); err != nil {
		_ = sess.Rollback()
		return err
	}
	return sess.Commit()
}

func assertFolderStoredAsData(t *testing.T, engine *xorm.Engine, guid string) {
	t.Helper()

	var keyPath string
	has, err := engine.SQL(`SELECT key_path FROM resource_history WHERE guid = ?`, guid).Get(&keyPath)
	require.NoError(t, err)
	require.True(t, has)
	require.Contains(t, keyPath, folderPayload)

	var marker string
	has, err = engine.SQL(`SELECT marker FROM sqli_probe`).Get(&marker)
	require.NoError(t, err)
	require.True(t, has)
	require.Equal(t, "SENTINEL", marker)
}

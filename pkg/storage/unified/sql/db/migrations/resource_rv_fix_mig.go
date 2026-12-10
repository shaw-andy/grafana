package migrations

import (
	"fmt"
	"strings"
	"time"

	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/util/xorm"
)

// rvFloor is the first microsecond timestamp that produces a 19-digit snowflake ID,
// necessary for proper lexicographic comparison of key_paths in the sqlkv backend.
var rvFloor int64 = time.Date(2018, 5, 25, 13, 5, 53, 759000000, time.UTC).UnixMicro()

const rvFixBatchSize = 100
const rvScanBatchSize = 100

type SmallRVFixMigration struct {
	migrator.MigrationBase
}

func (m *SmallRVFixMigration) SQL(_ migrator.Dialect) string {
	return "fix small resource versions code migration"
}

func (m *SmallRVFixMigration) Exec(sess *xorm.Session, mg *migrator.Migrator) error {
	quoteFn := mg.Dialect.Quote

	// Step 1: Find all affected group+resource combinations
	affectedGRs, err := getAffectedGroupResources(sess, quoteFn)
	if err != nil {
		return fmt.Errorf("finding affected group resources: %w", err)
	}
	if len(affectedGRs) == 0 {
		return nil
	}

	for _, gr := range affectedGRs {
		if err := fixGroupResource(sess, quoteFn, mg, gr); err != nil {
			return fmt.Errorf("fixing group=%s resource=%s: %w", gr.group, gr.resource, err)
		}
	}
	return nil
}

type groupResource struct {
	group    string
	resource string
}

type rvUpdateEntry struct {
	guid    string
	oldRV   int64
	newRV   int64
	keyPath string
}

func getAffectedGroupResources(sess *xorm.Session, quoteFn func(string) string) ([]groupResource, error) {
	query := fmt.Sprintf(`
		SELECT DISTINCT %s, %s FROM (
			SELECT %s, %s FROM resource_history WHERE resource_version < %d
			UNION
			SELECT %s, %s FROM resource WHERE resource_version < %d
		) AS combined`,
		quoteFn("group"), quoteFn("resource"),
		quoteFn("group"), quoteFn("resource"), rvFloor,
		quoteFn("group"), quoteFn("resource"), rvFloor,
	)

	rows, err := sess.SQL(query).Query()
	if err != nil {
		return nil, err
	}

	results := make([]groupResource, 0, len(rows))
	for _, row := range rows {
		results = append(results, groupResource{
			group:    string(row["group"]),
			resource: string(row["resource"]),
		})
	}
	return results, nil
}

func fixGroupResource(sess *xorm.Session, quoteFn func(string) string, mg *migrator.Migrator, gr groupResource) error {
	// Collect bad records from resource_history
	badRecords, err := collectBadRecords(sess, quoteFn, gr)
	if err != nil {
		return fmt.Errorf("collecting bad records: %w", err)
	}
	if len(badRecords) == 0 {
		return nil
	}

	// Find the ceiling (first valid RV >= rvFloor)
	ceiling, err := findRVCeiling(sess, quoteFn, mg, gr)
	if err != nil {
		return fmt.Errorf("finding ceiling: %w", err)
	}

	// Handle insufficient slots by moving the ceiling record up
	availableSlots := ceiling - rvFloor
	if int64(len(badRecords)) > availableSlots {
		err = makeSlotsAvailable(sess, quoteFn, mg, gr, ceiling, int64(len(badRecords)))
		if err != nil {
			return fmt.Errorf("making slots available: %w", err)
		}
	}

	// Build update entries
	updates := make([]rvUpdateEntry, 0, len(badRecords))
	for i, rec := range badRecords {
		oldRV := rec.ResourceVersion
		newRV := rvFloor + int64(i)
		rec.ResourceVersion = newRV
		updates = append(updates, rvUpdateEntry{
			guid:    rec.GUID,
			oldRV:   oldRV,
			newRV:   newRV,
			keyPath: parseKeyPath(rec),
		})
	}

	// Apply updates in batches
	for start := 0; start < len(updates); start += rvFixBatchSize {
		end := min(start+rvFixBatchSize, len(updates))
		batch := updates[start:end]

		if err := updatePrevRVRefs(sess, quoteFn, gr, batch); err != nil {
			return fmt.Errorf("updating previous_resource_version refs: %w", err)
		}
		if err := updateHistoryRVs(sess, batch); err != nil {
			return fmt.Errorf("updating resource_history RVs: %w", err)
		}
		if err := updateResourceRVs(sess, batch); err != nil {
			return fmt.Errorf("updating resource RVs: %w", err)
		}
	}
	return nil
}

func collectBadRecords(sess *xorm.Session, quoteFn func(string) string, gr groupResource) ([]resourceHistoryRow, error) {
	query := fmt.Sprintf(`
		SELECT %s, %s, %s, %s, %s, %s, %s, %s
		FROM resource_history
		WHERE %s = ? AND %s = ? AND resource_version < ?
		ORDER BY resource_version ASC`,
		quoteFn("guid"), quoteFn("namespace"), quoteFn("name"), quoteFn("resource_version"), quoteFn("action"),
		quoteFn("folder"), quoteFn("group"), quoteFn("resource"),
		quoteFn("group"), quoteFn("resource"),
	)

	var rows []resourceHistoryRow
	if err := sess.SQL(query, gr.group, gr.resource, rvFloor).Find(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func findRVCeiling(sess *xorm.Session, quoteFn func(string) string, mg *migrator.Migrator, gr groupResource) (int64, error) {
	query := fmt.Sprintf(`
		SELECT MIN(resource_version) AS rv FROM (
			SELECT resource_version FROM resource_history
			WHERE %s = ? AND %s = ? AND resource_version >= ?
			UNION
			SELECT resource_version FROM resource
			WHERE %s = ? AND %s = ? AND resource_version >= ?
		) AS combined`,
		quoteFn("group"), quoteFn("resource"),
		quoteFn("group"), quoteFn("resource"),
	)

	results, err := sess.SQL(query, gr.group, gr.resource, rvFloor, gr.group, gr.resource, rvFloor).Query()
	if err != nil {
		return 0, err
	}
	if len(results) == 0 || results[0]["rv"] == nil || string(results[0]["rv"]) == "" {
		// No valid records exist — use the database's current epoch
		return getCurrentDBEpoch(sess, mg)
	}

	var ceiling int64
	if _, err := fmt.Sscanf(string(results[0]["rv"]), "%d", &ceiling); err != nil {
		return 0, fmt.Errorf("parsing ceiling value: %w", err)
	}
	return ceiling, nil
}

func getCurrentDBEpoch(sess *xorm.Session, mg *migrator.Migrator) (int64, error) {
	var epochQuery string
	switch mg.Dialect.DriverName() {
	case migrator.MySQL:
		epochQuery = "SELECT CAST(FLOOR(UNIX_TIMESTAMP(NOW(6)) * 1000000) AS SIGNED) AS epoch"
	case migrator.Postgres:
		epochQuery = "SELECT (EXTRACT(EPOCH FROM statement_timestamp()) * 1000000)::BIGINT AS epoch"
	case migrator.SQLite:
		epochQuery = "SELECT CAST((julianday('now') - 2440587.5) * 86400000000.0 AS BIGINT) AS epoch"
	default:
		return 0, fmt.Errorf("unsupported database dialect: %s", mg.Dialect.DriverName())
	}

	results, err := sess.SQL(epochQuery).Query()
	if err != nil {
		return 0, fmt.Errorf("querying current epoch: %w", err)
	}
	if len(results) == 0 {
		return 0, fmt.Errorf("no result from epoch query")
	}

	var epoch int64
	if _, err := fmt.Sscanf(string(results[0]["epoch"]), "%d", &epoch); err != nil {
		return 0, fmt.Errorf("parsing epoch value: %w", err)
	}
	return epoch, nil
}

func makeSlotsAvailable(sess *xorm.Session, quoteFn func(string) string, _ *migrator.Migrator, gr groupResource, ceiling int64, needed int64) error {
	targetMinCeiling := rvFloor + needed
	if ceiling >= targetMinCeiling {
		return nil
	}

	// Move every valid RV that blocks the [rvFloor, targetMinCeiling) range.
	blockingRVs, err := findBlockingRVs(sess, quoteFn, gr, ceiling, targetMinCeiling)
	if err != nil {
		return fmt.Errorf("finding blocking RVs: %w", err)
	}
	if len(blockingRVs) == 0 {
		return nil
	}

	freeRVs, err := findFreeRVsByScan(sess, quoteFn, gr, ceiling, targetMinCeiling, len(blockingRVs))
	if err != nil {
		return fmt.Errorf("finding free RVs by scan: %w", err)
	}
	if len(freeRVs) < len(blockingRVs) {
		return fmt.Errorf("insufficient RV slots while preserving max RV: need %d free slots >= %d, found %d",
			len(blockingRVs), targetMinCeiling, len(freeRVs))
	}

	// Preserve order by mapping lower old RVs to lower free RVs.
	for i, oldRV := range blockingRVs {
		newRV := freeRVs[i]
		if err := moveCeilingRecord(sess, quoteFn, gr, oldRV, newRV); err != nil {
			return fmt.Errorf("moving RV %d to %d: %w", oldRV, newRV, err)
		}
	}

	return nil
}

func findBlockingRVs(sess *xorm.Session, quoteFn func(string) string, gr groupResource, fromRV, toRV int64) ([]int64, error) {
	query := fmt.Sprintf(`
		SELECT resource_version AS rv FROM (
			SELECT resource_version FROM resource_history
			WHERE %s = ? AND %s = ? AND resource_version >= ? AND resource_version < ?
			UNION
			SELECT resource_version FROM resource
			WHERE %s = ? AND %s = ? AND resource_version >= ? AND resource_version < ?
		) AS combined
		ORDER BY rv ASC`,
		quoteFn("group"), quoteFn("resource"),
		quoteFn("group"), quoteFn("resource"),
	)

	rows, err := sess.SQL(query, gr.group, gr.resource, fromRV, toRV, gr.group, gr.resource, fromRV, toRV).Query()
	if err != nil {
		return nil, err
	}

	rvs := make([]int64, 0, len(rows))
	for _, row := range rows {
		var rv int64
		if _, err := fmt.Sscanf(string(row["rv"]), "%d", &rv); err != nil {
			return nil, fmt.Errorf("parsing blocking RV: %w", err)
		}
		rvs = append(rvs, rv)
	}
	return rvs, nil
}

func findFreeRVsByScan(sess *xorm.Session, quoteFn func(string) string, gr groupResource, startRV, minDestinationRV int64, count int) ([]int64, error) {
	if count <= 0 {
		return nil, nil
	}

	free := make([]int64, 0, count)
	cursor := startRV

	for len(free) < count {
		occupiedBatch, err := fetchHistoryRVsBatch(sess, quoteFn, gr, cursor, rvScanBatchSize)
		if err != nil {
			return nil, err
		}
		if len(occupiedBatch) == 0 {
			// No additional rows means no more in-table gaps at/after minDestinationRV.
			return free, nil
		}

		for _, occupiedRV := range occupiedBatch {
			if occupiedRV < cursor {
				continue
			}

			for cursor < occupiedRV {
				// Do not use slots below the reserved bad-record rewrite range.
				if cursor >= minDestinationRV {
					free = append(free, cursor)
					if len(free) == count {
						return free, nil
					}
				}
				cursor++
			}

			// Skip this occupied RV.
			cursor = occupiedRV + 1
		}
	}

	return free, nil
}

func fetchHistoryRVsBatch(sess *xorm.Session, quoteFn func(string) string, gr groupResource, fromRV int64, limit int) ([]int64, error) {
	query := fmt.Sprintf(`
		SELECT resource_version AS rv
		FROM resource_history
		WHERE %s = ? AND %s = ? AND resource_version >= ?
		ORDER BY resource_version ASC
		LIMIT %d`,
		quoteFn("group"), quoteFn("resource"), limit,
	)

	rows, err := sess.SQL(query, gr.group, gr.resource, fromRV).Query()
	if err != nil {
		return nil, err
	}

	rvs := make([]int64, 0, len(rows))
	for _, row := range rows {
		var rv int64
		if _, err := fmt.Sscanf(string(row["rv"]), "%d", &rv); err != nil {
			return nil, fmt.Errorf("parsing scanned RV: %w", err)
		}
		rvs = append(rvs, rv)
	}
	return rvs, nil
}

func moveCeilingRecord(sess *xorm.Session, q func(string) string, gr groupResource, oldRV, newRV int64) error {
	// Find resource_history records at the ceiling
	histQuery := fmt.Sprintf(`
		SELECT %s, %s, %s, %s, %s, %s, %s
		FROM resource_history
		WHERE %s = ? AND %s = ? AND resource_version = ?`,
		q("guid"), q("namespace"), q("name"), q("action"), q("resource_version"),
		q("folder"), q("resource"),
		q("group"), q("resource"),
	)

	var histRows []resourceHistoryRow
	if err := sess.SQL(histQuery, gr.group, gr.resource, oldRV).Find(&histRows); err != nil {
		return fmt.Errorf("finding ceiling history records: %w", err)
	}

	for _, row := range histRows {
		row.Group = gr.group
		row.Resource = gr.resource
		row.ResourceVersion = newRV
		newKeyPath := parseKeyPath(row)

		updateSQL := `
			UPDATE resource_history
			SET resource_version = ?, key_path = ?
			WHERE guid = ?`
		if _, err := sess.Exec(updateSQL, newRV, newKeyPath, row.GUID); err != nil {
			return fmt.Errorf("updating ceiling history record: %w", err)
		}
	}

	// Update resource table records at the ceiling
	resUpdateSQL := fmt.Sprintf(`
		UPDATE resource
		SET resource_version = %d
		WHERE %s = ? AND %s = ? AND resource_version = ?`,
		newRV,
		q("group"), q("resource"),
	)
	if _, err := sess.Exec(resUpdateSQL, gr.group, gr.resource, oldRV); err != nil {
		return fmt.Errorf("updating ceiling resource record: %w", err)
	}

	// Update previous_resource_version references to the old ceiling
	prevHistSQL := fmt.Sprintf(`
		UPDATE resource_history
		SET previous_resource_version = %d
		WHERE %s = ? AND %s = ? AND previous_resource_version = ?`,
		newRV,
		q("group"), q("resource"),
	)
	if _, err := sess.Exec(prevHistSQL, gr.group, gr.resource, oldRV); err != nil {
		return fmt.Errorf("updating previous_resource_version refs in history: %w", err)
	}

	prevResSQL := fmt.Sprintf(`
		UPDATE resource
		SET previous_resource_version = %d
		WHERE %s = ? AND %s = ? AND previous_resource_version = ?`,
		newRV,
		q("group"), q("resource"),
	)
	if _, err := sess.Exec(prevResSQL, gr.group, gr.resource, oldRV); err != nil {
		return fmt.Errorf("updating previous_resource_version refs in resource: %w", err)
	}

	return nil
}

func updatePrevRVRefs(sess *xorm.Session, q func(string) string, gr groupResource, batch []rvUpdateEntry) error {
	if len(batch) == 0 {
		return nil
	}

	// Build old RV -> new RV mapping
	rvMap := make(map[int64]int64, len(batch))
	oldRVList := make([]string, 0, len(batch))
	for _, u := range batch {
		rvMap[u.oldRV] = u.newRV
		oldRVList = append(oldRVList, fmt.Sprintf("%d", u.oldRV))
	}
	inClause := strings.Join(oldRVList, ", ")

	// Find and update resource_history previous_resource_version refs
	histSelectSQL := fmt.Sprintf(`
		SELECT guid, previous_resource_version
		FROM resource_history
		WHERE %s = ? AND %s = ? AND previous_resource_version IN (%s)`,
		q("group"), q("resource"), inClause,
	)

	histResults, err := sess.SQL(histSelectSQL, gr.group, gr.resource).Query()
	if err != nil {
		return fmt.Errorf("querying history prev RV refs: %w", err)
	}

	if len(histResults) > 0 {
		var caseClause strings.Builder
		caseClause.WriteString("CASE guid")
		var caseArgs, guidArgs []any
		for _, row := range histResults {
			guid := string(row["guid"])
			var prevRV int64
			if _, err := fmt.Sscanf(string(row["previous_resource_version"]), "%d", &prevRV); err != nil {
				return fmt.Errorf("parsing history previous_resource_version for guid %q: %w", guid, err)
			}
			if newRV, ok := rvMap[prevRV]; ok {
				caseClause.WriteString(fmt.Sprintf(" WHEN ? THEN %d", newRV))
				caseArgs = append(caseArgs, guid)
				guidArgs = append(guidArgs, guid)
			}
		}
		caseClause.WriteString(" END")

		if len(guidArgs) > 0 {
			updateSQL := fmt.Sprintf(`
				UPDATE resource_history
				SET previous_resource_version = %s
				WHERE guid IN (%s)`,
				caseClause.String(), placeholderList(len(guidArgs)),
			)
			if _, err := sess.Exec(append(append([]any{updateSQL}, caseArgs...), guidArgs...)...); err != nil {
				return fmt.Errorf("updating history prev RV refs: %w", err)
			}
		}
	}

	// Find and update resource previous_resource_version refs
	resSelectSQL := fmt.Sprintf(`
		SELECT guid, previous_resource_version
		FROM resource
		WHERE %s = ? AND %s = ? AND previous_resource_version IN (%s)`,
		q("group"), q("resource"), inClause,
	)

	resResults, err := sess.SQL(resSelectSQL, gr.group, gr.resource).Query()
	if err != nil {
		return fmt.Errorf("querying resource prev RV refs: %w", err)
	}

	if len(resResults) > 0 {
		var caseClause strings.Builder
		caseClause.WriteString("CASE guid")
		var caseArgs, guidArgs []any
		for _, row := range resResults {
			guid := string(row["guid"])
			var prevRV int64
			if _, err := fmt.Sscanf(string(row["previous_resource_version"]), "%d", &prevRV); err != nil {
				return fmt.Errorf("parsing resource previous_resource_version for guid %q: %w", guid, err)
			}
			if newRV, ok := rvMap[prevRV]; ok {
				caseClause.WriteString(fmt.Sprintf(" WHEN ? THEN %d", newRV))
				caseArgs = append(caseArgs, guid)
				guidArgs = append(guidArgs, guid)
			}
		}
		caseClause.WriteString(" END")

		if len(guidArgs) > 0 {
			updateSQL := fmt.Sprintf(`
				UPDATE resource
				SET previous_resource_version = %s
				WHERE guid IN (%s)`,
				caseClause.String(), placeholderList(len(guidArgs)),
			)
			if _, err := sess.Exec(append(append([]any{updateSQL}, caseArgs...), guidArgs...)...); err != nil {
				return fmt.Errorf("updating resource prev RV refs: %w", err)
			}
		}
	}

	return nil
}

func updateHistoryRVs(sess *xorm.Session, batch []rvUpdateEntry) error {
	if len(batch) == 0 {
		return nil
	}

	var rvCase strings.Builder
	rvCase.WriteString("CASE guid")
	var keyPathCase strings.Builder
	keyPathCase.WriteString("CASE guid")
	rvArgs := make([]any, 0, len(batch))
	keyPathArgs := make([]any, 0, len(batch)*2)
	guidArgs := make([]any, 0, len(batch))

	// Key paths contain stored folder and name values, so they are bound as
	// parameters and never written into the SQL text.
	for _, u := range batch {
		rvCase.WriteString(fmt.Sprintf(" WHEN ? THEN %d", u.newRV))
		rvArgs = append(rvArgs, u.guid)
		keyPathCase.WriteString(" WHEN ? THEN ?")
		keyPathArgs = append(keyPathArgs, u.guid, u.keyPath)
		guidArgs = append(guidArgs, u.guid)
	}

	rvCase.WriteString(" END")
	keyPathCase.WriteString(" END")

	sql := fmt.Sprintf(`
		UPDATE resource_history
		SET resource_version = %s, key_path = %s
		WHERE guid IN (%s)`,
		rvCase.String(), keyPathCase.String(), placeholderList(len(batch)),
	)

	args := append(append(append([]any{sql}, rvArgs...), keyPathArgs...), guidArgs...)
	if _, err := sess.Exec(args...); err != nil {
		return fmt.Errorf("updating resource_history records: %w", err)
	}
	return nil
}

func updateResourceRVs(sess *xorm.Session, batch []rvUpdateEntry) error {
	if len(batch) == 0 {
		return nil
	}

	var rvCase strings.Builder
	rvCase.WriteString("CASE guid")
	rvArgs := make([]any, 0, len(batch))
	guidArgs := make([]any, 0, len(batch))

	for _, u := range batch {
		rvCase.WriteString(fmt.Sprintf(" WHEN ? THEN %d", u.newRV))
		rvArgs = append(rvArgs, u.guid)
		guidArgs = append(guidArgs, u.guid)
	}
	rvCase.WriteString(" END")

	sql := fmt.Sprintf(`
		UPDATE resource
		SET resource_version = %s
		WHERE guid IN (%s)`,
		rvCase.String(), placeholderList(len(batch)),
	)

	if _, err := sess.Exec(append(append([]any{sql}, rvArgs...), guidArgs...)...); err != nil {
		return fmt.Errorf("updating resource records: %w", err)
	}
	return nil
}

func placeholderList(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

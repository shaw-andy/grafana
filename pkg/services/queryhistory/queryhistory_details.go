package queryhistory

import (
	"encoding/json"

	"github.com/grafana/grafana/pkg/components/simplejson"
)

// maxQueriesPerEntry bounds the work and the number of query_history_details rows a single create can produce.
const maxQueriesPerEntry = 100

type DataQuery struct {
	Datasource Datasource `json:"datasource"`
}

func FindDataSourceUIDs(queriesJSON *simplejson.Json) ([]string, error) {
	uids := make([]string, 0)
	queries := []DataQuery{}
	bytes, err := queriesJSON.ToDB()

	if err != nil {
		return uids, err
	}

	err = json.Unmarshal(bytes, &queries)

	if err != nil {
		return uids, err
	}

	if len(queries) > maxQueriesPerEntry {
		return nil, ErrTooManyQueries
	}

	seen := make(map[string]struct{}, len(queries))
	for _, query := range queries {
		if _, ok := seen[query.Datasource.UID]; ok {
			continue
		}
		seen[query.Datasource.UID] = struct{}{}
		uids = append(uids, query.Datasource.UID)
	}

	return uids, nil
}

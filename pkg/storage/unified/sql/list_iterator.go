package sql

import (
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db"
)

var _ resource.ListIterator = (*listIter)(nil)

type listIter struct {
	rows         db.Rows
	offset       int64
	listRV       int64
	sortAsc      bool
	useCurrentRV bool
	keysOnly     bool
	clusterWide  bool
	listScope    string

	// sign, when set, produces the continue token. Lists that resume from a
	// row offset need it so clients cannot choose the offset.
	sign func(ContinueToken) string

	// batchSize bounds the rows each query returns. When a batch is full, fetch
	// reads the next one, or the iterator stops and reports Truncated when fetch
	// is nil.
	batchSize int64
	batchRows int64
	fetch     func(offset int64) (db.Rows, error)
	truncated bool

	// any error
	err error

	// The row
	guid      string
	rv        int64
	value     []byte
	namespace string
	resource  string
	group     string
	name      string
	folder    string
}

// ContinueToken implements resource.ListIterator.
func (l *listIter) ContinueToken() string {
	rv := l.listRV
	if l.useCurrentRV {
		rv = l.rv
	}
	token := ContinueToken{ResourceVersion: rv, StartOffset: l.offset, SortAscending: l.sortAsc}
	if l.keysOnly {
		token.KeysOnly = true
		token.ClusterWide = l.clusterWide
		token.Namespace = l.listScope
	}
	if l.sign != nil {
		return l.sign(token)
	}
	return token.String()
}

// Truncated implements resource.TruncatedListIterator.
func (l *listIter) Truncated() bool {
	return l.truncated
}

func (l *listIter) Error() error {
	return l.err
}

func (l *listIter) Name() string {
	return l.name
}

func (l *listIter) Namespace() string {
	return l.namespace
}

func (l *listIter) Folder() string {
	return l.folder
}

// ResourceVersion implements resource.ListIterator.
func (l *listIter) ResourceVersion() int64 {
	return l.rv
}

// Value implements resource.ListIterator.
func (l *listIter) Value() []byte {
	return l.value
}

// Next implements resource.ListIterator.
func (l *listIter) Next() bool {
	for {
		if l.rows.Next() {
			l.offset++
			l.batchRows++
			l.err = l.rows.Scan(&l.guid, &l.rv, &l.namespace, &l.group, &l.resource, &l.name, &l.folder, &l.value)
			return true
		}
		if l.err == nil {
			l.err = l.rows.Err()
		}
		if l.err != nil || l.batchSize <= 0 || l.batchRows < l.batchSize {
			return false
		}
		if l.fetch == nil {
			l.truncated = true
			return false
		}
		if l.err = l.rows.Close(); l.err != nil {
			return false
		}
		rows, err := l.fetch(l.offset)
		if rows != nil {
			l.rows = rows
			l.batchRows = 0
		}
		if err != nil {
			l.err = err
			return false
		}
	}
}

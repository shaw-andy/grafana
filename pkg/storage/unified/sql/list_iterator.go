package sql

import (
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db"
)

var (
	_ resource.ListIterator          = (*listIter)(nil)
	_ resource.TruncatedListIterator = (*listIter)(nil)
)

type listIter struct {
	rows         db.Rows
	offset       int64
	listRV       int64
	sortAsc      bool
	useCurrentRV bool
	keysOnly     bool
	clusterWide  bool
	listScope    string
	// withCursor adds the current row's namespace and name to the continue
	// token. Only lists ordered by namespace and name can seek on them.
	withCursor bool

	// limit is the row cap of the query behind rows, zero when uncapped.
	limit int64
	read  int64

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
	if l.withCursor && l.name != "" {
		token.ContinueNamespace = l.namespace
		token.ContinueName = l.name
	}
	return token.String()
}

// Truncated implements resource.TruncatedListIterator.
func (l *listIter) Truncated() bool {
	return l.limit > 0 && l.read >= l.limit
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
	if l.rows.Next() {
		l.offset++
		l.read++
		l.err = l.rows.Scan(&l.guid, &l.rv, &l.namespace, &l.group, &l.resource, &l.name, &l.folder, &l.value)
		return true
	}
	if l.err == nil {
		l.err = l.rows.Err()
	}
	return false
}

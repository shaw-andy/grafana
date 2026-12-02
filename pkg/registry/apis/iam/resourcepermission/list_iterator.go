package resourcepermission

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
)

// maxContinueOffset bounds the row offset a continue token may carry. The page
// query sorts and skips that many scopes before any per-item authorization, and
// callers can write their own continue tokens.
const maxContinueOffset int64 = 1_000_000

type continueToken struct {
	offset int64
}

func readContinueToken(next string) (continueToken, error) {
	token := continueToken{}
	if next == "" {
		return token, nil
	}
	parts := strings.Split(next, "/")
	raw, ok := strings.CutPrefix(parts[0], "start:")
	if !ok {
		return token, fmt.Errorf("expected start offset in first slug")
	}
	offset, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return token, fmt.Errorf("error parsing start offset")
	}
	if offset < 0 || offset > maxContinueOffset {
		return token, fmt.Errorf("start offset must be between 0 and %d", maxContinueOffset)
	}
	token.offset = offset

	return token, nil
}

func (r *continueToken) String() string {
	return fmt.Sprintf("start:%d", r.offset)
}

// listIterator implements resource.ListIterator for iterating over resource permissions.
type listIterator struct {
	// List of resourcePermissions to iterate over
	resourcePermissions []v0alpha1.ResourcePermission
	// Initial offset
	initOffset int64
	// Current index in the resource permission slice (1-based)
	idx int
	// Error encountered during iteration
	err error
	// Continue token for pagination
	token continueToken
}

func (r *listIterator) cur() *v0alpha1.ResourcePermission {
	// idx is 1-based
	return &r.resourcePermissions[r.idx-1]
}

func (r *listIterator) Close() error {
	return nil
}

// ContinueToken implements resource.ListIterator.
func (r *listIterator) ContinueToken() string {
	return r.token.String()
}

// Error implements resource.ListIterator.
func (r *listIterator) Error() error {
	return r.err
}

// Folder implements resource.ListIterator.
func (r *listIterator) Folder() string {
	return ""
}

// Name implements resource.ListIterator.
func (r *listIterator) Name() string {
	return r.cur().Name
}

// Namespace implements resource.ListIterator.
func (r *listIterator) Namespace() string {
	return r.resourcePermissions[r.idx-1].GetNamespace()
}

// Next implements resource.ListIterator.
func (r *listIterator) Next() bool {
	if r.err != nil || r.idx >= len(r.resourcePermissions) {
		return false
	}

	r.idx++
	r.token.offset = r.initOffset + int64(r.idx)

	return true
}

// ResourceVersion implements resource.ListIterator.
func (r *listIterator) ResourceVersion() int64 {
	return r.cur().GetUpdateTimestamp().UnixMilli()
}

// Value implements resource.ListIterator.
func (r *listIterator) Value() []byte {
	b, err := json.Marshal(r.cur())
	r.err = err
	return b
}

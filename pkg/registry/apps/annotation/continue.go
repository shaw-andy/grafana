package annotation

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

const (
	defaultListLimit int64 = 100
	// The continue token is not signed, so callers control both values. These caps bound
	// how many rows a single list request can make the database sort and skip.
	maxListLimit          int64 = 5000
	maxListContinueOffset int64 = 10_000
)

// continueToken holds the next offset and limit for list pagination.
// Token format: base64("offset/limit") so the limit can be validated across requests.
type continueToken struct {
	Offset int64
	Limit  int64
}

func decodeContinueToken(s string) (continueToken, error) {
	t := continueToken{}
	if s == "" {
		return t, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return t, fmt.Errorf("%w: invalid continue token", ErrInvalidInput)
	}
	parts := strings.Split(string(decoded), "/")
	if len(parts) != 2 {
		return t, fmt.Errorf("%w: invalid continue token", ErrInvalidInput)
	}
	t.Offset, err = strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return t, fmt.Errorf("%w: invalid continue token (offset)", ErrInvalidInput)
	}
	t.Limit, err = strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return t, fmt.Errorf("%w: invalid continue token (limit)", ErrInvalidInput)
	}
	if t.Offset < 0 || t.Limit <= 0 || t.Limit > maxListLimit {
		return t, fmt.Errorf("%w: invalid continue token", ErrInvalidInput)
	}
	if t.Offset > maxListContinueOffset {
		return t, fmt.Errorf("%w: continue token offset exceeds the maximum of %d, narrow the query instead", ErrInvalidInput, maxListContinueOffset)
	}
	return t, nil
}

func encodeContinueToken(offset, limit int64) string {
	data := fmt.Sprintf("%d/%d", offset, limit)
	return base64.StdEncoding.EncodeToString([]byte(data))
}

// clampListLimit applies the default page size and caps it at maxListLimit.
func clampListLimit(limit int64) int64 {
	if limit <= 0 {
		return defaultListLimit
	}
	return min(limit, maxListLimit)
}

// listPage resolves the offset and limit a store may use for opts. Stores must call it
// before building a query so that out-of-range values never reach the database.
func listPage(opts ListOptions) (offset, limit int64, err error) {
	limit = clampListLimit(opts.Limit)
	if opts.Continue == "" {
		return 0, limit, nil
	}
	token, err := decodeContinueToken(opts.Continue)
	if err != nil {
		return 0, 0, err
	}
	if token.Limit != limit {
		return 0, 0, fmt.Errorf("%w: continue token limit does not match the request limit", ErrInvalidInput)
	}
	return token.Offset, limit, nil
}

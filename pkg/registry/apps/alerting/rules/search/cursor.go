package search

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"

	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

var errInvalidCursor = errors.New("invalid continue token")

// pageCursor is the decoded continue token. offset counts the rows already
// returned. after, when set, is the legacy backend's position in its ordered
// rule set; it lets the legacy backend resume in the database rather than
// reading and discarding every earlier row.
type pageCursor struct {
	offset int64
	after  string
}

// encodeCursor builds the continue token for the next page from an offset alone.
func encodeCursor(offset int64) string {
	return encodePageCursor(pageCursor{offset: offset})
}

// encodePageCursor builds the continue token for the next page.
//
// The token is encoded rather than sent as plain text to keep it opaque, so
// clients cannot construct one or come to depend on its format.
func encodePageCursor(c pageCursor) string {
	raw := strconv.FormatInt(c.offset, 10)
	if c.after != "" {
		raw += "." + c.after
	}
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// decodeCursor reads a continue token, returning the offset to resume from. An
// empty token starts from the beginning.
func decodeCursor(token string) (int64, error) {
	c, err := decodePageCursor(token)
	return c.offset, err
}

// decodePageCursor reads a continue token. An empty token starts from the beginning.
func decodePageCursor(token string) (pageCursor, error) {
	if token == "" {
		return pageCursor{}, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return pageCursor{}, errInvalidCursor
	}
	rawOffset, after, hasAfter := strings.Cut(string(b), ".")
	offset, err := strconv.ParseInt(rawOffset, 10, 64)
	if err != nil || offset < 0 || (hasAfter && after == "") {
		return pageCursor{}, errInvalidCursor
	}
	// An offset-only token is issued for a page that follows at least one row,
	// so a zero offset is forged or corrupt rather than one this API produced.
	// A backend position can follow a page that filtered every row out.
	if offset == 0 && !hasAfter {
		return pageCursor{}, errInvalidCursor
	}
	return pageCursor{offset: offset, after: after}, nil
}

// applyCursor positions a search request at the page a continue token names.
func applyCursor(req *resourcepb.ResourceSearchRequest, c pageCursor) {
	req.Offset = c.offset
	if c.after != "" {
		req.SearchAfter = []string{c.after}
	}
}

// backendCursor returns the token for the page after one that returned rows
// rows starting at offset, when the backend handed back its own page token, or
// "" otherwise. A backend page token means more rows may exist even when this
// page came back short or empty, because the legacy backend reads a bounded
// number of rows per request and filters some of them out.
func backendCursor(resp *resourcepb.ResourceSearchResponse, offset, rows int64) string {
	after := resp.GetResults().GetNextPageToken()
	if after == "" {
		return ""
	}
	return encodePageCursor(pageCursor{offset: offset + rows, after: after})
}

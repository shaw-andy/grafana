package proxyutil

import (
	"errors"
	"net/url"
	"strings"
)

// ErrProxyPathEscapesBase is returned when a proxy path would resolve outside the
// base path it is appended to.
var ErrProxyPathEscapesBase = errors.New("proxy path resolves outside the target base path")

type segmentKind int

const (
	segmentPlain segmentKind = iota
	segmentCurrent
	segmentParent
	segmentAmbiguous
)

// CleanProxyPath resolves "." and ".." segments, including percent-encoded ones, in a
// caller-supplied path that is about to be appended to a target base path. All other
// segments keep their original escaping, so encoded slashes are still forwarded as-is.
//
// The upstream server resolves dot segments itself, so any that survive here would let
// the caller reach paths above the base with the target's credentials. It returns
// ErrProxyPathEscapesBase when the path climbs above its root, or when a segment hides a
// dot segment that an upstream may decode differently (encoded slashes or backslashes,
// double encoding, or ";" parameters next to "..").
func CleanProxyPath(p string) (string, error) {
	rooted := strings.HasPrefix(p, "/")
	segments := strings.Split(strings.TrimPrefix(p, "/"), "/")

	kinds := make([]segmentKind, len(segments))
	hasDotSegment := false
	for i, seg := range segments {
		kinds[i] = classifySegment(seg)
		switch kinds[i] {
		case segmentAmbiguous:
			return "", ErrProxyPathEscapesBase
		case segmentCurrent, segmentParent:
			hasDotSegment = true
		}
	}
	if !hasDotSegment {
		return p, nil
	}

	out := make([]string, 0, len(segments))
	for i, seg := range segments {
		switch kinds[i] {
		case segmentCurrent:
		case segmentParent:
			if len(out) == 0 {
				return "", ErrProxyPathEscapesBase
			}
			out = out[:len(out)-1]
		default:
			out = append(out, seg)
		}
	}
	if last := kinds[len(kinds)-1]; (last == segmentCurrent || last == segmentParent) && len(out) > 0 {
		out = append(out, "")
	}

	cleaned := strings.Join(out, "/")
	if rooted {
		cleaned = "/" + cleaned
	}
	return cleaned, nil
}

func classifySegment(seg string) segmentKind {
	decoded, err := url.PathUnescape(seg)
	if err != nil {
		decoded = seg
	}
	switch decoded {
	case ".":
		return segmentCurrent
	case "..":
		return segmentParent
	}

	for v := seg; ; {
		if containsDotPiece(v) {
			return segmentAmbiguous
		}
		next, err := url.PathUnescape(v)
		if err != nil || next == v {
			return segmentPlain
		}
		v = next
	}
}

func containsDotPiece(v string) bool {
	pieces := strings.FieldsFunc(v, func(r rune) bool { return r == '/' || r == '\\' })
	for _, piece := range pieces {
		piece, _, _ = strings.Cut(piece, ";")
		if piece == "." || piece == ".." {
			return true
		}
	}
	return false
}

package dashboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// MaxLayoutNestingDepth is how many levels of rows and tabs layouts may be nested
// inside each other. Every level of a nested layout decodes and converts the whole
// subtree below it again, so the cost grows with the square of the depth.
const MaxLayoutNestingDepth = 20

var ErrLayoutNestingTooDeep = fmt.Errorf("rows and tabs layouts can be nested at most %d levels deep", MaxLayoutNestingDepth)

var errLayoutNotObject = errors.New("layout must be a JSON object")

type layoutPosition uint8

const (
	positionOther layoutPosition = iota
	// A grid, auto grid, rows or tabs layout object.
	positionLayout
	positionLayoutSpec
	// The "rows" or "tabs" array of a layout spec.
	positionChildren
	// A single row or tab.
	positionChild
	positionChildSpec
)

type layoutScanFrame struct {
	position layoutPosition
	depth    int
	isObject bool
}

// ScanLayout reads a layout union value in a single pass without building it.
// It returns the value of the top-level "kind" field, or "" when that field is
// missing or not a string, and fails with ErrLayoutNestingTooDeep when rows or
// tabs are nested deeper than MaxLayoutNestingDepth.
//
// Field names other than "kind" are matched case-insensitively because that is
// how encoding/json matches them when the layout is decoded afterwards. Rows and
// tabs are both followed regardless of "kind", so the depth is never undercounted.
func ScanLayout(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	if tok == nil {
		return "", nil
	}
	if tok != json.Delim('{') {
		return "", errLayoutNotObject
	}

	kind := ""
	stack := []layoutScanFrame{{position: positionLayout, isObject: true}}
	for len(stack) > 0 {
		top := stack[len(stack)-1]

		if !dec.More() {
			if _, err := dec.Token(); err != nil {
				return "", err
			}
			stack = stack[:len(stack)-1]
			continue
		}

		var position layoutPosition
		depth := top.depth
		if top.isObject {
			tok, err := dec.Token()
			if err != nil {
				return "", err
			}
			key, _ := tok.(string)
			position = childLayoutPosition(top.position, key)
			if position == positionOther {
				var value json.RawMessage
				if err := dec.Decode(&value); err != nil {
					return "", err
				}
				if len(stack) == 1 && key == "kind" {
					kind = ""
					_ = json.Unmarshal(value, &kind)
				}
				continue
			}
		} else {
			if top.position != positionChildren {
				var value json.RawMessage
				if err := dec.Decode(&value); err != nil {
					return "", err
				}
				continue
			}
			position = positionChild
			depth++
			if depth > MaxLayoutNestingDepth {
				return "", ErrLayoutNestingTooDeep
			}
		}

		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, layoutScanFrame{position: position, depth: depth, isObject: true})
		case json.Delim('['):
			stack = append(stack, layoutScanFrame{position: position, depth: depth})
		}
	}

	return kind, nil
}

func childLayoutPosition(parent layoutPosition, key string) layoutPosition {
	switch parent {
	case positionLayout:
		if strings.EqualFold(key, "spec") {
			return positionLayoutSpec
		}
	case positionLayoutSpec:
		if strings.EqualFold(key, "rows") || strings.EqualFold(key, "tabs") {
			return positionChildren
		}
	case positionChild:
		if strings.EqualFold(key, "spec") {
			return positionChildSpec
		}
	case positionChildSpec:
		if strings.EqualFold(key, "layout") {
			return positionLayout
		}
	default:
	}
	return positionOther
}

package template

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxTemplateSize is the largest label or annotation template, in bytes, that is parsed.
	MaxTemplateSize = 256 * 1024
	// MaxTemplateNestingDepth is the deepest nesting of control blocks (if, with, range, block,
	// define, else if, else with) and parenthesized expressions that is parsed.
	MaxTemplateNestingDepth = 100
)

var (
	ErrTemplateTooLarge       = errors.New("template is too large")
	ErrTemplateNestingTooDeep = errors.New("template nesting is too deep")
)

type nestingFrame struct {
	kind string
	// depth is how many parser recursion levels this frame holds until its {{end}}:
	// "else if" in an if block and "else with" in a with block share the block's {{end}}.
	depth int
}

// ValidateLimits rejects templates that are too large or too deeply nested to parse safely.
// text/template's parser recurses once per nested control block with no depth limit, and
// a stack overflow cannot be recovered, so this must run before the template is parsed.
// It scans the text without recursion, following the lexer rules of text/template with
// the default delimiters.
func ValidateLimits(tmpl string) error {
	if len(tmpl) > MaxTemplateSize {
		return fmt.Errorf("%w: %d bytes exceeds the limit of %d bytes", ErrTemplateTooLarge, len(tmpl), MaxTemplateSize)
	}

	var stack []nestingFrame
	depth := 0
	tooDeep := func() error {
		return fmt.Errorf("%w: exceeds the limit of %d nested blocks or parentheses", ErrTemplateNestingTooDeep, MaxTemplateNestingDepth)
	}
	push := func(kind string) error {
		stack = append(stack, nestingFrame{kind: kind, depth: 1})
		depth++
		if depth > MaxTemplateNestingDepth {
			return tooDeep()
		}
		return nil
	}

	pos := 0
	for {
		i := strings.Index(tmpl[pos:], "{{")
		if i < 0 {
			return nil
		}
		pos += i + 2
		if len(tmpl) > pos+1 && tmpl[pos] == '-' && isTemplateSpace(tmpl[pos+1]) {
			pos++
		}
		pos = skipTemplateSpace(tmpl, pos)

		if strings.HasPrefix(tmpl[pos:], "/*") {
			end := strings.Index(tmpl[pos+2:], "*/")
			if end < 0 {
				// The parser stops at an unclosed comment.
				return nil
			}
			pos += 2 + end + 2
			continue
		}

		word, next := readTemplateWord(tmpl, pos)
		switch word {
		case "if", "with", "range", "block", "define":
			if err := push(word); err != nil {
				return err
			}
		case "else":
			nested, _ := readTemplateWord(tmpl, skipTemplateSpace(tmpl, next))
			if nested == "if" || nested == "with" {
				if len(stack) > 0 && stack[len(stack)-1].kind == nested {
					stack[len(stack)-1].depth++
					depth++
					if depth > MaxTemplateNestingDepth {
						return tooDeep()
					}
				} else if err := push(nested); err != nil {
					return err
				}
			}
		case "end":
			if len(stack) > 0 {
				depth -= stack[len(stack)-1].depth
				stack = stack[:len(stack)-1]
			}
		}

		end, maxParens, ok := scanTemplateAction(tmpl, pos)
		if depth+maxParens > MaxTemplateNestingDepth {
			return tooDeep()
		}
		if !ok {
			// The parser stops at an unterminated action or quoted string.
			return nil
		}
		pos = end
	}
}

// scanTemplateAction returns the position just after the "}}" that closes the action starting
// at pos, and the deepest parenthesis nesting outside quoted strings within it.
func scanTemplateAction(tmpl string, pos int) (int, int, bool) {
	parens, maxParens := 0, 0
	for pos < len(tmpl) {
		switch c := tmpl[pos]; c {
		case '}':
			if strings.HasPrefix(tmpl[pos:], "}}") {
				return pos + 2, maxParens, true
			}
			pos++
		case '(':
			parens++
			if parens > maxParens {
				maxParens = parens
			}
			pos++
		case ')':
			if parens > 0 {
				parens--
			}
			pos++
		case '"', '\'':
			pos++
			for pos < len(tmpl) && tmpl[pos] != c {
				if tmpl[pos] == '\\' {
					pos++
				}
				pos++
			}
			if pos >= len(tmpl) {
				return pos, maxParens, false
			}
			pos++
		case '`':
			end := strings.IndexByte(tmpl[pos+1:], '`')
			if end < 0 {
				return len(tmpl), maxParens, false
			}
			pos += 1 + end + 1
		default:
			pos++
		}
	}
	return pos, maxParens, false
}

func readTemplateWord(tmpl string, pos int) (string, int) {
	start := pos
	for pos < len(tmpl) {
		c := tmpl[pos]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			break
		}
		pos++
	}
	return tmpl[start:pos], pos
}

func skipTemplateSpace(tmpl string, pos int) int {
	for pos < len(tmpl) && isTemplateSpace(tmpl[pos]) {
		pos++
	}
	return pos
}

func isTemplateSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

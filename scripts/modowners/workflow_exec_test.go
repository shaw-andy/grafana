package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
)

type node struct {
	scalar string
	keys   []string
	vals   []*node
	items  []*node
	kind   string // "scalar", "map", "seq"
}

func parseWorkflowFile(path string) (*node, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseYAML(string(b))
}

func scalar(n *node, key string) string {
	v := mapVal(n, key)
	if v == nil || v.kind != "scalar" {
		return ""
	}
	return v.scalar
}

func mapping(n *node, key string) *node {
	v := mapVal(n, key)
	if v == nil || v.kind != "map" {
		return nil
	}
	return v
}

func sequence(n *node, key string) []*node {
	v := mapVal(n, key)
	if v == nil || v.kind != "seq" {
		return nil
	}
	return v.items
}

func mapVal(n *node, key string) *node {
	if n == nil || n.kind != "map" {
		return nil
	}
	for i, k := range n.keys {
		if k == key {
			return n.vals[i]
		}
	}
	return nil
}

func stringList(n *node, key string) []string {
	seq := sequence(n, key)
	if seq == nil {
		if s := scalar(n, key); s != "" {
			return []string{s}
		}
		return nil
	}
	var out []string
	for _, item := range seq {
		if item.kind == "scalar" && strings.TrimSpace(item.scalar) != "" {
			out = append(out, strings.TrimSpace(item.scalar))
		}
	}
	return out
}

type yamlLine struct {
	indent int
	text   string
	blank  bool
}

func parseYAML(input string) (*node, error) {
	var lines []yamlLine
	raw := strings.Split(input, "\n")
	for _, line := range raw {
		if strings.TrimSpace(line) == "" || strings.TrimSpace(line) == "---" || strings.TrimSpace(line) == "..." {
			lines = append(lines, yamlLine{blank: true})
			continue
		}
		if isCommentLine(line) {
			lines = append(lines, yamlLine{blank: true})
			continue
		}
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if indent < len(line) && line[indent] == '\t' {
			return nil, fmt.Errorf("tabs are not supported")
		}
		lines = append(lines, yamlLine{indent: indent, text: line[indent:]})
	}
	n, _, err := parseBlock(lines, 0, 0)
	return n, err
}

func isCommentLine(line string) bool {
	trim := strings.TrimSpace(line)
	return strings.HasPrefix(trim, "#")
}

func parseBlock(lines []yamlLine, start, minIndent int) (*node, int, error) {
	for start < len(lines) && (lines[start].blank || lines[start].indent < minIndent) {
		if !lines[start].blank && lines[start].indent < minIndent {
			return &node{kind: "scalar"}, start, nil
		}
		start++
	}
	if start >= len(lines) {
		return &node{kind: "scalar"}, start, nil
	}
	if strings.HasPrefix(lines[start].text, "- ") || lines[start].text == "-" {
		return parseSeq(lines, start, lines[start].indent)
	}
	return parseMap(lines, start, lines[start].indent)
}

func parseMap(lines []yamlLine, start, indent int) (*node, int, error) {
	m := &node{kind: "map"}
	i := start
	for i < len(lines) {
		for i < len(lines) && lines[i].blank {
			i++
		}
		if i >= len(lines) || lines[i].indent != indent || strings.HasPrefix(lines[i].text, "- ") {
			break
		}
		key, rest, err := splitKey(lines[i].text)
		if err != nil {
			return nil, i, err
		}
		var val *node
		if rest == "" {
			next := i + 1
			for next < len(lines) && lines[next].blank {
				next++
			}
			if next < len(lines) && strings.HasPrefix(lines[next].text, "-") && lines[next].indent >= indent {
				val, i, err = parseSeq(lines, next, lines[next].indent)
			} else {
				val, i, err = parseBlock(lines, i+1, indent+1)
			}
			if err != nil {
				return nil, i, err
			}
		} else if rest == "|" || rest == "|-" || rest == ">" || rest == ">-" {
			val, i = parseLiteral(lines, i+1, indent+1, strings.HasPrefix(rest, ">"))
		} else if strings.HasPrefix(rest, "|") || strings.HasPrefix(rest, ">") {
			val, i = parseLiteral(lines, i+1, indent+1, strings.HasPrefix(rest, ">"))
		} else {
			rest, i = consumeFlow(lines, i, rest)
			val, err = parseFlow(rest)
			if err != nil {
				return nil, i, err
			}
			i++
		}
		m.keys = append(m.keys, key)
		m.vals = append(m.vals, val)
	}
	return m, i, nil
}

func parseSeq(lines []yamlLine, start, indent int) (*node, int, error) {
	s := &node{kind: "seq"}
	i := start
	for i < len(lines) {
		for i < len(lines) && lines[i].blank {
			i++
		}
		if i >= len(lines) || lines[i].indent != indent || !strings.HasPrefix(lines[i].text, "-") {
			break
		}
		itemText := strings.TrimPrefix(lines[i].text, "-")
		itemText = strings.TrimPrefix(itemText, " ")
		if itemText == "" {
			val, next, err := parseBlock(lines, i+1, indent+2)
			if err != nil {
				return nil, next, err
			}
			s.items = append(s.items, val)
			i = next
			continue
		}
		if key, rest, err := splitKey(itemText); err == nil && !strings.HasPrefix(itemText, "[") && !strings.HasPrefix(itemText, "{") && strings.Contains(itemText, ":") {
			item := &node{kind: "map"}
			var val *node
			if rest == "" {
				val, i, err = parseBlock(lines, i+1, indent+2)
				if err != nil {
					return nil, i, err
				}
			} else if rest == "|" || rest == "|-" || rest == ">" || rest == ">-" || strings.HasPrefix(rest, "|") || strings.HasPrefix(rest, ">") {
				val, i = parseLiteral(lines, i+1, indent+2, strings.HasPrefix(rest, ">"))
			} else {
				rest, i = consumeFlow(lines, i, rest)
				val, err = parseFlow(rest)
				if err != nil {
					return nil, i, err
				}
				i++
			}
			item.keys = append(item.keys, key)
			item.vals = append(item.vals, val)
			// Further keys of this list item are indented past the dash.
			for i < len(lines) {
				for i < len(lines) && lines[i].blank {
					i++
				}
				if i >= len(lines) || lines[i].indent <= indent || strings.HasPrefix(lines[i].text, "- ") && lines[i].indent == indent {
					break
				}
				if strings.HasPrefix(lines[i].text, "- ") && lines[i].indent > indent {
					break
				}
				k, r, err := splitKey(strings.TrimSpace(lines[i].text))
				if err != nil {
					return nil, i, err
				}
				// The key line's indent may be greater than indent; nested
				// content is deeper than that key.
				keyIndent := lines[i].indent
				var child *node
				if r == "" {
					child, i, err = parseBlock(lines, i+1, keyIndent+1)
					if err != nil {
						return nil, i, err
					}
				} else if r == "|" || r == "|-" || r == ">" || r == ">-" || strings.HasPrefix(r, "|") || strings.HasPrefix(r, ">") {
					child, i = parseLiteral(lines, i+1, keyIndent+1, strings.HasPrefix(r, ">"))
				} else {
					r, i = consumeFlow(lines, i, r)
					child, err = parseFlow(r)
					if err != nil {
						return nil, i, err
					}
					i++
				}
				item.keys = append(item.keys, k)
				item.vals = append(item.vals, child)
			}
			s.items = append(s.items, item)
			continue
		}
		val, err := parseFlow(itemText)
		if err != nil {
			return nil, i, err
		}
		s.items = append(s.items, val)
		i++
	}
	return s, i, nil
}

func parseLiteral(lines []yamlLine, start, minIndent int, fold bool) (*node, int) {
	var b strings.Builder
	i := start
	for i < len(lines) {
		if lines[i].blank {
			// A blank line inside a literal is kept only when the next content
			// is still part of the literal.
			j := i + 1
			for j < len(lines) && lines[j].blank {
				j++
			}
			if j >= len(lines) || lines[j].indent < minIndent {
				break
			}
			if !fold {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
			i++
			continue
		}
		if lines[i].indent < minIndent {
			break
		}
		text := lines[i].text
		// text already had the line's own indent stripped from column 0, but
		// only the leading spaces counted at the start of the physical line.
		// Re-add indentation relative to minIndent.
		extra := lines[i].indent - minIndent
		if extra < 0 {
			extra = 0
		}
		if b.Len() > 0 {
			if fold {
				b.WriteByte(' ')
			} else {
				b.WriteByte('\n')
			}
		}
		b.WriteString(strings.Repeat(" ", extra))
		b.WriteString(text)
		i++
	}
	return &node{kind: "scalar", scalar: b.String()}, i
}

func splitKey(text string) (string, string, error) {
	inSingle, inDouble := false, false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case ':':
			if inSingle || inDouble {
				continue
			}
			if i+1 < len(text) && text[i+1] != ' ' && text[i+1] != '\t' && text[i+1] != '#' {
				// Could be a URL or an unquoted time. Treat "key:" at end or
				// "key: value". A colon not followed by space is not a key split
				// unless it is the end.
				continue
			}
			key := strings.TrimSpace(text[:i])
			key = strings.Trim(key, `"'`)
			rest := strings.TrimSpace(text[i+1:])
			rest = stripComment(rest)
			return key, rest, nil
		}
	}
	return "", "", fmt.Errorf("expected key: %s", text)
}

func stripComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || s[i-1] == ' ') {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return strings.TrimSpace(s)
}

func consumeFlow(lines []yamlLine, i int, rest string) (string, int) {
	combined := rest
	for !flowBalanced(combined) && i+1 < len(lines) {
		i++
		if lines[i].blank {
			continue
		}
		combined += " " + strings.TrimSpace(lines[i].text)
	}
	return combined, i
}

func flowBalanced(s string) bool {
	depth := 0
	inSingle, inDouble := false, false
	opened := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '[', '{':
			if !inSingle && !inDouble {
				depth++
				opened = true
			}
		case ']', '}':
			if !inSingle && !inDouble && depth > 0 {
				depth--
			}
		}
	}
	return !opened || depth == 0
}

func parseFlow(s string) (*node, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "~" || s == "null" || s == "Null" || s == "NULL" {
		return &node{kind: "scalar"}, nil
	}
	if s == "{}" {
		return &node{kind: "map"}, nil
	}
	if s == "[]" {
		return &node{kind: "seq"}, nil
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		seq := &node{kind: "seq"}
		if inner == "" {
			return seq, nil
		}
		for _, part := range splitFlow(inner) {
			item, err := parseFlow(part)
			if err != nil {
				return nil, err
			}
			seq.items = append(seq.items, item)
		}
		return seq, nil
	}
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		m := &node{kind: "map"}
		if inner == "" {
			return m, nil
		}
		for _, part := range splitFlow(inner) {
			key, rest, err := splitKey(part)
			if err != nil {
				return nil, err
			}
			val, err := parseFlow(rest)
			if err != nil {
				return nil, err
			}
			m.keys = append(m.keys, key)
			m.vals = append(m.vals, val)
		}
		return m, nil
	}
	if strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") && len(s) >= 2 {
		return &node{kind: "scalar", scalar: strings.ReplaceAll(s[1:len(s)-1], "''", "'")}, nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= 2 {
		return &node{kind: "scalar", scalar: s[1 : len(s)-1]}, nil
	}
	return &node{kind: "scalar", scalar: s}, nil
}

func splitFlow(s string) []string {
	var parts []string
	depth := 0
	inSingle, inDouble := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '[', '{':
			if !inSingle && !inDouble {
				depth++
			}
		case ']', '}':
			if !inSingle && !inDouble && depth > 0 {
				depth--
			}
		case ',':
			if !inSingle && !inDouble && depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if strings.TrimSpace(s[start:]) != "" {
		parts = append(parts, strings.TrimSpace(s[start:]))
	}
	return parts
}

func matchRegex(re, file string) (bool, error) {
	c, err := regexp.Compile(re)
	if err != nil {
		return false, err
	}
	return c.MatchString(file), nil
}

func evalExpr(expr string, ev *prEvent, outputs map[string]map[string]string) (bool, error) {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "${{") && strings.HasSuffix(expr, "}}") {
		expr = strings.TrimSpace(expr[3 : len(expr)-2])
	}
	expr = strings.Join(strings.Fields(expr), " ")
	p := &parser{s: expr, ev: ev, outputs: outputs}
	v, err := p.parseOr()
	if err != nil {
		return false, err
	}
	p.skip()
	if p.i < len(p.s) {
		return false, fmt.Errorf("trailing %q", p.s[p.i:])
	}
	return truthy(v), nil
}

type value struct {
	s   string
	set bool
}

func truthy(v value) bool {
	if !v.set {
		return false
	}
	switch strings.ToLower(v.s) {
	case "", "false", "0", "null":
		return false
	default:
		return true
	}
}

type parser struct {
	s       string
	i       int
	ev      *prEvent
	outputs map[string]map[string]string
}

func (p *parser) skip() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *parser) parseOr() (value, error) {
	left, err := p.parseAnd()
	if err != nil {
		return value{}, err
	}
	for {
		p.skip()
		if !strings.HasPrefix(p.s[p.i:], "||") {
			return left, nil
		}
		p.i += 2
		right, err := p.parseAnd()
		if err != nil {
			return value{}, err
		}
		if truthy(left) || truthy(right) {
			left = value{s: "true", set: true}
		} else {
			left = value{s: "false", set: true}
		}
	}
}

func (p *parser) parseAnd() (value, error) {
	left, err := p.parseNot()
	if err != nil {
		return value{}, err
	}
	for {
		p.skip()
		if !strings.HasPrefix(p.s[p.i:], "&&") {
			return left, nil
		}
		p.i += 2
		right, err := p.parseNot()
		if err != nil {
			return value{}, err
		}
		if truthy(left) && truthy(right) {
			left = value{s: "true", set: true}
		} else {
			left = value{s: "false", set: true}
		}
	}
}

func (p *parser) parseNot() (value, error) {
	p.skip()
	if p.i < len(p.s) && p.s[p.i] == '!' && (p.i+1 >= len(p.s) || p.s[p.i+1] != '=') {
		p.i++
		v, err := p.parseNot()
		if err != nil {
			return value{}, err
		}
		if truthy(v) {
			return value{s: "false", set: true}, nil
		}
		return value{s: "true", set: true}, nil
	}
	return p.parseCmp()
}

func (p *parser) parseCmp() (value, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return value{}, err
	}
	p.skip()
	op := ""
	switch {
	case strings.HasPrefix(p.s[p.i:], "=="):
		op = "=="
	case strings.HasPrefix(p.s[p.i:], "!="):
		op = "!="
	default:
		return left, nil
	}
	p.i += len(op)
	right, err := p.parsePrimary()
	if err != nil {
		return value{}, err
	}
	eq := left.s == right.s
	if op == "!=" {
		eq = !eq
	}
	if eq {
		return value{s: "true", set: true}, nil
	}
	return value{s: "false", set: true}, nil
}

func (p *parser) parsePrimary() (value, error) {
	p.skip()
	if p.i >= len(p.s) {
		return value{}, fmt.Errorf("unexpected end")
	}
	if p.s[p.i] == '(' {
		p.i++
		v, err := p.parseOr()
		if err != nil {
			return value{}, err
		}
		p.skip()
		if p.i >= len(p.s) || p.s[p.i] != ')' {
			return value{}, fmt.Errorf("missing )")
		}
		p.i++
		return v, nil
	}
	if p.s[p.i] == '\'' {
		p.i++
		start := p.i
		for p.i < len(p.s) && p.s[p.i] != '\'' {
			p.i++
		}
		if p.i >= len(p.s) {
			return value{}, fmt.Errorf("unterminated string")
		}
		s := p.s[start:p.i]
		p.i++
		return value{s: s, set: true}, nil
	}
	if isIdentStart(p.s[p.i]) {
		start := p.i
		for p.i < len(p.s) && (isIdent(p.s[p.i]) || p.s[p.i] == '.') {
			p.i++
		}
		word := p.s[start:p.i]
		p.skip()
		if p.i < len(p.s) && p.s[p.i] == '(' {
			p.i++
			var args []value
			for {
				p.skip()
				if p.i < len(p.s) && p.s[p.i] == ')' {
					p.i++
					break
				}
				arg, err := p.parseOr()
				if err != nil {
					return value{}, err
				}
				args = append(args, arg)
				p.skip()
				if p.i < len(p.s) && p.s[p.i] == ',' {
					p.i++
					continue
				}
				if p.i < len(p.s) && p.s[p.i] == ')' {
					p.i++
					break
				}
				return value{}, fmt.Errorf("expected , or ) in %s", word)
			}
			return p.call(word, args)
		}
		return p.lookup(word), nil
	}
	return value{}, fmt.Errorf("unexpected %q", p.s[p.i:])
}

func (p *parser) call(name string, args []value) (value, error) {
	switch name {
	case "always", "success":
		return value{s: "true", set: true}, nil
	case "failure", "cancelled":
		return value{s: "false", set: true}, nil
	case "startsWith":
		if len(args) != 2 {
			return value{}, fmt.Errorf("startsWith arity")
		}
		if strings.HasPrefix(args[0].s, args[1].s) {
			return value{s: "true", set: true}, nil
		}
		return value{s: "false", set: true}, nil
	case "endsWith":
		if len(args) != 2 {
			return value{}, fmt.Errorf("endsWith arity")
		}
		if strings.HasSuffix(args[0].s, args[1].s) {
			return value{s: "true", set: true}, nil
		}
		return value{s: "false", set: true}, nil
	case "contains":
		if len(args) != 2 {
			return value{}, fmt.Errorf("contains arity")
		}
		if strings.Contains(args[0].s, args[1].s) {
			return value{s: "true", set: true}, nil
		}
		return value{s: "false", set: true}, nil
	case "hashFiles", "fromJSON", "toJSON", "format":
		return value{s: "", set: true}, nil
	default:
		// Unknown call: not true, so a guard that requires it does not run.
		return value{s: "false", set: true}, nil
	}
}

func (p *parser) lookup(path string) value {
	ev := p.ev
	switch path {
	case "true":
		return value{s: "true", set: true}
	case "false":
		return value{s: "false", set: true}
	case "null":
		return value{s: "", set: true}
	case "github.event_name":
		return value{s: "pull_request", set: true}
	case "github.repository":
		if ev == nil {
			return value{}
		}
		return value{s: ev.repository, set: true}
	case "github.ref_name", "github.base_ref":
		if ev == nil {
			return value{}
		}
		return value{s: ev.baseRef, set: true}
	case "github.head_ref":
		return value{s: "attacker", set: true}
	case "github.event.pull_request.head.repo.full_name":
		return value{s: ev.headRepo, set: true}
	case "github.event.pull_request.head.repo.fork":
		if ev.fork {
			return value{s: "true", set: true}
		}
		return value{s: "false", set: true}
	case "github.event.pull_request.draft", "github.event.pull_request.merged":
		return value{s: "false", set: true}
	case "github.event.pull_request.user.login", "github.actor":
		return value{s: ev.author, set: true}
	case "github.event.pull_request.labels.*.name":
		return value{s: "", set: true}
	}
	if strings.HasPrefix(path, "needs.") {
		rest := strings.TrimPrefix(path, "needs.")
		job, leaf, ok := strings.Cut(rest, ".outputs.")
		if !ok {
			if strings.HasSuffix(rest, ".result") {
				return value{s: "success", set: true}
			}
			return value{s: "", set: true}
		}
		if ev != nil {
			for _, name := range ev.needsTrue[job] {
				if name == leaf {
					return value{s: "true", set: true}
				}
			}
		}
		return value{s: "false", set: true}
	}
	if strings.HasPrefix(path, "steps.") && p.outputs != nil {
		return value{s: exprValue(path, ev, p.outputs, nil), set: true}
	}
	return value{s: "", set: true}
}

func isIdentStart(b byte) bool {
	return b == '_' || unicode.IsLetter(rune(b))
}

func isIdent(b byte) bool {
	return b == '_' || b == '-' || unicode.IsLetter(rune(b)) || unicode.IsDigit(rune(b))
}

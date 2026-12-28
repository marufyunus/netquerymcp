// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Param is one input of a tool.
type Param struct {
	Name     string
	Type     string // string, integer, boolean or list
	About    string
	Required bool
	Default  any
	Choices  []string
	Also     []string // other names that models tend to use
	Min, Max int
}

// Args are inputs after checking.
type Args map[string]any

func (a Args) Str(name string) string {
	s, _ := a[name].(string)
	return s
}

func (a Args) Int(name string) int {
	n, _ := a[name].(int)
	return n
}

func (a Args) Bool(name string) bool {
	b, _ := a[name].(bool)
	return b
}

func (a Args) List(name string) []string {
	l, _ := a[name].([]string)
	return l
}

func (a Args) Timeout() time.Duration { return time.Duration(a.Int("timeout_seconds")) * time.Second }

func asString(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return strings.TrimSpace(v), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case int:
		return strconv.Itoa(v), true
	case bool:
		return strconv.FormatBool(v), true
	case []any:
		if len(v) == 1 {
			return asString(v[0])
		}
	}
	return "", false
}

// convert accepts what was meant, not only what was asked for: "443" for a
// number, one word for a list, "a, b" for two.
func (p Param) convert(v any) (any, error) {
	switch p.Type {
	case "list":
		var out []string
		items, ok := v.([]any)
		if !ok {
			items = []any{v}
		}
		for _, i := range items {
			s, ok := asString(i)
			if !ok {
				return nil, fmt.Errorf("%s has to be a list of words", p.Name)
			}
			for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
				out = append(out, x)
			}
		}
		if p.Max > 0 && len(out) > p.Max {
			return nil, fmt.Errorf("%s takes at most %d entries", p.Name, p.Max)
		}
		return out, nil
	case "integer":
		s, ok := asString(v)
		n, err := strconv.ParseFloat(s, 64)
		if !ok || err != nil {
			return nil, fmt.Errorf("%s has to be a number, not %v", p.Name, v)
		}
		if int(n) < p.Min || p.Max > 0 && int(n) > p.Max {
			return nil, fmt.Errorf("%s has to be from %d to %d", p.Name, p.Min, p.Max)
		}
		return int(n), nil
	case "boolean":
		s, _ := asString(v)
		switch strings.ToLower(s) {
		case "true", "yes", "1", "on":
			return true, nil
		case "false", "no", "0", "off", "":
			return false, nil
		}
		return nil, fmt.Errorf("%s has to be true or false", p.Name)
	}
	s, ok := asString(v)
	if !ok {
		return nil, fmt.Errorf("%s has to be a single text", p.Name)
	}
	if len(p.Choices) > 0 && s != "" {
		for _, c := range p.Choices {
			if strings.EqualFold(c, s) {
				return c, nil
			}
		}
		return nil, fmt.Errorf("%s has to be one of: %s", p.Name, strings.Join(p.Choices, ", "))
	}
	return s, nil
}

func (t *Tool) check(in map[string]any) (Args, error) {
	out := Args{}
	names := map[string]Param{}
	var known []string
	for _, p := range t.Params {
		names[p.Name] = p
		known = append(known, p.Name)
	}
	for _, p := range t.Params { // a real name wins over another meaning of it
		for _, a := range p.Also {
			if _, taken := names[a]; !taken {
				names[a] = p
			}
		}
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p, ok := names[strings.ToLower(k)]
		if !ok {
			return nil, fmt.Errorf("%s has no input called %q. It takes: %s", t.Name, k, strings.Join(known, ", "))
		}
		if in[k] == nil {
			continue
		}
		v, err := p.convert(in[k])
		if err != nil {
			return nil, err
		}
		if s, isText := v.(string); isText && s == "" {
			continue
		}
		if _, twice := out[p.Name]; twice && k != p.Name {
			continue
		}
		out[p.Name] = v
	}
	for _, p := range t.Params {
		if l, isList := out[p.Name].([]string); isList && len(l) == 0 {
			delete(out, p.Name)
		}
		if _, ok := out[p.Name]; !ok {
			if p.Required {
				return nil, fmt.Errorf("%s needs %q: %s", t.Name, p.Name, p.About)
			}
			if p.Default != nil {
				out[p.Name] = p.Default
			}
		}
	}
	return out, nil
}

// Schema describes the inputs in the way MCP wants.
func (t *Tool) Schema() map[string]any {
	properties := map[string]any{}
	required := []string{}
	for _, p := range t.Params {
		about := p.About
		x := map[string]any{"type": p.Type, "description": about}
		if p.Type == "list" {
			x["type"], x["items"] = "array", map[string]any{"type": "string"}
		}
		if p.Default != nil {
			x["default"] = p.Default
		}
		if len(p.Choices) > 0 {
			x["enum"] = p.Choices
		}
		if p.Type == "integer" && p.Max > 0 {
			x["minimum"], x["maximum"] = p.Min, p.Max
		}
		properties[p.Name] = x
		if p.Required {
			required = append(required, p.Name)
		}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}

func readPorts(list []string) ([]int, error) {
	var out []int
	for _, x := range list {
		from, to, isRange := strings.Cut(x, "-")
		a, err := strconv.Atoi(from)
		b := a
		if isRange && err == nil {
			b, err = strconv.Atoi(to)
		}
		if err != nil || a < 1 || b > 65535 || b < a {
			return nil, fmt.Errorf("%q is not a port or a range such as 8000-8010", x)
		}
		for ; a <= b; a++ {
			if out = append(out, a); len(out) > 100 {
				return nil, fmt.Errorf("at most 100 ports can be tested at once")
			}
		}
	}
	return out, nil
}

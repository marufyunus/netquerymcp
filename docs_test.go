// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/marufyunus/netquerymcp/internal/policy"
	"github.com/marufyunus/netquerymcp/internal/tools"
)

// TestReference keeps docs/tests.md in step with the program. Run it with
// UPDATE=1 to write the file again.
func TestReference(t *testing.T) {
	logins := map[string]policy.Login{}
	for _, use := range []string{"radius", "tacacs", "ldap", "snmp"} {
		logins["lab-"+use] = policy.Login{For: use, Servers: []string{"any"}}
	}
	set, err := tools.New(policy.New(&policy.Config{Allow: []string{"any"}, Logins: logins, Services: map[string]policy.Service{"x": {Test: "ping", Args: map[string]any{"target": "x"}}}}))
	if err != nil {
		t.Fatal(err)
	}
	b := strings.Builder{}
	b.WriteString("# All tests\n\nThis is what an agent sees. `radius_login`, `tacacs_login` and `snmp_read` only show up when the configuration has a\n[login](setup.md#logins) for them, and `check_services` when it has [services](setup.md#services).\n")
	for _, x := range set.List {
		about := strings.Replace(x.About, "Tests all 1 services", "Tests all services", 1)
		fmt.Fprintf(&b, "\n## %s\n\n%s\n", x.Name, about)
		if len(x.Params) == 0 {
			continue
		}
		b.WriteString("\n| Input | | |\n|---|---|---|\n")
		for _, p := range x.Params {
			kind := p.Type
			switch {
			case p.Required:
				kind += ", required"
			case p.Default != nil:
				kind += fmt.Sprintf(", normally %v", p.Default)
			}
			about := p.About
			if len(p.Choices) > 0 && p.Name != "login" {
				about += ". One of: " + strings.Join(p.Choices, ", ")
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n", p.Name, kind, about)
		}
	}
	if os.Getenv("UPDATE") != "" {
		if err := os.WriteFile("docs/tests.md", []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if old, _ := os.ReadFile("docs/tests.md"); strings.ReplaceAll(string(old), "\r\n", "\n") != b.String() {
		t.Error("docs/tests.md is out of date. Run: UPDATE=1 go test -run TestReference .")
	}
}

// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/marufyunus/netquerymcp/internal/lab"
)

// TestDiagnose looks at a machine behind two routers from inside its network.
func TestDiagnose(t *testing.T) {
	lab.Need(t)
	client, r1, server := lab.New(t, "client", false), lab.New(t, "r1", true), lab.New(t, "server", false)
	lab.Link(client, r1, "192.0.2.2/24", "192.0.2.1/24", 1500)
	lab.Link(r1, server, "198.51.100.1/24", "198.51.100.2/24", 1500)
	client.Route("0.0.0.0/0", "192.0.2.1")
	server.Route("0.0.0.0/0", "198.51.100.1")
	p := setup(t, `{"allow": ["any"]}`)
	server.Do(func() error {
		l, err := net.Listen("tcp", "0.0.0.0:80")
		if err != nil {
			return err
		}
		t.Cleanup(func() { l.Close() })
		go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "<title>Hi</title>") }))
		return nil
	})
	look := func(words string, args ...string) {
		t.Helper()
		out, _ := client.Command(program, append([]string{"test", "diagnose", "--config", p.file, "target=198.51.100.2", "timeout=1"}, args...)...).CombinedOutput()
		t.Logf("%s", out)
		for _, w := range strings.Split(words, "|") {
			if !strings.Contains(string(out), w) {
				t.Errorf("%q is missing from: %s", w, out)
			}
		}
	}
	look("OK: 198.51.100.2 works|80 (http)|answers with 200")
	look("OK: Port 80 on 198.51.100.2 works", "port=80")
	look("is up, but port 8001 is closed|Nothing listens", "port=8001")
	server.Firewall("chain i {\ntype filter hook input priority 0;\ntcp dport 8000 drop;\n}")
	look("is up, but port 8000 gives no answer|a firewall probably drops", "port=8000")
	server.Firewall("chain j {\ntype filter hook input priority 0;\nicmp type echo-request drop;\n}")
	look("does not answer at all|The last router that answers is 192.0.2.1", "port=8000")
}

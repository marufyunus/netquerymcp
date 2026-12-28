// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/marufyunus/netquerymcp/internal/lab"
)

// TestNetwork builds client - r1 - r2 - server out of namespaces.
func TestNetwork(t *testing.T) {
	lab.Need(t)
	client, r1, r2, server := lab.New(t, "client", false), lab.New(t, "r1", true), lab.New(t, "r2", true), lab.New(t, "server", false)
	lab.Link(client, r1, "192.0.2.2/24", "192.0.2.1/24", 1500)
	lab.Link(r1, r2, "10.0.0.1/24", "10.0.0.2/24", 1400)
	lab.Link(r2, server, "198.51.100.1/24", "198.51.100.2/24", 1500)
	client.Route("0.0.0.0/0", "192.0.2.1")
	server.Route("0.0.0.0/0", "198.51.100.1")
	r1.Route("198.51.100.0/24", "10.0.0.2")
	r2.Route("192.0.2.0/24", "10.0.0.1")
	p := prober(nil)
	p.Guard.Allow = []string{"any"}
	run := func(f func() (*Result, error)) (r *Result, err error) {
		client.Do(func() error { r, err = f(); return nil })
		return
	}
	const far = "198.51.100.2"
	r, err := run(func() (*Result, error) { return p.Ping(bg, far, 3, 84, wait) })
	want(t, r, err, true, "answers in")
	r, err = run(func() (*Result, error) { return p.Trace(bg, far, 30, false, wait) })
	want(t, r, err, true, "is 3 hops away")
	if s := fmt.Sprint(r.Facts); !strings.Contains(s, "192.0.2.1") || !strings.Contains(s, "10.0.0.2") {
		t.Error(s)
	}
	r, err = run(func() (*Result, error) { return p.MTU(bg, far, 1500, wait/3) })
	want(t, r, err, false, "up to 1400 bytes", "192.0.2.1 reports a limit of 1400")
	r, err = run(func() (*Result, error) { return p.MTU(bg, far, 1400, wait/3) })
	want(t, r, err, true, "up to 1400 bytes")
	r, err = run(func() (*Result, error) { return p.Trace(bg, "198.51.100.9", 30, false, wait/3) })
	want(t, r, err, false, "ends after 10.0.0.2")
	r, err = run(func() (*Result, error) { return p.Ping(bg, "203.0.113.9", 2, 84, wait) })
	want(t, r, err, false, "cannot be reached", "says 192.0.2.1")
	// Two DHCP servers on the network of the client, one of them unknown.
	r1.Do(func() error {
		c, err := net.ListenPacket("udp4", "0.0.0.0:67")
		if err != nil {
			return err
		}
		t.Cleanup(func() { c.Close() })
		go func() {
			b := make([]byte, 2000)
			for {
				n, _, err := c.ReadFrom(b)
				if err != nil {
					return
				}
				for i, who := range []string{"192.0.2.1", "192.0.2.66"} {
					c.WriteTo(dhcpServer(who, byte(i+1))(b[:n]), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 255), Port: 68})
				}
			}
		}()
		return nil
	})
	r, err = run(func() (*Result, error) { return p.DHCP(bg, DHCPOptions{Timeout: 2 * wait}) })
	want(t, r, err, true, "2 DHCP servers answer: 192.0.2.1, 192.0.2.66")
	r, err = run(func() (*Result, error) { return p.DHCP(bg, DHCPOptions{Expect: "192.0.2.1", Timeout: 2 * wait}) })
	want(t, r, err, false, "unexpected DHCP server answers: 192.0.2.66", "snooping")
}

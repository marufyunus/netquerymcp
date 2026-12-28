// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marufyunus/netquerymcp/internal/policy"
)

const (
	hopSilent = iota
	hopReply
	hopPassing // a router on the way
	hopUnreachable
	hopTooBig
)

type hop struct {
	kind int
	from netip.Addr
	rtt  time.Duration
	mtu  int
	note string
}

var unreachableCodes = map[byte]string{0: "the network cannot be reached", 1: "the machine cannot be reached", 2: "the protocol is refused", 3: "the port is closed",
	9: "a filter forbids this network", 10: "a filter forbids this machine", 13: "a firewall rejects it"}

type pinged struct {
	sent, back       int
	least, most, sum time.Duration
	note             string
	from             netip.Addr
}

func pingMany(ctx context.Context, ip netip.Addr, count, size int, timeout time.Duration) (s pinged, err error) {
	p, err := newPinger()
	if err != nil {
		return s, err
	}
	defer p.Close()
	for i := range count {
		if ctx.Err() != nil {
			break
		}
		if i > 0 {
			time.Sleep(200 * time.Millisecond)
		}
		h := p.echo(ip, 64, size, timeout)
		s.sent++
		switch h.kind {
		case hopReply:
			s.back++
			s.sum += h.rtt
			s.most = max(s.most, h.rtt)
			if s.least == 0 || h.rtt < s.least {
				s.least = h.rtt
			}
		case hopUnreachable:
			s.note, s.from = h.note, h.from
		case hopTooBig:
			s.note = "the packets are too big for the path"
		}
	}
	return s, nil
}

// Ping measures loss and delay.
func (p *Prober) Ping(ctx context.Context, host string, count, size int, timeout time.Duration) (*Result, error) {
	t, err := p.find4(ctx, host)
	if err != nil {
		return nil, err
	}
	s, err := pingMany(ctx, t.IP, count, size, timeout)
	if err != nil {
		return nil, err
	}
	r := &Result{OK: s.back == s.sent}
	r.Facts.Add("address", t.IP.String())
	r.Facts.Add("sent", s.sent)
	r.Facts.Add("received", s.back)
	if s.back > 0 {
		average := s.sum / time.Duration(s.back)
		r.Facts.Add("ms", map[string]float64{"min": ms(s.least), "avg": ms(average), "max": ms(s.most)})
		r.Summary = fmt.Sprintf("%s answers in %s", t, span(average))
	}
	switch {
	case s.back == 0 && s.note != "":
		r.Summary = fmt.Sprintf("%s cannot be reached", t)
		r.Why = strings.ToUpper(s.note[:1]) + s.note[1:]
		if s.from.IsValid() {
			r.Why += ", says " + s.from.String()
		}
		r.Next = "Use trace_path with target=" + t.Host
	case s.back == 0:
		r.Summary = fmt.Sprintf("%s does not answer to ping", t)
		r.Why = "The machine may be off, or a firewall blocks ping. Many machines work fine and ignore ping"
		r.Next = "Use diagnose with target=" + t.Host + " and the port of the service"
	case s.back < s.sent:
		r.Summary += fmt.Sprintf(", but %d of %d packets got lost", s.sent-s.back, s.sent)
		r.Why = "A link on the way may be overloaded or faulty"
		r.Next = "Use trace_path with target=" + t.Host
	}
	return r, nil
}

type step struct {
	Hop     int     `json:"hop"`
	Address string  `json:"address"`
	Name    string  `json:"name,omitempty"`
	Ms      float64 `json:"ms,omitempty"`
	Note    string  `json:"note,omitempty"`
}

// tracePath returns the routers on the way, and whether the end answered.
func tracePath(ctx context.Context, ip netip.Addr, most int, timeout time.Duration) (steps []step, reached bool, err error) {
	p, err := newPinger()
	if err != nil {
		return nil, false, err
	}
	defer p.Close()
	quiet := 0
	for ttl := 1; ttl <= most && ctx.Err() == nil; ttl++ {
		var h hop
		for range 2 {
			if h = p.echo(ip, ttl, 60, timeout); h.kind != hopSilent {
				break
			}
		}
		s := step{Hop: ttl, Address: "no answer"}
		if h.kind != hopSilent {
			quiet = 0
			s.Ms, s.Note = ms(h.rtt), h.note
			if h.from.IsValid() {
				s.Address = h.from.String()
			}
		} else {
			quiet++
		}
		steps = append(steps, s)
		if h.kind == hopReply {
			return steps, true, nil
		}
		if h.kind == hopUnreachable || quiet >= 5 {
			break
		}
	}
	for len(steps) > 1 && steps[len(steps)-1].Address == "no answer" && steps[len(steps)-2].Address == "no answer" {
		steps = steps[:len(steps)-1]
	}
	return steps, false, nil
}

// Trace shows the way to a machine.
func (p *Prober) Trace(ctx context.Context, host string, most int, names bool, timeout time.Duration) (*Result, error) {
	t, err := p.find4(ctx, host)
	if err != nil {
		return nil, err
	}
	steps, reached, err := tracePath(ctx, t.IP, most, timeout)
	if err != nil {
		return nil, err
	}
	if names {
		var wg sync.WaitGroup
		for i := range steps {
			if ip, err := netip.ParseAddr(steps[i].Address); err == nil {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for _, s := range p.dnsServers() {
						if at, err := netip.ParseAddr(s); err == nil {
							if a, err := p.query(ctx, netip.AddrPortFrom(at, 53), reverseName(ip), 12, false, time.Second); err == nil && len(a.answers) > 0 {
								steps[i].Name = strings.TrimSuffix(a.answers[0].value, ".")
							}
							return
						}
					}
				}()
			}
		}
		wg.Wait()
	}
	r := &Result{OK: reached}
	r.Facts.Add("address", t.IP.String())
	r.Facts.Add("path", steps)
	if reached {
		r.Summary = fmt.Sprintf("%s is %d hops away and answers in %.2f ms", t, len(steps), steps[len(steps)-1].Ms)
		return r, nil
	}
	last := "the test server itself"
	for _, s := range steps {
		if s.Address != "no answer" {
			last = s.Address
		}
	}
	r.Summary = fmt.Sprintf("The path to %s ends after %s", t, last)
	if n := len(steps); n > 0 && steps[n-1].Note != "" {
		r.Why = strings.ToUpper(steps[n-1].Note[:1]) + steps[n-1].Note[1:]
	} else {
		r.Why = "The next router or the machine itself does not answer to ping. The service can still work"
		r.Next = "Use diagnose with target=" + t.Host + " and the port of the service"
	}
	return r, nil
}

// MTU finds the largest packet that gets through in one piece.
func (p *Prober) MTU(ctx context.Context, host string, expect int, timeout time.Duration) (*Result, error) {
	t, err := p.find4(ctx, host)
	if err != nil {
		return nil, err
	}
	g, err := newPinger()
	if err != nil {
		return nil, err
	}
	defer g.Close()
	told := 0
	var by netip.Addr
	fits := func(size int) bool {
		for range 3 {
			h := g.echo(t.IP, 64, size, timeout)
			if h.kind == hopReply {
				return true
			}
			if h.kind == hopTooBig {
				if h.from.IsValid() {
					told, by = h.mtu, h.from
				}
				return false
			}
		}
		return false
	}
	if !fits(68) {
		return bad("This test needs a machine that answers to ping", "%s does not answer to ping, so the packet size cannot be measured", t).next("Use another machine on the same network"), nil
	}
	low, high := 68, max(expect, 9000)+1
	for _, guess := range []int{expect, 1500} { // the usual cases first
		if guess > low && guess < high {
			if fits(guess) {
				low = guess
				if !fits(guess + 1) {
					high = guess + 1
				}
			} else {
				high = guess
			}
		}
	}
	for high-low > 1 && ctx.Err() == nil {
		if mid := (low + high) / 2; fits(mid) {
			low = mid
		} else {
			high = mid
		}
	}
	r := &Result{OK: low >= expect}
	r.Facts.Add("address", t.IP.String())
	r.Facts.Add("largest_packet", low)
	r.Summary = fmt.Sprintf("Packets of up to %d bytes reach %s in one piece", low, t)
	if !r.OK {
		r.Summary += fmt.Sprintf(", but %d was expected", expect)
		r.Why = "A tunnel, VPN or link on the way has a smaller limit, and nothing reports it. Large transfers may hang while small ones work"
		if by.IsValid() {
			r.Facts.Add("reported_by", by.String())
			r.Why = fmt.Sprintf("%s reports a limit of %d bytes. Connections adapt to it as long as such reports get through", by, told)
		}
		r.Next = "Raise the MTU on the way, or lower the MSS on the tunnel"
	}
	return r, nil
}

var portNames = map[int]string{21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 49: "tacacs", 53: "dns", 80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
	179: "bgp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "submission", 636: "ldaps", 830: "netconf", 902: "esxi", 993: "imaps", 1433: "mssql", 1521: "oracle", 2049: "nfs", 3306: "mysql", 3389: "rdp",
	5060: "sip", 5432: "postgresql", 5900: "vnc", 5985: "winrm", 5986: "winrm-tls", 6379: "redis", 8006: "proxmox", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 32767: "junos-api"}

type portView struct {
	Port    int     `json:"port"`
	State   string  `json:"state"`
	Service string  `json:"service,omitempty"`
	Ms      float64 `json:"ms,omitempty"`
}

func (p *Prober) knock(ctx context.Context, t policy.Target, ports []int, timeout time.Duration) []portView {
	out := make([]portView, len(ports))
	var wg sync.WaitGroup
	slots := make(chan bool, 25)
	for i, port := range ports {
		wg.Add(1)
		slots <- true
		go func() {
			defer func() { <-slots; wg.Done() }()
			start := time.Now()
			c, err := p.dial(ctx, "tcp", t, port, timeout)
			out[i] = portView{Port: port, Service: portNames[port], State: "open"}
			if err == nil {
				out[i].Ms = ms(time.Since(start))
				c.Close()
				return
			}
			out[i].State = map[string]string{refused: "closed", silent: "no answer", noRoute: "no route"}[kindOf(err)]
			if out[i].State == "" {
				out[i].State = clean(err.Error(), 80)
			}
		}()
	}
	wg.Wait()
	return out
}

// Ports tells which TCP ports accept connections.
func (p *Prober) Ports(ctx context.Context, host string, ports []int, timeout time.Duration) (*Result, error) {
	t, err := p.find(ctx, host)
	if err != nil {
		return nil, err
	}
	views := p.knock(ctx, t, ports, timeout)
	groups := map[string][]string{}
	for _, v := range views {
		name := strconv.Itoa(v.Port)
		if v.Service != "" {
			name += " (" + v.Service + ")"
		}
		groups[v.State] = append(groups[v.State], name)
	}
	var parts, states []string
	for s := range groups {
		states = append(states, s)
	}
	sort.Slice(states, func(i, j int) bool { return states[i] == "open" || states[j] != "open" && states[i] < states[j] })
	for _, s := range states {
		parts = append(parts, s+": "+strings.Join(groups[s], ", "))
	}
	r := &Result{OK: len(groups["open"]) == len(ports), Summary: fmt.Sprintf("Ports on %s are %s", t, strings.Join(parts, "; "))}
	r.Facts.Add("address", t.IP.String())
	r.Facts.Add("ports", views)
	switch {
	case r.OK:
	case len(groups["closed"]) > 0 && len(groups["no answer"]) > 0:
		r.Why = "Closed means that the machine refuses, so nothing listens there. No answer usually means that a firewall drops it"
	case len(groups["closed"]) > 0:
		r.Why = "The machine is up. Nothing listens on the closed ports, or a firewall rejects them"
	case len(groups["no answer"]) > 0:
		r.Why = "Usually a firewall drops the packets, or the machine is off"
		if len(groups["open"]) > 0 {
			r.Why = "The machine is up, so a firewall probably drops the packets"
		}
	}
	return r, nil
}

var usual = []int{22, 25, 53, 80, 88, 135, 389, 443, 445, 636, 830, 3389, 5985, 8006, 8080, 8443}

// Diagnose finds out how far a connection gets, and tests the service.
func (p *Prober) Diagnose(ctx context.Context, host string, port int, timeout time.Duration) (*Result, error) {
	type stage struct {
		Step   string `json:"step"`
		OK     bool   `json:"ok"`
		Result string `json:"result"`
	}
	var stages []stage
	r := &Result{}
	add := func(name string, ok bool, format string, a ...any) {
		stages = append(stages, stage{name, ok, fmt.Sprintf(format, a...)})
	}
	done := func() (*Result, error) {
		r.Facts.Add("steps", stages)
		return r, nil
	}
	t, err := p.find(ctx, host)
	if err != nil {
		return nil, err
	}
	if t.Host != t.IP.String() {
		add("name", true, "%s is %s", t.Host, t.IP)
	}
	alive := false
	if t.IP.Is4() {
		if s, err := pingMany(ctx, t.IP, 3, 84, min(timeout, time.Second)); err == nil {
			alive = s.back > 0
			switch {
			case s.back == s.sent:
				add("ping", true, "answers in %s", span(s.sum/time.Duration(s.back)))
			case s.back > 0:
				add("ping", false, "%d of %d packets got lost", s.sent-s.back, s.sent)
			case s.note != "":
				add("ping", false, "%s", s.note)
			default:
				add("ping", false, "no answer, which many machines do on purpose")
			}
		}
	}
	ports := usual
	if port != 0 {
		ports = []int{port}
	}
	var open []int
	views := p.knock(ctx, t, ports, timeout)
	for _, v := range views {
		if v.State == "open" {
			open = append(open, v.Port)
		}
		alive = alive || v.State == "open" || v.State == "closed"
	}
	if port != 0 {
		add("port", len(open) > 0, "%d/tcp is %s", port, map[bool]string{true: "open", false: views[0].State}[len(open) > 0])
	} else if len(open) > 0 {
		var names []string
		for _, o := range open {
			names = append(names, fmt.Sprintf("%d (%s)", o, portNames[o]))
		}
		add("ports", true, "open among the usual ones: %s", strings.Join(names, ", "))
	} else {
		add("ports", false, "none of the %d usual ports is open", len(usual))
	}
	if len(open) == 0 {
		if !alive {
			r.Summary = fmt.Sprintf("%s does not answer at all", t)
			r.Why = "The machine is off, the address is wrong, or a firewall drops everything from the test server"
			if t.IP.Is4() {
				if way, _, err := tracePath(ctx, t.IP, 20, 700*time.Millisecond); err == nil && len(way) > 0 {
					last := ""
					for _, w := range way {
						if w.Address != "no answer" {
							last = w.Address
						}
					}
					if last != "" {
						add("path", false, "the last router that answers is %s", last)
						r.Why += ". The last router that answers is " + last
					} else {
						add("path", false, "no router on the way answers")
					}
				}
			}
			return done()
		}
		r.Summary = fmt.Sprintf("%s is up, but no usual port is open", t)
		r.Why = "Give the port of the service in \"port\" to test it"
		if port != 0 {
			r.Summary = fmt.Sprintf("%s is up, but port %d %s", t, port, map[bool]string{true: "gives no answer", false: "is " + views[0].State}[views[0].State == "no answer"])
			r.Why = "Nothing listens on this port, or a firewall rejects it"
			if views[0].State == "no answer" {
				r.Why = "The machine is up, so a firewall probably drops packets to this port"
			}
			r.Next = "Check on the server that the service runs, and its firewall"
		}
		return done()
	}
	r.OK = true
	for _, o := range open {
		var x *Result
		var err error
		switch o {
		case 443, 636, 8443, 8006, 5986, 993, 465:
			x, err = p.TLS(ctx, host, o, "", 14, timeout)
			if o == 443 && err == nil && x.OK {
				add("tls", true, "%s", x.Summary)
				x, err = p.HTTP(ctx, HTTPOptions{URL: "https://" + t.Host, Timeout: timeout})
			}
		case 80, 8080:
			x, err = p.HTTP(ctx, HTTPOptions{URL: fmt.Sprintf("http://%s", hostPort(t.Host, o)), Timeout: timeout})
		case 22:
			x, err = p.SSH(ctx, host, o, timeout)
		case 25, 587:
			x, err = p.SMTP(ctx, host, o, "", timeout)
		case 389:
			x, err = p.LDAP(ctx, LDAPOptions{Server: host, Port: o, Timeout: timeout})
		default:
			continue
		}
		if err != nil {
			continue
		}
		name := portNames[o]
		add(name, x.OK, "%s", x.Summary)
		if !x.OK && r.OK {
			r.OK, r.Summary, r.Why, r.Next = false, x.Summary, x.Why, x.Next
		}
	}
	if r.OK {
		r.Summary = fmt.Sprintf("%s works", t)
		if port != 0 {
			r.Summary = fmt.Sprintf("Port %d on %s works", port, t)
		}
	}
	return done()
}

func hostPort(host string, port int) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(port)
}

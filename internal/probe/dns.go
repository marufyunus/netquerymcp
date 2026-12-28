// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

var dnsTypes = map[string]uint16{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33,
	"DS": 43, "RRSIG": 46, "DNSKEY": 48, "HTTPS": 65, "CAA": 257}

func typeName(t uint16) string {
	for n, v := range dnsTypes {
		if v == t {
			return n
		}
	}
	return "TYPE" + strconv.Itoa(int(t))
}

var dnsCodes = map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH"}

type record struct {
	name  string
	typ   uint16
	ttl   uint32
	value string
}

type dnsAnswer struct {
	code      int
	auth      bool // the server owns the zone
	verified  bool // DNSSEC was checked by the server
	recursion bool
	truncated bool
	answers   []record
	authority []record
	took      time.Duration
}

func packName(name string) ([]byte, error) {
	var b []byte
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if label == "" || len(label) > 63 {
				return nil, fmt.Errorf("%q is not a valid DNS name", name)
			}
			b = append(append(b, byte(len(label))), label...)
		}
	}
	if len(b) > 253 {
		return nil, fmt.Errorf("the name is too long")
	}
	return append(b, 0), nil
}

var errDNS = errors.New("the DNS answer is damaged")

func readName(msg []byte, at int) (string, int, error) {
	var parts []string
	end, jumps := -1, 0
	for {
		if at >= len(msg) {
			return "", 0, errDNS
		}
		n := int(msg[at])
		switch {
		case n == 0:
			if end < 0 {
				end = at + 1
			}
			return strings.Join(parts, ".") + ".", end, nil
		case n&0xc0 == 0xc0:
			if at+1 >= len(msg) || jumps > 30 {
				return "", 0, errDNS
			}
			if end < 0 {
				end = at + 2
			}
			at = (n&0x3f)<<8 | int(msg[at+1])
			jumps++
		case n < 64 && at+1+n <= len(msg):
			parts = append(parts, string(msg[at+1:at+1+n]))
			at += 1 + n
		default:
			return "", 0, errDNS
		}
	}
}

func readRecords(msg []byte, at, count int) (out []record, _ int, err error) {
	for range count {
		var r record
		if r.name, at, err = readName(msg, at); err != nil {
			return nil, 0, err
		}
		if at+10 > len(msg) {
			return nil, 0, errDNS
		}
		r.typ = binary.BigEndian.Uint16(msg[at:])
		r.ttl = binary.BigEndian.Uint32(msg[at+4:])
		n := int(binary.BigEndian.Uint16(msg[at+8:]))
		at += 10
		if at+n > len(msg) {
			return nil, 0, errDNS
		}
		d := msg[at : at+n]
		host := func(skip int) string { h, _, _ := readName(msg, at+skip); return h }
		switch {
		case r.typ == 1 && n == 4, r.typ == 28 && n == 16:
			ip, _ := netip.AddrFromSlice(d)
			r.value = ip.String()
		case r.typ == 2 || r.typ == 5 || r.typ == 12:
			r.value = host(0)
		case r.typ == 15 && n > 2:
			r.value = fmt.Sprintf("%d %s", binary.BigEndian.Uint16(d), host(2))
		case r.typ == 33 && n > 6:
			r.value = fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:]), binary.BigEndian.Uint16(d[4:]), host(6))
		case r.typ == 16:
			for i := 0; i < n && i+1+int(d[i]) <= n; i += 1 + int(d[i]) {
				r.value += string(d[i+1 : i+1+int(d[i])])
			}
		case r.typ == 6:
			m, next, e1 := readName(msg, at)
			a, next, e2 := readName(msg, max(next, 0))
			if e1 == nil && e2 == nil && next+20 <= len(msg) {
				r.value = fmt.Sprintf("%s %s serial %d", m, a, binary.BigEndian.Uint32(msg[next:]))
			}
		case r.typ == 257 && n > 2 && 2+int(d[1]) <= n:
			r.value = fmt.Sprintf("%d %s %s", d[0], d[2:2+d[1]], d[2+int(d[1]):])
		case r.typ == 43 && n > 4:
			r.value = fmt.Sprintf("key %d algorithm %d digest %d %s", binary.BigEndian.Uint16(d), d[2], d[3], hex.EncodeToString(d[4:]))
		case r.typ == 48 && n > 4:
			r.value = fmt.Sprintf("flags %d algorithm %d, %d bytes", binary.BigEndian.Uint16(d), d[3], n-4)
		case r.typ == 46 && n > 18:
			r.value = fmt.Sprintf("signs %s until %s", typeName(binary.BigEndian.Uint16(d)), time.Unix(int64(binary.BigEndian.Uint32(d[8:])), 0).UTC().Format(time.DateOnly))
		default:
			r.value = hex.EncodeToString(d[:min(n, 64)])
		}
		r.value = clean(r.value, 1000)
		at += n
		out = append(out, r)
	}
	return out, at, nil
}

func (p *Prober) query(ctx context.Context, addr netip.AddrPort, name string, typ uint16, unchecked bool, timeout time.Duration) (*dnsAnswer, error) {
	q, err := packName(name)
	if err != nil {
		return nil, err
	}
	id := random(2)
	flags := byte(0x20) // ask for the DNSSEC verdict
	if unchecked {
		flags = 0x10
	}
	msg := append(append([]byte{}, id...), 0x01, flags, 0, 1, 0, 0, 0, 0, 0, 1)
	msg = append(append(msg, q...), byte(typ>>8), byte(typ), 0, 1)
	msg = append(msg, 0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0) // EDNS: 1232 bytes, DNSSEC records welcome
	fits := func(b []byte) bool { return len(b) >= 12 && b[0] == id[0] && b[1] == id[1] && b[2]&0x80 != 0 }
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "udp", addr.String())
	if err != nil {
		return nil, err
	}
	hearRefusals(c)
	defer c.Close()
	b, took, err := ask(c, msg, timeout, fits)
	if err != nil {
		return nil, err
	}
	cut := b[2]&0x02 != 0
	if cut { // too long for UDP
		start := time.Now()
		t, err := d.DialContext(ctx, "tcp", addr.String())
		if err != nil {
			return &dnsAnswer{truncated: true, took: took}, nil
		}
		defer t.Close()
		t.SetDeadline(time.Now().Add(timeout))
		t.Write(append([]byte{byte(len(msg) >> 8), byte(len(msg))}, msg...))
		head := make([]byte, 2)
		if _, err := io.ReadFull(t, head); err != nil {
			return &dnsAnswer{truncated: true, took: took}, nil
		}
		b = make([]byte, binary.BigEndian.Uint16(head))
		if _, err := io.ReadFull(t, b); err != nil || !fits(b) {
			return &dnsAnswer{truncated: true, took: took}, nil
		}
		took += time.Since(start)
	}
	a := &dnsAnswer{code: int(b[3] & 15), auth: b[2]&4 != 0, recursion: b[3]&0x80 != 0, verified: b[3]&0x20 != 0, took: took}
	at := 12
	for range binary.BigEndian.Uint16(b[4:]) {
		if _, at, err = readName(b, at); err != nil {
			return nil, err
		}
		at += 4
	}
	if a.answers, at, err = readRecords(b, at, int(binary.BigEndian.Uint16(b[6:]))); err != nil {
		return nil, err
	}
	a.authority, _, err = readRecords(b, at, int(binary.BigEndian.Uint16(b[8:])))
	return a, err
}

// systemDNS lists the DNS servers of this machine.
func systemDNS() (out []string) {
	raw, _ := os.ReadFile("/etc/resolv.conf")
	for _, l := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

func (p *Prober) dnsServers() []string {
	if len(p.Guard.DNSServers) > 0 {
		return p.Guard.DNSServers
	}
	return systemDNS()
}

func reverseName(ip netip.Addr) string {
	var b strings.Builder
	raw := ip.AsSlice()
	for i := len(raw) - 1; i >= 0; i-- {
		if ip.Is4() {
			fmt.Fprintf(&b, "%d.", raw[i])
		} else {
			fmt.Fprintf(&b, "%x.%x.", raw[i]&15, raw[i]>>4)
		}
	}
	if ip.Is4() {
		return b.String() + "in-addr.arpa"
	}
	return b.String() + "ip6.arpa"
}

// DNSOptions are the inputs of DNS.
type DNSOptions struct {
	Name    string
	Type    string
	Servers []string
	Expect  string
	Timeout time.Duration
}

// DNS asks one or more servers and compares what they say.
func (p *Prober) DNS(ctx context.Context, o DNSOptions) (*Result, error) {
	name, kind := strings.TrimSpace(o.Name), strings.ToUpper(strings.TrimSpace(o.Type))
	if ip, err := netip.ParseAddr(name); err == nil {
		name, kind = reverseName(ip.Unmap()), "PTR"
	}
	if kind == "" {
		kind = "A"
	}
	typ, ok := dnsTypes[kind]
	if !ok {
		var all []string
		for n := range dnsTypes {
			all = append(all, n)
		}
		sort.Strings(all)
		return nil, fmt.Errorf("type %q is not known. Use one of: %s", kind, strings.Join(all, ", "))
	}
	servers, given := o.Servers, true
	if len(servers) == 0 {
		servers, given = p.dnsServers(), false
		if len(servers) == 0 {
			return nil, fmt.Errorf("give a DNS server in \"servers\": this machine has none that can be read")
		}
	}
	type view struct {
		Server  string   `json:"server"`
		Status  string   `json:"status"`
		Records []string `json:"records,omitempty"`
		TTL     uint32   `json:"ttl,omitempty"`
		Ms      float64  `json:"ms,omitempty"`
		Note    string   `json:"note,omitempty"`
		key     string
	}
	views := make([]view, 0, len(servers))
	r := &Result{OK: true}
	answered := 0
	for _, s := range servers {
		host, port := s, 53
		if h, x, err := net.SplitHostPort(s); err == nil {
			host = h
			port, _ = strconv.Atoi(x)
		}
		v := view{Server: s}
		ip, err := netip.ParseAddr(host)
		if given || err != nil { // the servers of this machine itself are always allowed
			t, err := p.find(ctx, host)
			if err != nil {
				return nil, err
			}
			ip = t.IP
		}
		a, err := p.query(ctx, netip.AddrPortFrom(ip, uint16(port)), name, typ, false, o.Timeout)
		if err != nil {
			v.Status = kindOf(err)
			v.Note = map[string]string{silent: "no answer: a firewall drops it, or no DNS server runs there", refused: "no DNS server listens there", noRoute: "there is no route to it"}[v.Status]
			if v.Note == "" {
				v.Note = clean(err.Error(), 200)
			}
			v.key = "unreachable"
			r.OK = false
			views = append(views, v)
			continue
		}
		answered++
		v.Status, v.Ms = dnsCodes[a.code], ms(a.took)
		if v.Status == "" {
			v.Status = "code " + strconv.Itoa(a.code)
		}
		aliases := []string{}
		for _, x := range a.answers {
			switch {
			case x.typ == typ:
				v.Records = append(v.Records, x.value)
				if v.TTL == 0 || x.ttl < v.TTL {
					v.TTL = x.ttl
				}
			case x.typ == 5:
				aliases = append(aliases, x.value)
			}
		}
		sort.Strings(v.Records)
		v.key = v.Status + strings.Join(v.Records, ",")
		var notes []string
		if len(aliases) > 0 {
			notes = append(notes, "alias of "+strings.Join(aliases, " then "))
		}
		if a.auth {
			notes = append(notes, "this server owns the zone")
		} else if !a.recursion {
			notes = append(notes, "this server does not look up names of other zones")
		}
		if a.verified {
			notes = append(notes, "DNSSEC verified")
		}
		if a.truncated {
			notes = append(notes, "the answer needs TCP port 53, which does not work")
			v.Status, r.OK = "cut off", false
		}
		if a.code == 2 { // is it DNSSEC?
			if b, err := p.query(ctx, netip.AddrPortFrom(ip, uint16(port)), name, typ, true, o.Timeout); err == nil && b.code == 0 {
				notes = append(notes, "it works without DNSSEC checking, so the signatures of the zone are wrong or have run out")
				r.Why = "DNSSEC validation fails"
			}
		}
		v.Note = strings.Join(notes, "; ")
		if a.code != 0 {
			r.OK = false
		}
		views = append(views, v)
	}
	r.Facts.Add("question", strings.TrimSuffix(name, ".")+" "+kind)
	r.Facts.Add("servers", views)
	first := views[0]
	differ := false
	for _, v := range views[1:] {
		differ = differ || v.key != first.key
	}
	short := strings.TrimSuffix(name, ".")
	switch {
	case answered == 0:
		r.Summary = "No DNS server answered for " + short
		r.Why = first.Note
		r.Next = "Check the address of the DNS server with diagnose and port=53"
	case differ:
		r.OK = false
		var parts []string
		for _, v := range views {
			what := v.Status
			if len(v.Records) > 0 {
				what = strings.Join(v.Records, ", ")
			}
			parts = append(parts, v.Server+" says "+what)
		}
		r.Summary = "The DNS servers disagree about " + short + ": " + strings.Join(parts, "; ")
		if r.Why == "" {
			r.Why = "One of them may hold an old copy, serve another view of the zone, or not forward this name"
			r.Next = "Compare the SOA serial of the zone on each server with type=SOA"
		}
	case first.Status == "NXDOMAIN":
		r.Summary = short + " does not exist"
		r.Why = "The DNS server says there is no such name"
		r.Next = "Check the spelling, and that you ask the DNS server that knows this zone"
	case first.Status == "SERVFAIL":
		r.Summary = "The DNS server failed to look up " + short + " (SERVFAIL)"
		if r.Why == "" {
			r.Why = "It could not reach or trust the servers of this zone"
		}
	case first.Status == "REFUSED":
		r.Summary = "The DNS server refuses to answer for " + short
		r.Why = "It does not serve this zone, or does not accept questions from the test server"
	case first.Status == "cut off":
		r.Summary = "The answer for " + short + " is too long for UDP, and TCP port 53 does not work"
		r.Why = "A firewall probably allows only UDP port 53"
	case first.Status != "NOERROR":
		r.Summary = "The DNS server answers " + first.Status + " for " + short
	case len(first.Records) == 0:
		r.OK = o.Expect == "none"
		r.Summary = fmt.Sprintf("%s exists, but has no %s record", short, kind)
		if !r.OK {
			r.Next = "Try another type, such as AAAA or CNAME"
		}
	default:
		r.Summary = fmt.Sprintf("%s %s is %s", short, kind, strings.Join(first.Records, ", "))
	}
	if want := strings.TrimSpace(o.Expect); want != "" && r.OK && want != "none" {
		found := false
		for _, x := range first.Records {
			found = found || strings.EqualFold(strings.TrimSuffix(x, "."), strings.TrimSuffix(want, "."))
		}
		if !found {
			r.OK, r.Summary, r.Why = false, r.Summary+", but "+want+" was expected", "The record is wrong or was changed"
		}
	}
	return r, nil
}

// serversOf finds the servers of a domain through SRV records.
func (p *Prober) serversOf(ctx context.Context, service string, timeout time.Duration) (hosts []string) {
	for _, s := range p.dnsServers() {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		if a, err := p.query(ctx, netip.AddrPortFrom(ip, 53), service, 33, false, timeout); err == nil {
			for _, x := range a.answers {
				if f := strings.Fields(x.value); x.typ == 33 && len(f) == 4 {
					hosts = append(hosts, strings.TrimSuffix(f[3], "."))
				}
			}
			return hosts
		}
	}
	return nil
}

// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type zone struct {
	code    int
	bogus   bool // fails unless checking is turned off
	long    bool // does not fit into UDP
	records map[string][]record
}

func (z *zone) answer(q []byte, stream bool) []byte {
	name, at, err := readName(q, 12)
	if err != nil {
		return nil
	}
	typ := binary.BigEndian.Uint16(q[at:])
	code := z.code
	list := z.records[strings.ToLower(name)]
	if len(list) == 0 && code == 0 {
		code = 3
	}
	if z.bogus && q[3]&0x10 == 0 {
		code, list = 2, nil
	}
	var body []byte
	n := 0
	for _, r := range list {
		if r.typ != typ && r.typ != 5 {
			continue
		}
		n++
		body = append(body, 0xc0, 12, byte(r.typ>>8), byte(r.typ), 0, 1, 0, 0, 1, 44)
		body = binary.BigEndian.AppendUint16(body, uint16(len(r.value)))
		body = append(body, r.value...)
	}
	flags := byte(0x81)
	if z.long && !stream {
		flags, n, body = 0x83, 0, nil
	}
	head := append([]byte{q[0], q[1], flags, 0x80 | byte(code), 0, 1, 0, byte(n), 0, 0, 0, 0}, q[12:at+4]...)
	return append(head, body...)
}

func (z *zone) serve(t *testing.T) string {
	p := udp(t, "127.0.0.1:0", func(q []byte) []byte { return z.answer(q, false) })
	if z.long {
		tcp(t, fmt.Sprintf("127.0.0.1:%d", p), func(c net.Conn) {
			head := make([]byte, 2)
			io.ReadFull(c, head)
			q := make([]byte, binary.BigEndian.Uint16(head))
			io.ReadFull(c, q)
			a := z.answer(q, true)
			c.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))
		})
	}
	return fmt.Sprintf("127.0.0.1:%d", p)
}

func TestDNS(t *testing.T) {
	mx, _ := packName("mail.a.test")
	alias, _ := packName("real.a.test")
	records := map[string][]record{
		"www.a.test.":            {{typ: 1, value: "\x0a\x01\x02\x03"}},
		"a.test.":                {{typ: 15, value: "\x00\x0a" + string(mx)}, {typ: 16, value: "\x05hello\x06 there"}},
		"alias.a.test.":          {{typ: 5, value: string(alias)}, {typ: 1, value: "\x0a\x01\x02\x04"}},
		"3.2.1.10.in-addr.arpa.": {{typ: 12, value: string(alias)}},
	}
	ok := (&zone{records: records}).serve(t)
	old := (&zone{records: map[string][]record{"www.a.test.": {{typ: 1, value: "\x0a\x09\x09\x09"}}}}).serve(t)
	p := prober(nil)
	ask := func(name, typ, expect string, servers ...string) (*Result, error) {
		return p.DNS(bg, DNSOptions{Name: name, Type: typ, Expect: expect, Servers: servers, Timeout: wait})
	}
	r, err := ask("www.a.test", "", "", ok)
	want(t, r, err, true, "www.a.test A is 10.1.2.3")
	r, err = ask("a.test", "mx", "", ok)
	want(t, r, err, true, "10 mail.a.test.")
	r, err = ask("a.test", "TXT", "", ok)
	want(t, r, err, true, "hello there")
	r, err = ask("alias.a.test", "A", "10.1.2.4", ok)
	want(t, r, err, true, "10.1.2.4")
	r, err = ask("10.1.2.3", "", "real.a.test", ok)
	want(t, r, err, true, "real.a.test.")
	r, err = ask("www.a.test", "A", "10.1.2.9", ok)
	want(t, r, err, false, "was expected")
	r, err = ask("www.a.test", "AAAA", "", ok)
	want(t, r, err, false, "has no AAAA record")
	r, err = ask("nope.a.test", "", "", ok)
	want(t, r, err, false, "does not exist")
	r, err = ask("www.a.test", "", "", ok, old)
	want(t, r, err, false, "disagree", "10.1.2.3", "10.9.9.9")
	r, err = ask("www.a.test", "", "", (&zone{records: records, bogus: true}).serve(t))
	want(t, r, err, false, "SERVFAIL", "DNSSEC")
	r, err = ask("www.a.test", "", "", (&zone{records: records, code: 5}).serve(t))
	want(t, r, err, false, "refuses")
	r, err = ask("www.a.test", "", "", (&zone{records: records, long: true}).serve(t))
	want(t, r, err, true, "10.1.2.3")
	r, err = ask("www.a.test", "", "", "127.0.0.1:1")
	want(t, r, err, false, "No DNS server answered", "listens")
	r, err = ask("www.a.test", "", "", fmt.Sprintf("127.0.0.1:%d", udp(t, "127.0.0.1:0", func([]byte) []byte { return nil })))
	want(t, r, err, false, "No DNS server answered", "firewall")
	if _, err = ask("www.a.test", "XYZ", "", ok); err == nil || !strings.Contains(err.Error(), "SRV") {
		t.Error(err)
	}
	if _, err = ask("www.a.test", "", "", "192.0.2.1"); err == nil || !strings.Contains(err.Error(), "may not be tested") {
		t.Error(err)
	}
}

func ntp(offset time.Duration, change func([]byte)) func([]byte) []byte {
	return func(q []byte) []byte {
		b := make([]byte, 48)
		b[0], b[1] = 4<<3|4, 2
		copy(b[12:], []byte{10, 0, 0, 1})
		copy(b[24:32], q[40:48])
		now := time.Now().Add(offset)
		for _, at := range []int{32, 40} {
			binary.BigEndian.PutUint32(b[at:], uint32(now.Unix()+since1900))
			binary.BigEndian.PutUint32(b[at+4:], uint32(float64(now.Nanosecond())/1e9*(1<<32)))
		}
		if change != nil {
			change(b)
		}
		return b
	}
}

func TestNTP(t *testing.T) {
	udp(t, "127.0.1.1:123", ntp(0, nil))
	udp(t, "127.0.1.2:123", ntp(3*time.Millisecond, nil))
	udp(t, "127.0.1.3:123", ntp(-90*time.Second, nil))
	udp(t, "127.0.1.4:123", ntp(0, func(b []byte) { b[0] |= 0xc0 }))
	udp(t, "127.0.1.5:123", ntp(0, func(b []byte) { b[1] = 0; copy(b[12:], "RATE") }))
	for i := 6; i < 9; i++ {
		udp(t, fmt.Sprintf("127.0.1.%d:123", i), ntp(40*time.Second, nil))
	}
	p := prober(nil)
	ask := func(servers ...string) (*Result, error) { return p.NTP(bg, servers, time.Second, wait) }
	r, err := ask("127.0.1.1", "127.0.1.2")
	want(t, r, err, true, "Time is right", "stratum 2")
	r, err = ask("127.0.1.1", "127.0.1.2", "127.0.1.3")
	want(t, r, err, false, "disagree by 90.0 seconds", "127.0.1.3 is the one that differs")
	r, err = ask("127.0.1.3")
	want(t, r, err, false, "differs from the clock")
	r, err = ask("127.0.1.4")
	want(t, r, err, false, "not synchronised")
	r, err = ask("127.0.1.5")
	want(t, r, err, false, "refuses", "RATE")
	r, err = ask("127.0.1.6", "127.0.1.7", "127.0.1.8")
	want(t, r, err, false, "clock of the test server is off by 40.0 seconds")
	r, err = ask("127.0.1.9")
	want(t, r, err, false, "refuses port 123")
}

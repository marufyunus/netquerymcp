// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marufyunus/netquerymcp/internal/policy"
)

func secure(cert tls.Certificate, serve func(net.Conn)) func(net.Conn) {
	return func(c net.Conn) {
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if s.Handshake() == nil {
			serve(s)
		}
	}
}

func page(status int, header, body string) func(net.Conn) {
	return func(c net.Conn) {
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		fmt.Fprintf(c, "HTTP/1.1 %d X\r\nHost: %s\r\nContent-Length: %d\r\n%s\r\n%s", status, r.Host, len(body), header, body)
	}
}

func TestTLSAndHTTP(t *testing.T) {
	p := prober(nil)
	at := func(cert tls.Certificate) int {
		return tcp(t, "127.0.0.1:0", secure(cert, page(200, "", "<title>Home</title>all good")))
	}
	good := at(certificate(t, 90, "www.test"))
	r, err := p.TLS(bg, "www.test", good, "", 21, wait)
	want(t, r, err, false, "will not trust", "self-signed")
	if s := fmt.Sprint(r.Facts); !strings.Contains(s, "TLS 1.2 TLS 1.3") || !strings.Contains(s, "{days_left 90}") {
		t.Error(s)
	}
	r, err = p.TLS(bg, "other.test", good, "", 21, wait)
	want(t, r, err, false, "is for www.test, not for other.test")
	r, err = p.TLS(bg, "www.test", at(certificate(t, -5, "www.test")), "", 21, wait)
	want(t, r, err, false, "ran out on")
	r, err = p.TLS(bg, "www.test", tcp(t, "127.0.0.1:0", page(200, "", "x")), "", 21, wait)
	want(t, r, err, false, "TLS handshake fails")
	var breaks atomic.Int32
	r, err = p.TLS(bg, "www.test", tcp(t, "127.0.0.1:0", func(c net.Conn) {
		if breaks.Add(1)%2 == 1 {
			c.Read(make([]byte, 1))
			return
		}
		secure(certificate(t, 90, "www.test"), page(200, "", "x"))(c)
	}), "", 21, wait)
	want(t, r, err, false, "will not trust", "self-signed")
	if s := fmt.Sprint(r.Facts); !strings.Contains(s, "TLS 1.2 TLS 1.3") {
		t.Error(s)
	}
	r, err = p.TLS(bg, "www.test", 1, "", 21, wait)
	want(t, r, err, false, "refuses port 1")

	web := func(status int, header, body string) string {
		return fmt.Sprintf("http://www.test:%d/", tcp(t, "127.0.0.1:0", page(status, header, body)))
	}
	open := func(url, text string, status int) (*Result, error) {
		return p.HTTP(bg, HTTPOptions{URL: url, Expect: text, Status: status, Follow: true, Timeout: wait})
	}
	fine := web(200, "", "<title>Home</title>all good")
	r, err = open(fine, "all good", 0)
	want(t, r, err, true, "answers with 200")
	r, err = open(fine, "broken", 0)
	want(t, r, err, false, "does not contain")
	r, err = open(fine, "", 204)
	want(t, r, err, false, "Status 204 was expected")
	r, err = open(web(502, "", ""), "", 0)
	want(t, r, err, false, "502", "program behind it fails")
	r, err = open(web(404, "", ""), "", 0)
	want(t, r, err, false, "does not have this page")
	r, err = open(web(302, "Location: "+fine+"\r\n", ""), "", 0)
	want(t, r, err, true, "answers with 200")
	r, err = open(web(302, "Location: http://192.0.2.1/\r\n", ""), "", 0)
	want(t, r, err, true, "was not opened")
	r, err = open(web(302, "Location: /\r\n", ""), "", 0)
	want(t, r, err, false, "more than 5 times")
	r, err = open(fmt.Sprintf("https://www.test:%d/", good), "", 0)
	want(t, r, err, false, "Browsers warn", "self-signed")
	r, err = open(fmt.Sprintf("http://www.test:%d/", tcp(t, "127.0.0.1:0", func(c net.Conn) { io.WriteString(c, "SSH-2.0-x\r\n") })), "", 0)
	want(t, r, err, false, "no valid HTTP answer")
	if _, err = open("http://nowhere.example/", "", 0); err == nil || !strings.Contains(err.Error(), "does not exist in DNS") {
		t.Error(err)
	}
	if _, err = open("file:///etc/passwd", "", 0); err == nil {
		t.Error("a file was opened")
	}
}

func mail(cert *tls.Certificate) func(net.Conn) {
	return func(c net.Conn) {
		io.WriteString(c, "220 mail.test ready\r\n")
		in := bufio.NewReader(c)
		for {
			l, err := in.ReadString('\n')
			if err != nil {
				return
			}
			switch l = strings.TrimSpace(l); {
			case strings.HasPrefix(l, "EHLO"):
				io.WriteString(c, "250-mail.test\r\n")
				if cert != nil {
					io.WriteString(c, "250-STARTTLS\r\n")
				}
				io.WriteString(c, "250 SIZE 1000\r\n")
			case l == "STARTTLS":
				io.WriteString(c, "220 go\r\n")
				c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}})
				in, cert = bufio.NewReader(c), nil
			case strings.Contains(l, "ann@a.test"), strings.HasPrefix(l, "MAIL"):
				io.WriteString(c, "250 fine\r\n")
			case strings.HasPrefix(l, "RCPT"):
				io.WriteString(c, "550 no such user\r\n")
			default:
				io.WriteString(c, "221 bye\r\n")
			}
		}
	}
}

func TestMailAndSSH(t *testing.T) {
	p := prober(nil)
	cert := certificate(t, 90, "mail.test")
	n := tcp(t, "127.0.0.1:0", mail(&cert))
	r, err := p.SMTP(bg, "mail.test", n, "ann@a.test", wait)
	want(t, r, err, true, "offers encryption", "takes mail for ann@a.test")
	r, err = p.SMTP(bg, "mail.test", n, "eve@a.test", wait)
	want(t, r, err, false, "does not take mail for eve@a.test", "no such user")
	r, err = p.SMTP(bg, "mail.test", tcp(t, "127.0.0.1:0", mail(nil)), "", wait)
	want(t, r, err, true, "without encryption")
	r, err = p.SMTP(bg, "mail.test", tcp(t, "127.0.0.1:0", func(c net.Conn) { io.WriteString(c, "554 go away\r\n") }), "", wait)
	want(t, r, err, false, "refuses the connection with code 554", "go away")
	if _, err = p.SMTP(bg, "mail.test", n, "a@b>\r\nDATA", wait); err == nil {
		t.Error("a line break got into a mail address")
	}

	ssh := func(c net.Conn) {
		io.WriteString(c, "SSH-2.0-Fake_1.0\r\n")
		body := append([]byte{20}, make([]byte, 16)...)
		for _, l := range []string{"curve25519-sha256,diffie-hellman-group1-sha1", "ssh-ed25519", "aes128-ctr,3des-cbc", "aes128-ctr", "hmac-sha2-256"} {
			body = append(binary.BigEndian.AppendUint32(body, uint32(len(l))), l...)
		}
		c.Write(append(append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+1)), 0), body...))
		time.Sleep(50 * time.Millisecond)
	}
	r, err = p.SSH(bg, "127.0.0.1", tcp(t, "127.0.0.1:0", ssh), wait)
	want(t, r, err, true, "SSH-2.0-Fake_1.0", "outdated")
	if s := fmt.Sprint(r.Facts); !strings.Contains(s, "[diffie-hellman-group1-sha1 3des-cbc]") {
		t.Error(s)
	}
	r, err = p.SSH(bg, "127.0.0.1", tcp(t, "127.0.0.1:0", func(c net.Conn) {}), wait)
	want(t, r, err, false, "does not talk SSH")
}

func TestTFTPAndSyslog(t *testing.T) {
	p := prober(nil)
	n := udp(t, "127.0.0.1:0", func(q []byte) []byte {
		if len(q) < 4 || q[1] != 1 {
			return nil
		}
		if strings.HasPrefix(string(q[2:]), "boot.0\x00octet\x00tsize\x000\x00") {
			return []byte("\x00\x06tsize\x0042\x00")
		}
		return []byte("\x00\x05\x00\x01not here\x00")
	})
	r, err := p.TFTP(bg, "127.0.0.1", "boot.0", n, wait)
	want(t, r, err, true, "hands out boot.0, 42 bytes")
	r, err = p.TFTP(bg, "127.0.0.1", "other", n, wait)
	want(t, r, err, false, "does not hand out other", "not here")
	r, err = p.TFTP(bg, "127.0.0.1", "boot.0", 1, wait)
	want(t, r, err, false, "no answer")

	got := make(chan string, 2)
	n = udp(t, "127.0.0.1:0", func(q []byte) []byte { got <- string(q); return nil })
	r, err = p.Syslog(bg, "127.0.0.1", "", "hello\nworld", n, wait)
	want(t, r, err, true, "Search the log for netquerymcp-", "never confirms")
	if m := <-got; !strings.HasPrefix(m, "<134>1 ") || !strings.HasSuffix(m, " hello world") {
		t.Error(m)
	}
	r, err = p.Syslog(bg, "127.0.0.1", "udp", "", 1, wait)
	want(t, r, err, false, "refuses port 1/udp")
}

func TestReach(t *testing.T) {
	p := prober(nil)
	n := tcp(t, "127.0.0.1:0", func(net.Conn) {})
	r, err := p.Ports(bg, "127.0.0.1", []int{n}, wait)
	want(t, r, err, true, "open")
	r, err = p.Ports(bg, "127.0.0.1", []int{n, 1}, wait)
	want(t, r, err, false, "closed: 1", "The machine is up")
	r, err = p.Diagnose(bg, "x.test", n, wait)
	want(t, r, err, true, "works")
	r, err = p.Diagnose(bg, "x.test", 1, wait)
	want(t, r, err, false, "is up, but port 1 is closed", "Nothing listens")
}

func dhcpServer(answers string, gateway byte) func([]byte) []byte {
	return func(q []byte) []byte {
		if len(q) < 240 || q[0] != 1 {
			return nil
		}
		subnet := []byte(nil)
		for at := q[240:]; len(at) > 1 && at[0] != 255; at = at[2+int(at[1]):] {
			if at[0] == 118 {
				subnet = at[2:6]
			}
		}
		if subnet != nil && subnet[2] != 20 {
			return nil
		}
		b := make([]byte, 240)
		copy(b, q[:240])
		b[0] = 2
		copy(b[16:], []byte{10, 1, 20, 77})
		b = append(b, 53, 1, 2, 54, 4)
		ip := netip.MustParseAddr(answers).As4()
		b = append(b, ip[:]...)
		b = append(b, 1, 4, 255, 255, 255, 0, 3, 4, 10, 1, 20, gateway, 6, 8, 10, 0, 0, 53, 10, 0, 0, 54, 51, 4, 0, 0, 0x0e, 0x10, 15, 6)
		return append(append(b, "a.test"...), 121, 8, 24, 10, 9, 8, 10, 1, 20, 2, 255)
	}
}

func TestDHCPServer(t *testing.T) {
	n := udp(t, "127.0.0.1:0", dhcpServer("127.0.0.1", 1))
	p := prober(nil)
	r, err := p.DHCP(bg, DHCPOptions{Server: "127.0.0.1", Subnet: "10.1.20.0/24", Port: n, Timeout: wait})
	want(t, r, err, true, "127.0.0.1 offers 10.1.20.77 with gateway 10.1.20.1 and DNS 10.0.0.53, 10.0.0.54")
	if s := fmt.Sprint(r.Facts); !strings.Contains(s, "10.9.8.0/24 via 10.1.20.2") || !strings.Contains(s, "lease_time:1h0m0s") || !strings.Contains(s, "domain:a.test") {
		t.Error(s)
	}
	r, err = p.DHCP(bg, DHCPOptions{Server: "127.0.0.1", Subnet: "10.1.30.0/24", Port: n, Timeout: wait})
	want(t, r, err, false, "offers no address for 10.1.30.0/24")
	if _, err = p.DHCP(bg, DHCPOptions{Interface: "nope", Timeout: wait}); err == nil || !strings.Contains(err.Error(), "say where to ask") {
		t.Error(err)
	}
}

// TestDamagedAnswers makes sure that nonsense never stops the program.
func TestDamagedAnswers(t *testing.T) {
	p := prober(map[string]policy.Login{
		"r": {For: "radius", Servers: []string{"127.0.0.0/8"}, Username: "a", Password: "b", Secret: "c"},
		"s": {For: "snmp", Servers: []string{"127.0.0.0/8"}, Username: "a", Password: "bbbbbbbb", Privacy: "cccccccc"},
	})
	var count atomic.Uint32
	noise := func(q []byte) []byte {
		seed := byte(count.Add(1))
		a := append([]byte{}, q...)
		for i := range a {
			if (i*7+int(seed))%5 == 0 && i > 1 {
				a[i] ^= seed * 31
			}
		}
		if len(a) > 3 {
			a[2] |= 0x80
			a[0] = map[bool]byte{true: 0x24, false: a[0]}[seed%3 == 0]
		}
		return a[:len(a)-int(seed)%(len(a)/2+1)]
	}
	at := fmt.Sprintf("127.0.0.1:%d", udp(t, "127.0.0.1:0", noise))
	udp(t, "127.0.4.1:123", noise)
	udp(t, "127.0.4.1:161", noise)
	short := 30 * time.Millisecond
	for range 40 {
		p.DNS(bg, DNSOptions{Name: "www.a.test", Servers: []string{at}, Timeout: short})
		p.NTP(bg, []string{"127.0.4.1"}, time.Second, short)
		p.SNMP(bg, "127.0.4.1", "s", nil, 5, short)
		p.RADIUS(bg, "127.0.0.1", "r", "", port(t, addr(at)), short)
	}
	for i := range 400 {
		b := random(i)
		readRecords(append(make([]byte, 12), b...), 12, 3)
		readOffer(append(append([]byte{2}, make([]byte, 235)...), append([]byte{99, 130, 83, 99}, b...)...), []byte{0, 0, 0, 0})
		radiusAttributes(b)
	}
}

type addr string

func (a addr) Network() string { return "udp" }
func (a addr) String() string  { return string(a) }

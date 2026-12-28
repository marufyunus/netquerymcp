// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/marufyunus/netquerymcp/internal/ber"
	"github.com/marufyunus/netquerymcp/internal/policy"
)

func unhex(s string) []byte { b, _ := hex.DecodeString(strings.ReplaceAll(s, " ", "")); return b }

// The numbers come from RFC 2865 section 7.1 and RFC 3414 appendix A.3.
func TestReferenceValues(t *testing.T) {
	if got := radiusHide("arctangent", "xyzzy5461", unhex("0f403f9473978057bd83d5cb98f4227a")); !bytes.Equal(got, unhex("0dbe708d93d413ce3196e43f782a0aee")) {
		t.Errorf("RADIUS password: %x", got)
	}
	engine := unhex("000000000000000000000002")
	if got := localKey(md5.New, "maplesyrup", engine); !bytes.Equal(got, unhex("526f5eed9fcce26f8964c2930787d82b")) {
		t.Errorf("SNMP key with MD5: %x", got)
	}
	if got := localKey(sha1.New, "maplesyrup", engine); !bytes.Equal(got, unhex("6695febc9288e36282235fc7151f128497b38f3f")) {
		t.Errorf("SNMP key with SHA: %x", got)
	}
	for value, bytes := range map[int64]string{0: "020100", 127: "02017f", 128: "02020080", 256: "02020100", -128: "020180", -129: "0202ff7f", -1: "0201ff"} {
		if got := hex.EncodeToString(ber.Int(value)); got != bytes {
			t.Errorf("%d is written as %s", value, got)
		}
		if i, _, _ := ber.Next(unhex(bytes)); i.Int() != value {
			t.Errorf("%s is read as %d", bytes, i.Int())
		}
	}
	o, _ := packOID("1.3.6.1.4.1.2636.3.1")
	if hex.EncodeToString(o) != "06092b06010401944c0301" || readOID(o[2:]) != "1.3.6.1.4.1.2636.3.1" {
		t.Errorf("OID: %x", o)
	}
}

func radiusServer(secret, user, password string, silentOnBadSecret bool) func([]byte) []byte {
	return func(q []byte) []byte {
		auth := q[4:20]
		var name, hidden, chap, mac []byte
		at := 0
		for i := 20; i < len(q); i += int(q[i+1]) {
			v := q[i+2 : i+int(q[i+1])]
			switch q[i] {
			case 1:
				name = v
			case 2:
				hidden = v
			case 3:
				chap = v
			case 80:
				mac, at = bytes.Clone(v), i+2
			}
		}
		clear(q[at : at+16])
		h := hmac.New(md5.New, []byte(secret))
		h.Write(q)
		if !hmac.Equal(h.Sum(nil), mac) && silentOnBadSecret {
			return nil
		}
		plain := bytes.Clone(hidden)
		last := auth
		for i := 0; i < len(plain); i += 16 {
			x := md5.Sum(append([]byte(secret), last...))
			last = hidden[i : i+16]
			for j := range x {
				plain[i+j] ^= x[j]
			}
		}
		good := string(name) == user && string(bytes.TrimRight(plain, "\x00")) == password
		if chap != nil {
			x := md5.Sum(append(append([]byte{chap[0]}, password...), auth...))
			good = string(name) == user && bytes.Equal(x[:], chap[1:])
		}
		code, attrs := byte(3), attribute(18, []byte("go away"))
		if good {
			code, attrs = 2, append(attribute(18, []byte("welcome")), attribute(26, []byte{0, 0, 0x0a, 0x4c, 1, 5, 'o', 'p', 's'})...)
		}
		a := append([]byte{code, q[1], 0, byte(20 + len(attrs))}, auth...)
		sum := md5.New()
		sum.Write(append(append(a, attrs...), secret...))
		return append(append(a[:4:4], sum.Sum(nil)...), attrs...)
	}
}

func TestRADIUS(t *testing.T) {
	here := []string{"127.0.0.1"}
	long := "a password that is longer than sixteen characters"
	p := prober(map[string]policy.Login{
		"good":   {For: "radius", Servers: here, Username: "ann", Password: long, Secret: "s3cret"},
		"wrong":  {For: "radius", Servers: here, Username: "ann", Password: "nope", Secret: "s3cret"},
		"secret": {For: "radius", Servers: here, Username: "ann", Password: long, Secret: "other"},
		"far":    {For: "radius", Servers: []string{"127.9.9.9"}, Username: "ann", Password: long, Secret: "s3cret"},
	})
	n := udp(t, "127.0.0.1:0", radiusServer("s3cret", "ann", long, false))
	r, err := p.RADIUS(bg, "127.0.0.1", "good", "pap", n, wait)
	want(t, r, err, true, "accepts ann")
	if !strings.Contains(fmt.Sprint(r.Facts), "Juniper attribute 1: ops") || !strings.Contains(fmt.Sprint(r.Facts), "welcome") {
		t.Error(r.Facts)
	}
	r, err = p.RADIUS(bg, "127.0.0.1", "good", "chap", n, wait)
	want(t, r, err, true, "accepts ann")
	r, err = p.RADIUS(bg, "127.0.0.1", "wrong", "", n, wait)
	want(t, r, err, false, "rejects ann", "shared secret is right")
	r, err = p.RADIUS(bg, "127.0.0.1", "secret", "", n, wait)
	want(t, r, err, false, "shared secret is wrong")
	r, err = p.RADIUS(bg, "127.0.0.1", "secret", "", udp(t, "127.0.0.1:0", radiusServer("s3cret", "ann", long, true)), wait)
	want(t, r, err, false, "no answer", "not one of its clients")
	if _, err = p.RADIUS(bg, "127.0.0.1", "far", "", n, wait); err == nil || !strings.Contains(err.Error(), "may only be sent to") {
		t.Error(err)
	}
	if _, err = p.RADIUS(bg, "127.0.0.1", "", "", n, wait); err == nil || !strings.Contains(err.Error(), "good, secret, wrong") {
		t.Error(err)
	}
}

func tacacsServer(secret, user, password string) func(net.Conn) {
	return func(c net.Conn) {
		head := make([]byte, 12)
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(head[8:]))
		io.ReadFull(c, body)
		tacacsMask(body, head[4:8], secret, head[0], head[2])
		status, text := byte(7), "bad packet"
		if len(body) >= 8 && 8+int(body[4])+int(body[5])+int(body[6])+int(body[7]) == len(body) {
			u := string(body[8 : 8+body[4]])
			w := string(body[len(body)-int(body[7]):])
			status, text = 2, "no"
			if u == user && w == password && body[2] == 2 {
				status, text = 1, "hello"
			}
		}
		a := append([]byte{status, 0, 0, byte(len(text)), 0, 0}, text...)
		tacacsMask(a, head[4:8], secret, head[0], 2)
		out := append([]byte{head[0], 1, 2, 0}, head[4:8]...)
		c.Write(append(binary.BigEndian.AppendUint32(out, uint32(len(a))), a...))
	}
}

func TestTACACS(t *testing.T) {
	here := []string{"127.0.0.1"}
	p := prober(map[string]policy.Login{
		"good":   {For: "tacacs", Servers: here, Username: "ann", Password: "pw", Secret: "s3cret"},
		"wrong":  {For: "tacacs", Servers: here, Username: "ann", Password: "nope", Secret: "s3cret"},
		"secret": {For: "tacacs", Servers: here, Username: "ann", Password: "pw", Secret: "other"},
	})
	n := tcp(t, "127.0.0.1:0", tacacsServer("s3cret", "ann", "pw"))
	r, err := p.TACACS(bg, "127.0.0.1", "good", n, wait)
	want(t, r, err, true, "accepts ann")
	r, err = p.TACACS(bg, "127.0.0.1", "wrong", n, wait)
	want(t, r, err, false, "rejects ann")
	r, err = p.TACACS(bg, "127.0.0.1", "secret", n, wait)
	want(t, r, err, false, "shared secret is wrong")
	r, err = p.TACACS(bg, "127.0.0.1", "good", tcp(t, "127.0.0.1:0", func(c net.Conn) { io.ReadFull(c, make([]byte, 12)) }), wait)
	want(t, r, err, false, "closes the connection")
}

func ldapServer(cert *tls.Certificate, active bool) func(net.Conn) {
	return func(c net.Conn) {
		for {
			m, err := readBER(c)
			if err != nil {
				return
			}
			f, _ := m.List()
			id := f[0].Int()
			say := func(tag byte, code int64, text string) {
				c.Write(ber.Seq(ber.Int(id), ber.TLV(tag, ber.IntTag(ber.Enumerated, code), ber.Str(""), ber.Str(text))))
			}
			found := func(dn string, values ...string) {
				var list []byte
				for i := 0; i < len(values); i += 2 {
					list = append(list, ber.Seq(ber.Str(values[i]), ber.TLV(ber.Set, ber.Str(values[i+1])))...)
				}
				c.Write(ber.Seq(ber.Int(id), ber.TLV(0x64, ber.Str(dn), ber.Seq(list))))
			}
			switch p, _ := f[1].List(); f[1].Tag {
			case 0x77:
				if cert == nil {
					say(0x78, 52, "no certificate")
					continue
				}
				say(0x78, 0, "")
				c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}})
			case 0x60:
				switch user, pw := p[1].String(), p[2].String(); {
				case user == "ann" && pw == "pw":
					say(0x61, 0, "")
				case active && user == "locked":
					say(0x61, 49, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 775, v2580")
				default:
					say(0x61, 49, "")
				}
			case 0x63:
				if p[1].Int() == 0 {
					found("", "namingContexts", "dc=a,dc=test", "vendorName", "Fake")
				} else if bytes.Contains(p[6].Body, []byte("bob")) && p[0].String() == "dc=a,dc=test" {
					found("cn=Bob,dc=a,dc=test", "mail", "bob@a.test")
				}
				say(0x65, 0, "")
			}
		}
	}
}

func TestLDAP(t *testing.T) {
	here := []string{"127.0.0.1", "*.test"}
	p := prober(map[string]policy.Login{
		"good":   {For: "ldap", Servers: here, Username: "ann", Password: "pw"},
		"wrong":  {For: "ldap", Servers: here, Username: "ann", Password: "x"},
		"locked": {For: "ldap", Servers: here, Username: "locked", Password: "x"},
	})
	n := tcp(t, "127.0.0.1:0", ldapServer(nil, true))
	r, err := p.LDAP(bg, LDAPOptions{Server: "127.0.0.1", Port: n, Timeout: wait})
	want(t, r, err, true, "answers")
	if !strings.Contains(fmt.Sprint(r.Facts), "dc=a,dc=test") {
		t.Error(r.Facts)
	}
	r, err = p.LDAP(bg, LDAPOptions{Server: "127.0.0.1", Port: n, Login: "good", Find: "bob", Timeout: wait})
	want(t, r, err, true, "accepts ann, and bob is in it")
	r, err = p.LDAP(bg, LDAPOptions{Server: "127.0.0.1", Port: n, Login: "good", Find: "eve", Timeout: wait})
	want(t, r, err, false, "eve is not in the directory below dc=a,dc=test")
	r, err = p.LDAP(bg, LDAPOptions{Server: "127.0.0.1", Port: n, Login: "wrong", Timeout: wait})
	want(t, r, err, false, "rejects ann", "Wrong name or password")
	r, err = p.LDAP(bg, LDAPOptions{Server: "127.0.0.1", Port: n, Login: "locked", Timeout: wait})
	want(t, r, err, false, "The account is locked")
	r, err = p.LDAP(bg, LDAPOptions{Server: "127.0.0.1", Port: n, Security: "starttls", Timeout: wait})
	want(t, r, err, false, "refuses encryption")
	cert := certificate(t, 90, "dc.test")
	n = tcp(t, "127.0.0.1:0", ldapServer(&cert, false))
	r, err = p.LDAP(bg, LDAPOptions{Server: "dc.test", Port: n, Security: "starttls", Timeout: wait})
	want(t, r, err, true, "answers")
	r, err = p.LDAP(bg, LDAPOptions{Server: "dc.test", Port: n, Security: "starttls", Login: "good", Timeout: wait})
	want(t, r, err, false, "the password was not sent", "self-signed")
	r, err = p.LDAP(bg, LDAPOptions{Server: "127.0.0.1", Port: tcp(t, "127.0.0.1:0", func(c net.Conn) { io.WriteString(c, "HTTP/1.1 400 Bad\r\n") }), Timeout: wait})
	want(t, r, err, false, "does not talk LDAP")
}

func TestKerberos(t *testing.T) {
	skew, code := time.Duration(0), int64(6)
	asked := ""
	tcp(t, "127.0.2.1:88", func(c net.Conn) {
		head := make([]byte, 4)
		io.ReadFull(c, head)
		q := make([]byte, binary.BigEndian.Uint32(head))
		io.ReadFull(c, q)
		app, _, err := ber.Next(q)
		seq, _, err2 := ber.Next(app.Body)
		f, err3 := seq.List()
		if err != nil || err2 != nil || err3 != nil || app.Tag != 0x6a || len(f) != 3 {
			return
		}
		body, _, _ := ber.Next(f[2].Body)
		g, _ := body.List()
		if len(g) != 7 {
			return
		}
		realm, _, _ := ber.Next(g[2].Body)
		asked = realm.String()
		answer := ber.TLV(0x7e, ber.Seq(context1(0, ber.Int(5)), context1(1, ber.Int(30)),
			context1(4, ber.TLV(ber.Time, []byte(time.Now().Add(skew).UTC().Format("20060102150405Z")))), context1(5, ber.Int(1)),
			context1(6, ber.Int(code)), context1(9, generalString(asked)), context1(10, principal(2, "krbtgt", asked))))
		if code == 0 {
			answer = ber.TLV(0x6b, ber.Seq())
		}
		c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(answer))), answer...))
	})
	p := prober(nil)
	r, err := p.Kerberos(bg, "a.test", "127.0.2.1", "", wait)
	want(t, r, err, true, "Kerberos works for A.TEST")
	if asked != "A.TEST" {
		t.Error(asked)
	}
	r, err = p.Kerberos(bg, "A.TEST", "127.0.2.1", "eve", wait)
	want(t, r, err, false, "does not know eve")
	code = 25
	r, err = p.Kerberos(bg, "A.TEST", "127.0.2.1", "ann", wait)
	want(t, r, err, true, "it knows ann")
	skew = 9 * time.Minute
	r, err = p.Kerberos(bg, "A.TEST", "127.0.2.1", "ann", wait)
	want(t, r, err, false, "clock differs", "5 minutes")
	skew, code = 0, 68
	r, err = p.Kerberos(bg, "B.TEST", "127.0.2.1", "", wait)
	want(t, r, err, false, "does not serve B.TEST")
	code = 0
	r, err = p.Kerberos(bg, "A.TEST", "127.0.2.1", "ann", wait)
	want(t, r, err, false, "without a password")
	r, err = p.Kerberos(bg, "A.TEST", "127.0.2.2", "", wait)
	want(t, r, err, false, "refuses port 88")
}

// agent is a small SNMP device for versions 2c and 3.
type agent struct {
	community, user, password, privacy string
	hash                               string
}

var deviceValues = [][2]string{{"1.3.6.1.2.1.1.1.0", "Fake router"}, {"1.3.6.1.2.1.1.5.0", "r1"}, {"1.3.6.1.2.1.31.1.1.1.1.1", "ge-0/0/0"}, {"1.3.6.1.2.1.31.1.1.1.1.2", "ge-0/0/1"}, {"1.3.6.1.2.1.31.1.1.1.18.1", "to r2"}}

func (g *agent) reply(pdu ber.Item) []byte {
	f, _ := pdu.List()
	list, _ := f[3].List()
	var out []byte
	for _, b := range list {
		v, _ := b.List()
		name, value := readOID(v[0].Body), []byte{0x80, 0}
		for i, d := range deviceValues {
			if pdu.Tag == 0xa0 && d[0] == name {
				value = ber.Str(d[1])
			}
			if pdu.Tag == 0xa1 && (strings.HasPrefix(d[0], name+".") || d[0] == name) {
				k := i
				if d[0] == name {
					k++
				}
				if value = []byte{0x82, 0}; k < len(deviceValues) {
					name, value = deviceValues[k][0], ber.Str(deviceValues[k][1])
				}
				break
			}
		}
		o, _ := packOID(name)
		out = append(out, ber.Seq(o, value)...)
	}
	return ber.TLV(0xa2, ber.Int(f[0].Int()), ber.Int(0), ber.Int(0), ber.Seq(out))
}

func (g *agent) answer(q []byte) []byte {
	m, _, _ := ber.Next(q)
	f, _ := m.List()
	if f[0].Int() != 3 {
		if f[1].String() != g.community {
			return nil
		}
		return ber.Seq(ber.Int(f[0].Int()), ber.Str(g.community), g.reply(f[2]))
	}
	engine, boots, clock := []byte("\x80engine-1"), int64(3), int64(5000)
	head, _ := f[1].List()
	s, _, _ := ber.Next(f[2].Body)
	u, _ := s.List()
	flags := head[2].Body[0]
	hash, cut := sha1.New, 12
	if g.hash == "sha256" {
		hash, cut = sha256.New, 24
	}
	key := localKey(hash, g.password, engine)
	send := func(flags byte, data []byte) []byte {
		var salt []byte
		if flags&2 != 0 {
			salt = []byte("saltsalt")
			block, _ := aes.NewCipher(localKey(hash, g.privacy, engine)[:16])
			iv := append(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(boots)), uint32(clock)), salt...)
			out := make([]byte, len(data))
			cipher.NewCFBEncrypter(block, iv).XORKeyStream(out, data)
			data = ber.TLV(ber.OctetString, out)
		}
		build := func(mac []byte) []byte {
			return ber.Seq(ber.Int(3), ber.Seq(ber.Int(head[0].Int()), ber.Int(65507), ber.TLV(ber.OctetString, []byte{flags}), ber.Int(3)),
				ber.TLV(ber.OctetString, ber.Seq(ber.TLV(ber.OctetString, engine), ber.Int(boots), ber.Int(clock), ber.Str(g.user), ber.TLV(ber.OctetString, mac), ber.TLV(ber.OctetString, salt))), data)
		}
		if flags&1 == 0 {
			return build(nil)
		}
		h := hmac.New(hash, key)
		h.Write(build(make([]byte, cut)))
		return build(h.Sum(nil)[:cut])
	}
	report := func(flags byte, n string) []byte {
		o, _ := packOID("1.3.6.1.6.3.15.1.1." + n + ".0")
		return send(flags, ber.Seq(ber.TLV(ber.OctetString, engine), ber.Str(""), ber.TLV(0xa8, ber.Int(0), ber.Int(0), ber.Int(0), ber.Seq(ber.Seq(o, ber.TLV(0x41, []byte{1}))))))
	}
	if !bytes.Equal(u[0].Body, engine) {
		return report(0, "4")
	}
	if u[3].String() != g.user {
		return report(0, "3")
	}
	mac := bytes.Clone(u[4].Body)
	blank := bytes.Replace(q, ber.TLV(ber.OctetString, mac), ber.TLV(ber.OctetString, make([]byte, len(mac))), 1)
	h := hmac.New(hash, key)
	h.Write(blank)
	if !bytes.Equal(h.Sum(nil)[:cut], mac) {
		return report(0, "5")
	}
	if d := u[2].Int() - clock; u[1].Int() != boots || d > 150 || d < -150 {
		return report(1, "2")
	}
	data := f[3]
	if flags&2 != 0 {
		block, _ := aes.NewCipher(localKey(hash, g.privacy, engine)[:16])
		iv := append(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(u[1].Int())), uint32(u[2].Int())), u[5].Body...)
		out := make([]byte, len(data.Body))
		cipher.NewCFBDecrypter(block, iv).XORKeyStream(out, data.Body)
		var err error
		if data, _, err = ber.Next(out); err != nil || data.Tag != ber.Sequence {
			return report(1, "6")
		}
	}
	p, err := data.List()
	if err != nil || len(p) < 3 {
		return report(1, "6")
	}
	return send(flags&3, ber.Seq(ber.TLV(ber.OctetString, engine), ber.Str(""), g.reply(p[2])))
}

func TestSNMP(t *testing.T) {
	udp(t, "127.0.3.1:161", (&agent{community: "public"}).answer)
	udp(t, "127.0.3.2:161", (&agent{user: "ops", password: "authpass1", privacy: "privpass1"}).answer)
	udp(t, "127.0.3.3:161", (&agent{user: "ops", password: "authpass1", privacy: "privpass1", hash: "sha256"}).answer)
	any := []string{"127.0.0.0/8"}
	v3 := policy.Login{For: "snmp", Servers: any, Username: "ops", Password: "authpass1", Privacy: "privpass1"}
	change := func(f func(*policy.Login)) policy.Login { l := v3; f(&l); return l }
	p := prober(map[string]policy.Login{
		"v2":       {For: "snmp", Servers: any, Secret: "public"},
		"v2wrong":  {For: "snmp", Servers: any, Secret: "private"},
		"v3":       v3,
		"v3auth":   change(func(l *policy.Login) { l.Privacy = "" }),
		"v3sha256": change(func(l *policy.Login) { l.AuthHash = "sha256" }),
		"v3user":   change(func(l *policy.Login) { l.Username = "eve" }),
		"v3pass":   change(func(l *policy.Login) { l.Password = "wrongpass" }),
		"v3priv":   change(func(l *policy.Login) { l.Privacy = "wrongpass" }),
	})
	for _, x := range []struct{ server, login string }{{"127.0.3.1", "v2"}, {"127.0.3.2", "v3"}, {"127.0.3.2", "v3auth"}, {"127.0.3.3", "v3sha256"}} {
		r, err := p.SNMP(bg, x.server, x.login, nil, 50, wait)
		want(t, r, err, true, "answers: r1")
		r, err = p.SNMP(bg, x.server, x.login, []string{"ifName"}, 50, wait)
		want(t, r, err, true, "answers")
		if s := fmt.Sprint(r.Facts); !strings.Contains(s, "{ifName.1 ge-0/0/0} {ifName.2 ge-0/0/1}}") && !strings.Contains(s, "{ifName.1 ge-0/0/0} {ifName.2 ge-0/0/1}]") {
			t.Error(s)
		}
	}
	r, err := p.SNMP(bg, "127.0.3.1", "v2", []string{"1.3.6.1.9.9"}, 50, wait)
	want(t, r, err, false, "not all values exist")
	r, err = p.SNMP(bg, "127.0.3.1", "v2wrong", nil, 50, wait)
	want(t, r, err, false, "no answer", "community is wrong")
	r, err = p.SNMP(bg, "127.0.3.2", "v3user", nil, 50, wait)
	want(t, r, err, false, "does not know this SNMPv3 user")
	r, err = p.SNMP(bg, "127.0.3.2", "v3pass", nil, 50, wait)
	want(t, r, err, false, "password or its hash method is wrong")
	r, err = p.SNMP(bg, "127.0.3.2", "v3priv", nil, 50, wait)
	want(t, r, err, false, "privacy password is wrong")
}

// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/marufyunus/netquerymcp/internal/ber"
	"github.com/marufyunus/netquerymcp/internal/policy"
)

func readBER(r io.Reader) (ber.Item, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return ber.Item{}, err
	}
	n := int(head[1])
	if n >= 0x80 {
		count := n & 0x7f
		if count == 0 || count > 3 && count != 4 {
			return ber.Item{}, ber.ErrShort
		}
		more := make([]byte, count)
		if _, err := io.ReadFull(r, more); err != nil {
			return ber.Item{}, err
		}
		n = 0
		for _, c := range more {
			n = n<<8 | int(c)
		}
	}
	if n > 4<<20 {
		return ber.Item{}, errors.New("the answer is too large")
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return ber.Item{Tag: head[0], Body: body}, err
}

type ldapConn struct {
	net.Conn
	id int64
}

// call sends one request and collects the answers up to the final one.
func (c *ldapConn) call(op []byte) (entries []ber.Item, code int64, message string, err error) {
	c.id++
	if _, err = c.Write(ber.Seq(ber.Int(c.id), op)); err != nil {
		return
	}
	for {
		m, err := readBER(c)
		if err != nil {
			return nil, 0, "", err
		}
		parts, err := m.List()
		if err != nil || len(parts) < 2 {
			return nil, 0, "", ber.ErrShort
		}
		if parts[0].Int() != c.id {
			continue
		}
		if parts[1].Tag == 0x64 { // a search result
			entries = append(entries, parts[1])
			continue
		}
		if parts[1].Tag == 0x73 { // a pointer to another server
			continue
		}
		f, err := parts[1].List()
		if err != nil || len(f) < 3 {
			return nil, 0, "", ber.ErrShort
		}
		return entries, f[0].Int(), clean(f[2].String(), 300), nil
	}
}

func search(base string, scope int64, filter []byte, limit int64, attributes ...string) []byte {
	var list []byte
	for _, a := range attributes {
		list = append(list, ber.Str(a)...)
	}
	return ber.TLV(0x63, ber.Str(base), ber.IntTag(ber.Enumerated, scope), ber.IntTag(ber.Enumerated, 0), ber.Int(limit), ber.Int(10),
		ber.TLV(ber.Boolean, []byte{0}), filter, ber.Seq(list))
}

type entry struct {
	dn     string
	values map[string][]string
}

func readEntry(i ber.Item) entry {
	e := entry{values: map[string][]string{}}
	f, _ := i.List()
	if len(f) < 2 {
		return e
	}
	e.dn = clean(f[0].String(), 300)
	attrs, _ := f[1].List()
	for _, a := range attrs {
		if p, _ := a.List(); len(p) == 2 {
			vals, _ := p[1].List()
			for _, v := range vals {
				e.values[strings.ToLower(p[0].String())] = append(e.values[strings.ToLower(p[0].String())], clean(v.String(), 200))
			}
		}
	}
	return e
}

var ldapCodes = map[int64]string{1: "operations error", 8: "stronger authentication required", 13: "encryption required", 32: "no such object",
	34: "the name is not valid", 48: "this kind of login is not allowed", 49: "wrong name or password", 50: "not enough rights", 51: "busy", 52: "unavailable", 53: "unwilling to perform"}

// What Active Directory adds to code 49.
var adCodes = map[string]string{"525": "the user does not exist", "52e": "the password is wrong", "530": "the user may not log in at this time",
	"531": "the user may not log in from this machine", "532": "the password has run out", "533": "the account is disabled", "568": "the user is in too many groups",
	"701": "the account has run out", "773": "the user must change the password first", "775": "the account is locked"}

// LDAPOptions are the inputs of LDAP.
type LDAPOptions struct {
	Server, Login, Security, Find, Base string
	Port                                int
	Timeout                             time.Duration
}

// LDAP asks a directory who it is, and logs a test account in.
func (p *Prober) LDAP(ctx context.Context, o LDAPOptions) (*Result, error) {
	t, err := p.find(ctx, o.Server)
	if err != nil {
		return nil, err
	}
	var l policy.Login
	if o.Login != "" {
		if l, err = p.Guard.Login(o.Login, "ldap", t); err != nil {
			return nil, err
		}
	}
	mode := strings.ToLower(o.Security)
	if mode == "" {
		mode = map[bool]string{true: "ldaps", false: "none"}[o.Port == 636 || o.Port == 3269]
		if o.Port == 0 && o.Login != "" {
			mode = "starttls"
		}
	}
	if o.Port == 0 {
		o.Port = map[bool]int{true: 636, false: 389}[mode == "ldaps"]
	}
	start := time.Now()
	raw, err := p.dial(ctx, "tcp", t, o.Port, o.Timeout)
	if err != nil {
		return unreached("LDAP", t, o.Port, "tcp", err), nil
	}
	defer raw.Close()
	r := &Result{OK: true}
	r.Facts.Add("address", t.IP.String())
	r.Facts.Add("security", mode)
	c := &ldapConn{Conn: raw}
	lost := func(err error) *Result {
		x := bad("Another program may use this port, or it expects encryption from the start", "LDAP on %s port %d does not talk LDAP: %s", t, o.Port, clean(err.Error(), 150))
		x.Facts = r.Facts
		return x.next("Try security=ldaps or security=starttls, or use tls_check on port 636")
	}
	switch mode {
	case "none":
	case "starttls":
		_, code, text, err := c.call(ber.TLV(0x77, ber.TLV(0x80, []byte("1.3.6.1.4.1.1466.20037"))))
		if err != nil {
			return lost(err), nil
		}
		if code != 0 {
			x := bad(text, "LDAP on %s works, but refuses encryption with STARTTLS", t)
			x.Facts = r.Facts
			return x.next("The server probably has no certificate. Try security=ldaps, or security=none to test without encryption"), nil
		}
		fallthrough
	case "ldaps":
		s, note, err := wrapTLS(raw, t.Host, o.Timeout)
		if err != nil {
			return lost(err), nil
		}
		if note != "" {
			r.Facts.Add("certificate", note)
			if o.Login != "" {
				r.OK = false
				r.Summary = "LDAP on " + t.String() + " has a certificate that clients will not trust, so the password was not sent"
				r.Why = note
				return r.next("Use tls_check with target=" + t.Host + " for the details"), nil
			}
		}
		c.Conn = s
	default:
		return nil, errors.New("security is none, starttls or ldaps")
	}
	all := ber.TLV(0x87, []byte("objectClass"))
	entries, code, text, err := c.call(search("", 0, all, 1, "namingContexts", "defaultNamingContext", "dnsHostName", "vendorName", "vendorVersion", "currentTime", "isSynchronized", "supportedSASLMechanisms"))
	if err != nil {
		return lost(err), nil
	}
	base := ""
	if len(entries) > 0 {
		e := readEntry(entries[0])
		for _, n := range []string{"dnshostname", "vendorname", "vendorversion", "namingcontexts", "issynchronized"} {
			if v := e.values[n]; len(v) > 0 {
				r.Facts.Add(n, strings.Join(v, "; "))
			}
		}
		if v := append(e.values["defaultnamingcontext"], e.values["namingcontexts"]...); len(v) > 0 {
			base = v[0]
		}
	} else if code != 0 {
		r.Facts.Add("anonymous", fmt.Sprintf("%s %s", ldapCodes[code], text))
	}
	r.Summary = fmt.Sprintf("LDAP on %s answers", t)
	if o.Login != "" {
		_, code, text, err := c.call(ber.TLV(0x60, ber.Int(3), ber.Str(l.Username), ber.TLV(0x80, []byte(l.Password))))
		if err != nil {
			return lost(err), nil
		}
		r.Facts.Add("user", l.Username)
		if code != 0 {
			r.OK, r.Summary = false, fmt.Sprintf("LDAP on %s works, but rejects %s", t, l.Username)
			r.Why = ldapCodes[code]
			if m := regexp.MustCompile(`data ([0-9a-f]+)`).FindStringSubmatch(text); m != nil && adCodes[m[1]] != "" {
				r.Why = adCodes[m[1]]
			}
			if r.Why == "" {
				r.Why = fmt.Sprintf("LDAP error %d", code)
			}
			r.Why = strings.ToUpper(r.Why[:1]) + r.Why[1:]
			r.Facts.Add("server_says", text)
			if code == 8 || code == 13 {
				r.Next = "Use security=starttls or security=ldaps"
			}
			return r, nil
		}
		r.Summary = fmt.Sprintf("LDAP on %s accepts %s", t, l.Username)
	}
	if o.Find != "" {
		if o.Base != "" {
			base = o.Base
		}
		name := []byte(o.Find)
		var match []byte
		for _, a := range []string{"uid", "sAMAccountName", "userPrincipalName", "mail", "cn"} {
			match = append(match, ber.TLV(0xa3, ber.Str(a), ber.Str(string(name)))...)
		}
		found, code, text, err := c.call(search(base, 2, ber.TLV(0xa1, match), 5, "cn", "mail", "memberOf", "userAccountControl", "objectClass"))
		if err != nil {
			return lost(err), nil
		}
		switch {
		case code != 0 && code != 4 && len(found) == 0:
			r.OK, r.Summary = false, fmt.Sprintf("LDAP on %s refuses the search: %s", t, ldapCodes[code])
			r.Why = text
			if o.Login == "" {
				r.Next = "Most directories only search after a login. Give the login parameter"
			}
		case len(found) == 0:
			r.OK, r.Summary = false, fmt.Sprintf("%s is not in the directory below %s", o.Find, base)
			r.Why = "There is no such entry, or this account may not see it"
		default:
			var list []map[string]any
			for _, f := range found {
				e := readEntry(f)
				m := map[string]any{"dn": e.dn}
				for k, v := range e.values {
					m[k] = v
				}
				list = append(list, m)
			}
			r.Facts.Add("found", list)
			r.Summary += fmt.Sprintf(", and %s is in it", o.Find)
		}
	}
	r.Facts.Add("ms", ms(time.Since(start)))
	return r, nil
}

func wrapTLS(c net.Conn, host string, timeout time.Duration) (net.Conn, string, error) {
	s := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: serverName(host), MinVersion: tls.VersionTLS10})
	s.SetDeadline(time.Now().Add(timeout))
	if err := s.Handshake(); err != nil {
		return nil, "", err
	}
	state := s.ConnectionState()
	return s, distrust(state.PeerCertificates, host), nil
}

func context1(n byte, b []byte) []byte { return ber.TLV(0xa0|n, b) }

func generalString(s string) []byte { return ber.TLV(ber.General, []byte(s)) }

func principal(kind int64, parts ...string) []byte {
	var names []byte
	for _, x := range parts {
		names = append(names, generalString(x)...)
	}
	return ber.Seq(context1(0, ber.Int(kind)), context1(1, ber.Seq(names)))
}

var kerberosCodes = map[int64]string{6: "the user is not known", 7: "the service is not known", 12: "a policy refuses it", 14: "no common encryption type", 18: "the account is locked, disabled or has run out",
	23: "the password has run out", 24: "the password is wrong", 25: "a password is needed", 29: "a service it needs is not available", 37: "the clocks differ too much", 52: "the answer needs TCP", 68: "this server is for another realm"}

// Kerberos asks a KDC for a ticket without a password. Any sensible answer
// proves that it works, and tells the time of its clock.
func (p *Prober) Kerberos(ctx context.Context, realm, server, user string, timeout time.Duration) (*Result, error) {
	realm = strings.ToUpper(strings.TrimSpace(realm))
	if realm == "" {
		return nil, errors.New("give the realm, such as EXAMPLE.COM")
	}
	if server == "" {
		list := p.serversOf(ctx, "_kerberos._tcp."+strings.ToLower(realm), timeout)
		if len(list) == 0 {
			return bad("The SRV records _kerberos._tcp."+strings.ToLower(realm)+" are missing, or the DNS server of the test machine does not know this domain",
				"DNS names no Kerberos server for %s", realm).next("Give the server yourself in \"target\""), nil
		}
		server = list[0]
	}
	t, err := p.find(ctx, server)
	if err != nil {
		return nil, err
	}
	probeUser := user == ""
	if probeUser {
		user = "netquerymcp-check"
	}
	nonce := int64(random32() & 0x7fffffff)
	req := ber.TLV(0x6a, ber.Seq(context1(1, ber.Int(5)), context1(2, ber.Int(10)), context1(4, ber.Seq(
		context1(0, ber.TLV(ber.BitString, []byte{0, 0, 0, 0, 0})),
		context1(1, principal(1, user)),
		context1(2, generalString(realm)),
		context1(3, principal(2, "krbtgt", realm)),
		context1(5, ber.TLV(ber.Time, []byte("20370913024805Z"))),
		context1(7, ber.Int(nonce)),
		context1(8, ber.Seq(ber.Int(18), ber.Int(17), ber.Int(20), ber.Int(19), ber.Int(23)))))))
	c, err := p.dial(ctx, "tcp", t, 88, timeout)
	if err != nil {
		return unreached("Kerberos", t, 88, "tcp", err), nil
	}
	defer c.Close()
	start := time.Now()
	c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(req))), req...))
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		if kindOf(err) == silent {
			return unreached("Kerberos", t, 88, "tcp", err), nil
		}
		return bad("Another program may use port 88", "%s closes the connection without a Kerberos answer", t), nil
	}
	got := time.Now()
	reply := readUpTo(c, int64(min(binary.BigEndian.Uint32(head), 65535)))
	r := &Result{}
	r.Facts.Add("server", t.String())
	r.Facts.Add("ms", ms(got.Sub(start)))
	msg, _, err := ber.Next(reply)
	if err != nil {
		return bad("Another program may use port 88", "%s does not talk Kerberos", t), nil
	}
	if msg.Tag == 0x6b { // a ticket without asking for a password
		r.OK, r.Summary = false, fmt.Sprintf("Kerberos works for %s, but gives a ticket for %s without a password", realm, user)
		r.Why = "Pre-authentication is turned off for this account, so attackers can guess its password offline"
		r.Next = "Turn pre-authentication on for this account"
		return r, nil
	}
	if msg.Tag != 0x7e {
		return bad("Another program may use port 88", "%s sent an unexpected Kerberos answer", t), nil
	}
	seq, _, err := ber.Next(msg.Body)
	fields, err2 := seq.List()
	if err != nil || err2 != nil {
		return nil, ber.ErrShort
	}
	code := int64(-1)
	skew := time.Duration(0)
	for _, f := range fields {
		in, _, err := ber.Next(f.Body)
		if err != nil {
			continue
		}
		switch f.Tag {
		case 0xa4:
			if at, err := time.Parse("20060102150405Z", in.String()); err == nil {
				skew = at.Sub(got.UTC().Truncate(time.Second))
				r.Facts.Add("clock_difference_seconds", int(skew.Seconds()))
			}
		case 0xa6:
			code = in.Int()
		}
	}
	r.Facts.Add("answer", fmt.Sprintf("%d: %s", code, kerberosCodes[code]))
	switch {
	case skew.Abs() > 4*time.Minute:
		r.Summary = fmt.Sprintf("Kerberos for %s answers, but its clock differs from the test server by %s", realm, span(skew))
		r.Why = "Logins fail once clocks differ by more than 5 minutes"
		r.Next = "Use ntp_check on the time servers to see which clock is wrong"
	case code == 25 || code == 6 && probeUser:
		r.OK, r.Summary = true, fmt.Sprintf("Kerberos works for %s", realm)
		if !probeUser {
			r.Summary += ", and it knows " + user
		}
	case code == 6:
		r.Summary = fmt.Sprintf("Kerberos works for %s, but does not know %s", realm, user)
		r.Why = "The user name is wrong, or the account is in another realm"
	case code == 68:
		r.Summary = fmt.Sprintf("The Kerberos server %s does not serve %s", t, realm)
		r.Why = "The realm is wrong, or this is the server of another domain"
	default:
		r.Summary = fmt.Sprintf("Kerberos on %s answers with error %d", t, code)
		if r.Why = kerberosCodes[code]; r.Why != "" {
			r.Why = strings.ToUpper(r.Why[:1]) + r.Why[1:]
		}
	}
	return r, nil
}

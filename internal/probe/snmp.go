// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/marufyunus/netquerymcp/internal/ber"
	"github.com/marufyunus/netquerymcp/internal/policy"
)

var oidNames = map[string]string{
	"sysDescr": "1.3.6.1.2.1.1.1.0", "sysUpTime": "1.3.6.1.2.1.1.3.0", "sysContact": "1.3.6.1.2.1.1.4.0", "sysName": "1.3.6.1.2.1.1.5.0", "sysLocation": "1.3.6.1.2.1.1.6.0",
	"ifNumber": "1.3.6.1.2.1.2.1.0", "ifDescr": "1.3.6.1.2.1.2.2.1.2", "ifAdminStatus": "1.3.6.1.2.1.2.2.1.7", "ifOperStatus": "1.3.6.1.2.1.2.2.1.8", "ifInErrors": "1.3.6.1.2.1.2.2.1.14", "ifOutErrors": "1.3.6.1.2.1.2.2.1.20",
	"ifName": "1.3.6.1.2.1.31.1.1.1.1", "ifHCInOctets": "1.3.6.1.2.1.31.1.1.1.6", "ifHCOutOctets": "1.3.6.1.2.1.31.1.1.1.10", "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15", "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
	"bgpPeerState": "1.3.6.1.2.1.15.3.1.2", "lldpRemSysName": "1.0.8802.1.1.2.1.4.1.1.9", "lldpRemPortId": "1.0.8802.1.1.2.1.4.1.1.7",
}

func packOID(s string) ([]byte, error) {
	parts := strings.Split(strings.Trim(s, "."), ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("%q is not an OID", s)
	}
	var n []uint64
	for _, p := range parts {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%q is not an OID", s)
		}
		n = append(n, v)
	}
	n = append([]uint64{n[0]*40 + n[1]}, n[2:]...)
	var out []byte
	for _, v := range n {
		b := []byte{byte(v & 127)}
		for v >>= 7; v > 0; v >>= 7 {
			b = append([]byte{byte(v&127) | 128}, b...)
		}
		out = append(out, b...)
	}
	return ber.TLV(ber.OID, out), nil
}

func readOID(b []byte) string {
	var parts []string
	v := uint64(0)
	for _, c := range b {
		v = v<<7 | uint64(c&127)
		if c&128 == 0 {
			if parts == nil {
				first := min(v/40, 2)
				parts = append(parts, strconv.FormatUint(first, 10), strconv.FormatUint(v-first*40, 10))
			} else {
				parts = append(parts, strconv.FormatUint(v, 10))
			}
			v = 0
		}
	}
	return strings.Join(parts, ".")
}

func niceOID(o string) string {
	best, name := "", ""
	for n, x := range oidNames {
		if (o == x || strings.HasPrefix(o, x+".")) && len(x) > len(best) {
			best, name = x, n
		}
	}
	if best == "" {
		return o
	}
	return name + strings.TrimPrefix(o, best)
}

func snmpValue(i ber.Item) any {
	switch i.Tag {
	case ber.Integer:
		return i.Int()
	case ber.OctetString:
		text := utf8.Valid(i.Body)
		for _, r := range string(i.Body) {
			text = text && (unicode.IsPrint(r) || unicode.IsSpace(r))
		}
		if !text {
			return hex.EncodeToString(i.Body)
		}
		return clean(i.String(), 500)
	case ber.OID:
		return readOID(i.Body)
	case 0x40:
		if ip, ok := netip.AddrFromSlice(i.Body); ok {
			return ip.String()
		}
	case 0x41, 0x42, 0x46:
		return i.Uint()
	case 0x43:
		return (time.Duration(i.Uint()) * 10 * time.Millisecond).Round(time.Second).String()
	case 0x80, 0x81:
		return "does not exist"
	case 0x82:
		return "end"
	}
	return hex.EncodeToString(i.Body)
}

type binding struct {
	oid   string
	value ber.Item
}

type snmpClient struct {
	net.Conn
	login   policy.Login
	version string
	timeout time.Duration
	hash    func() hash.Hash
	cut     int
	engine  []byte
	boots   uint32
	clock   uint32
	seen    time.Time
	key     []byte
	private []byte
}

// localKey turns a password into the key for one device, as in RFC 3414.
func localKey(h func() hash.Hash, password string, engine []byte) []byte {
	d := h()
	b := []byte(password)
	block := make([]byte, 0, 64)
	for i, n := 0, 0; n < 1<<20; n += 64 {
		block = block[:0]
		for range 64 {
			block = append(block, b[i%len(b)])
			i++
		}
		d.Write(block)
	}
	k := d.Sum(nil)
	d = h()
	d.Write(k)
	d.Write(engine)
	d.Write(k)
	return d.Sum(nil)
}

func (c *snmpClient) pdu(kind byte, id int64, oids [][]byte) []byte {
	var list []byte
	for _, o := range oids {
		list = append(list, ber.Seq(o, []byte{ber.Null, 0})...)
	}
	return ber.TLV(kind, ber.Int(id), ber.Int(0), ber.Int(0), ber.Seq(list))
}

var errSNMP = map[string]string{
	"1.3.6.1.6.3.15.1.1.1.0": "The device does not support this level of security for the user",
	"1.3.6.1.6.3.15.1.1.2.0": "The device does not accept the time of the request",
	"1.3.6.1.6.3.15.1.1.3.0": "The device does not know this SNMPv3 user",
	"1.3.6.1.6.3.15.1.1.5.0": "The SNMPv3 password or its hash method is wrong",
	"1.3.6.1.6.3.15.1.1.6.0": "The SNMPv3 privacy password is wrong",
}

type snmpProblem struct{ why string }

func (s *snmpProblem) Error() string { return s.why }

func (c *snmpClient) get(kind byte, oids ...[]byte) ([]binding, error) {
	if c.version != "3" {
		return c.getPlain(kind, oids)
	}
	if c.engine == nil {
		if _, err := c.getV3(kind, nil, true); err != nil && c.engine == nil {
			return nil, err
		}
	}
	for try := 0; ; try++ {
		b, err := c.getV3(kind, oids, false)
		var s *snmpProblem
		if errors.As(err, &s) && strings.Contains(s.why, "time of the request") && try < 2 {
			continue // the answer carried the right time
		}
		return b, err
	}
}

func bindings(pdu ber.Item, id int64) ([]binding, error) {
	f, err := pdu.List()
	if err != nil || len(f) < 4 || f[0].Int() != id {
		return nil, ber.ErrShort
	}
	if s := f[1].Int(); s != 0 && s != 2 {
		return nil, &snmpProblem{fmt.Sprintf("The device reports the error %d", s)}
	}
	list, err := f[3].List()
	if err != nil {
		return nil, err
	}
	var out []binding
	for _, l := range list {
		if v, err := l.List(); err == nil && len(v) == 2 {
			b := binding{readOID(v[0].Body), v[1]}
			if f[1].Int() == 2 {
				b.value = ber.Item{Tag: 0x80}
			}
			out = append(out, b)
		}
	}
	return out, nil
}

func (c *snmpClient) getPlain(kind byte, oids [][]byte) ([]binding, error) {
	id := int64(random32() & 0x7fffffff)
	version := map[string]int64{"1": 0, "2c": 1}[c.version]
	req := ber.Seq(ber.Int(version), ber.Str(c.login.Secret), c.pdu(kind, id, oids))
	var out []binding
	var problem error
	_, _, err := ask(c, req, c.timeout, func(b []byte) bool {
		m, _, err := ber.Next(b)
		f, err2 := m.List()
		if err != nil || err2 != nil || len(f) < 3 {
			return false
		}
		out, problem = bindings(f[2], id)
		return !errors.Is(problem, ber.ErrShort)
	})
	if err != nil {
		return nil, err
	}
	return out, problem
}

func (c *snmpClient) getV3(kind byte, oids [][]byte, discover bool) ([]binding, error) {
	id := int64(random32() & 0x7fffffff)
	flags, user := byte(4), "" // please report problems
	if !discover {
		user = c.login.Username
		if c.login.Password != "" {
			flags |= 1
		}
		if c.login.Privacy != "" {
			flags |= 2
		}
	}
	scoped := ber.Seq(ber.TLV(ber.OctetString, c.engine), ber.Str(""), c.pdu(kind, id, oids))
	now := c.clock + uint32(time.Since(c.seen).Seconds())
	if discover {
		now = 0
	}
	var salt []byte
	if flags&2 != 0 {
		salt = random(8)
		block, _ := aes.NewCipher(c.private[:16])
		iv := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, c.boots), now)
		out := make([]byte, len(scoped))
		cipher.NewCFBEncrypter(block, append(iv, salt...)).XORKeyStream(out, scoped)
		scoped = ber.TLV(ber.OctetString, out)
	}
	build := func(mac []byte) []byte {
		return ber.Seq(ber.Int(3), ber.Seq(ber.Int(id), ber.Int(65507), ber.TLV(ber.OctetString, []byte{flags}), ber.Int(3)),
			ber.TLV(ber.OctetString, ber.Seq(ber.TLV(ber.OctetString, c.engine), ber.Int(int64(c.boots)), ber.Int(int64(now)), ber.Str(user), ber.TLV(ber.OctetString, mac), ber.TLV(ber.OctetString, salt))), scoped)
	}
	req := build(nil)
	if flags&1 != 0 {
		m := hmac.New(c.hash, c.key)
		m.Write(build(make([]byte, c.cut)))
		req = build(m.Sum(nil)[:c.cut])
	}
	var out []binding
	var problem error
	_, _, err := ask(c, req, c.timeout, func(b []byte) bool {
		m, _, err := ber.Next(b)
		f, err2 := m.List()
		if err != nil || err2 != nil || len(f) < 4 {
			return false
		}
		sec, _, err := ber.Next(f[2].Body)
		u, err2 := sec.List()
		head, err3 := f[1].List()
		if err != nil || err2 != nil || err3 != nil || len(u) < 6 || len(head) < 3 || head[0].Int() != id || len(head[2].Body) == 0 {
			return false
		}
		if c.engine == nil && len(u[0].Body) > 0 {
			c.engine = slices.Clone(u[0].Body)
			if c.login.Password != "" {
				c.key = localKey(c.hash, c.login.Password, c.engine)
			}
			if c.login.Privacy != "" {
				c.private = localKey(c.hash, c.login.Privacy, c.engine)
			}
		}
		if u[1].Int() != 0 || u[2].Int() != 0 {
			c.boots, c.clock, c.seen = uint32(u[1].Int()), uint32(u[2].Int()), time.Now()
		}
		data := f[3]
		if head[2].Body[0]&2 != 0 && len(u[5].Body) == 8 && len(c.private) >= 16 {
			block, _ := aes.NewCipher(c.private[:16])
			iv := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(u[1].Int())), uint32(u[2].Int()))
			plain := make([]byte, len(data.Body))
			cipher.NewCFBDecrypter(block, append(iv, u[5].Body...)).XORKeyStream(plain, data.Body)
			if data, _, err = ber.Next(plain); err != nil {
				problem = &snmpProblem{"The SNMPv3 privacy password is wrong"}
				return true
			}
		}
		s, err := data.List()
		if err != nil || len(s) < 3 {
			return false
		}
		if s[2].Tag == 0xa8 { // a report instead of an answer
			out, problem = nil, nil
			if p, err := s[2].List(); err == nil && len(p) == 4 {
				if l, err := p[3].List(); err == nil && len(l) > 0 {
					if v, err := l[0].List(); err == nil && len(v) == 2 && !discover {
						why := errSNMP[readOID(v[0].Body)]
						if why == "" {
							why = "The device refuses the request: " + readOID(v[0].Body)
						}
						problem = &snmpProblem{why}
					}
				}
			}
			return true
		}
		out, problem = bindings(s[2], id)
		return true
	})
	if err != nil {
		return nil, err
	}
	return out, problem
}

// SNMP reads values from a device.
func (p *Prober) SNMP(ctx context.Context, server, login string, oids []string, most int, timeout time.Duration) (*Result, error) {
	t, err := p.find(ctx, server)
	if err != nil {
		return nil, err
	}
	l, err := p.Guard.Login(login, "snmp", t)
	if err != nil {
		return nil, err
	}
	conn, err := p.dial(ctx, "udp", t, 161, timeout)
	if err != nil {
		return unreached("SNMP", t, 161, "udp", err), nil
	}
	defer conn.Close()
	c := &snmpClient{Conn: conn, login: l, version: "2c", timeout: timeout, hash: sha1.New, cut: 12}
	if l.Username != "" {
		c.version = "3"
		if l.Password != "" && len(l.Password) < 8 || l.Privacy != "" && (len(l.Privacy) < 8 || l.Password == "") {
			return nil, errors.New("this SNMPv3 login is not valid: passwords need at least 8 characters, and privacy needs a password too")
		}
		switch strings.ToLower(l.AuthHash) {
		case "", "sha":
		case "md5":
			c.hash = md5.New
		case "sha256":
			c.hash, c.cut = sha256.New, 24
		default:
			return nil, errors.New("this SNMPv3 login is not valid: auth_hash is md5, sha or sha256")
		}
	}
	whole := len(oids) == 0
	if whole {
		oids = []string{"sysName", "sysDescr", "sysUpTime", "sysLocation"}
	}
	r := &Result{OK: true}
	r.Facts.Add("address", t.IP.String())
	r.Facts.Add("version", c.version)
	values := Facts{}
	start := time.Now()
	for _, o := range oids {
		name := o
		if x, ok := oidNames[o]; ok {
			o = x
		}
		q, err := packOID(o)
		if err != nil {
			return nil, fmt.Errorf("%w. Give numbers such as 1.3.6.1.2.1.1.5.0, or one of the known names: sysName, sysDescr, sysUpTime, ifName, ifOperStatus, ifAlias, ifHighSpeed, ifInErrors, bgpPeerState, lldpRemSysName", err)
		}
		got, err := c.get(0xa0, q)
		if err != nil {
			var s *snmpProblem
			if errors.As(err, &s) {
				r.OK, r.Summary, r.Why = false, "SNMP on "+t.String()+" answers, but refuses the login", s.why
				return r, nil
			}
			x := unreached("SNMP", t, 161, "udp", err)
			if kindOf(err) == silent {
				x.Why = "A device stays silent if the community is wrong or the test server is not on its list of managers. SNMP may also be off, or a firewall drops it"
			}
			return x, nil
		}
		if len(got) == 1 && got[0].value.Tag != 0x80 && got[0].value.Tag != 0x81 {
			values.Add(niceOID(got[0].oid), snmpValue(got[0].value))
			continue
		}
		// Not a single value, so read the column.
		at, count := q, 0
		for count < most {
			next, err := c.get(0xa1, at)
			if err != nil || len(next) == 0 || !strings.HasPrefix(next[0].oid, strings.Trim(o, ".")+".") || next[0].value.Tag == 0x82 {
				break
			}
			values.Add(niceOID(next[0].oid), snmpValue(next[0].value))
			if at, err = packOID(next[0].oid); err != nil {
				break
			}
			count++
		}
		if count == 0 {
			values.Add(name, "does not exist on this device")
			r.OK = r.OK && whole
		}
		if count == most {
			r.Facts.Add("note", fmt.Sprintf("Only the first %d values of %s are shown. Raise max_values for more", most, name))
		}
	}
	r.Facts.Add("values", values)
	r.Facts.Add("ms", ms(time.Since(start)))
	r.Summary = fmt.Sprintf("SNMP on %s answers", t)
	for _, v := range values {
		if v.Name == "sysName" {
			r.Summary += fmt.Sprintf(": %v", v.Value)
		}
	}
	if !r.OK {
		r.Summary += ", but not all values exist on it"
	}
	return r, nil
}

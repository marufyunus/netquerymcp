// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/marufyunus/netquerymcp/internal/policy"
)

func radiusHide(password, secret string, auth []byte) []byte {
	b := []byte(password)
	for len(b)%16 != 0 || len(b) == 0 {
		b = append(b, 0)
	}
	last := auth
	for i := 0; i < len(b); i += 16 {
		h := md5.Sum(append([]byte(secret), last...))
		for j := range 16 {
			b[i+j] ^= h[j]
		}
		last = b[i : i+16]
	}
	return b
}

func attribute(t byte, v []byte) []byte { return append([]byte{t, byte(len(v) + 2)}, v...) }

var radiusNames = map[byte]string{6: "Service-Type", 7: "Framed-Protocol", 8: "Framed-IP-Address", 11: "Filter-Id", 18: "Reply-Message", 25: "Class",
	27: "Session-Timeout", 28: "Idle-Timeout", 64: "Tunnel-Type", 65: "Tunnel-Medium-Type", 81: "Tunnel-Private-Group-Id"}

func radiusAttributes(b []byte) (out []string) {
	for len(b) >= 2 && int(b[1]) >= 2 && int(b[1]) <= len(b) {
		t, v := b[0], b[2:b[1]]
		b = b[b[1]:]
		switch {
		case t == 80 || t == 25:
		case t == 26 && len(v) > 6:
			vendor := binary.BigEndian.Uint32(v)
			name := map[uint32]string{9: "Cisco", 14823: "Aruba", 2636: "Juniper", 311: "Microsoft", 25506: "H3C", 11: "HP"}[vendor]
			if name == "" {
				name = fmt.Sprintf("Vendor %d", vendor)
			}
			out = append(out, fmt.Sprintf("%s attribute %d: %s", name, v[4], clean(string(v[6:]), 100)))
		case t == 6 || t == 7 || t == 27 || t == 28 || t == 64 || t == 65:
			if len(v) == 4 {
				out = append(out, fmt.Sprintf("%s: %d", radiusNames[t], binary.BigEndian.Uint32(v)&0xffffff))
			}
		case t == 8 && len(v) == 4:
			ip, _ := netip.AddrFromSlice(v)
			out = append(out, "Framed-IP-Address: "+ip.String())
		case radiusNames[t] != "":
			out = append(out, radiusNames[t]+": "+clean(string(v), 200))
		default:
			out = append(out, fmt.Sprintf("attribute %d, %d bytes", t, len(v)))
		}
	}
	return out
}

// RADIUS logs a test account in.
func (p *Prober) RADIUS(ctx context.Context, server, login, method string, port int, timeout time.Duration) (*Result, error) {
	t, err := p.find(ctx, server)
	if err != nil {
		return nil, err
	}
	l, err := p.Guard.Login(login, "radius", t)
	if err != nil {
		return nil, err
	}
	c, err := p.dial(ctx, "udp", t, port, timeout)
	if err != nil {
		return unreached("RADIUS", t, port, "udp", err), nil
	}
	defer c.Close()
	id, auth := random(1)[0], random(16)
	attrs := attribute(1, []byte(l.Username))
	switch strings.ToLower(method) {
	case "", "pap":
		if len(l.Password) > 128 {
			return nil, errors.New("the password of this login is too long for RADIUS")
		}
		attrs = append(attrs, attribute(2, radiusHide(l.Password, l.Secret, auth))...)
	case "chap":
		h := md5.Sum(append(append([]byte{id}, l.Password...), auth...))
		attrs = append(attrs, attribute(3, append([]byte{id}, h[:]...))...)
	default:
		return nil, errors.New("method is pap or chap")
	}
	attrs = append(attrs, attribute(32, []byte("netquerymcp"))...)
	attrs = append(attrs, attribute(6, []byte{0, 0, 0, 8})...) // Authenticate-Only
	at := 20 + len(attrs) + 2
	attrs = append(attrs, attribute(80, make([]byte, 16))...)
	msg := append([]byte{1, id, 0, 0}, auth...)
	msg = append(msg, attrs...)
	binary.BigEndian.PutUint16(msg[2:], uint16(len(msg)))
	h := hmac.New(md5.New, []byte(l.Secret))
	h.Write(msg)
	copy(msg[at:], h.Sum(nil))

	b, took, err := ask(c, msg, timeout, func(b []byte) bool {
		return len(b) >= 20 && b[1] == id && int(binary.BigEndian.Uint16(b[2:])) <= len(b) && binary.BigEndian.Uint16(b[2:]) >= 20
	})
	if err != nil {
		r := unreached("RADIUS", t, port, "udp", err)
		if kindOf(err) == silent {
			r.Why = "A RADIUS server stays silent if the test server is not one of its clients, or if the shared secret is wrong. A firewall can be the cause as well"
			r.Next = "Look into the log of the RADIUS server: it names unknown clients and bad secrets"
		}
		return r, nil
	}
	b = b[:binary.BigEndian.Uint16(b[2:])]
	check := md5.New()
	check.Write(b[:4])
	check.Write(auth)
	check.Write(b[20:])
	check.Write([]byte(l.Secret))
	r := &Result{}
	r.Facts.Add("address", t.IP.String())
	r.Facts.Add("user", l.Username)
	r.Facts.Add("ms", ms(took))
	if string(check.Sum(nil)) != string(b[4:20]) {
		r.Summary = "RADIUS on " + t.String() + " answers, but the shared secret is wrong"
		r.Why = "The signature of the answer does not fit the secret of this login"
		r.Next = "Compare the secret for this client on the RADIUS server with the login in the configuration of netquerymcp"
		return r, nil
	}
	if list := radiusAttributes(b[20:]); len(list) > 0 {
		r.Facts.Add("attributes", list)
	}
	switch b[0] {
	case 2:
		r.OK, r.Summary = true, fmt.Sprintf("RADIUS on %s accepts %s", t, l.Username)
	case 3:
		r.Summary = fmt.Sprintf("RADIUS on %s rejects %s", t, l.Username)
		r.Why = "The server works and the shared secret is right. The user, its password or a policy is the cause"
		r.Next = "Look into the log of the RADIUS server for the reason"
	case 11:
		r.Summary = fmt.Sprintf("RADIUS on %s asks %s for a second factor", t, l.Username)
		r.Why = "The server works. This user cannot be tested without a person"
		r.Next = "Use a test account without a second factor"
	default:
		r.Summary = fmt.Sprintf("RADIUS on %s sent an unexpected answer of type %d", t, b[0])
	}
	return r, nil
}

func tacacsMask(body []byte, session []byte, secret string, version, seq byte) {
	var last []byte
	for i := 0; i < len(body); i += 16 {
		h := md5.New()
		h.Write(session)
		h.Write([]byte(secret))
		h.Write([]byte{version, seq})
		h.Write(last)
		last = h.Sum(nil)
		for j := i; j < min(i+16, len(body)); j++ {
			body[j] ^= last[j-i]
		}
	}
}

// TACACS logs a test account in.
func (p *Prober) TACACS(ctx context.Context, server, login string, port int, timeout time.Duration) (*Result, error) {
	t, err := p.find(ctx, server)
	if err != nil {
		return nil, err
	}
	l, err := p.Guard.Login(login, "tacacs", t)
	if err != nil {
		return nil, err
	}
	if len(l.Username) > 255 || len(l.Password) > 255 {
		return nil, errors.New("the name or password of this login is too long for TACACS+")
	}
	start := time.Now()
	c, err := p.dial(ctx, "tcp", t, port, timeout)
	if err != nil {
		return unreached("TACACS+", t, port, "tcp", err), nil
	}
	defer c.Close()
	const version = 0xc1 // the password goes along with the first packet
	session := random(4)
	from, tty := "netquerymcp", "test"
	body := []byte{1, 1, 2, 1, byte(len(l.Username)), byte(len(tty)), byte(len(from)), byte(len(l.Password))}
	body = append(body, l.Username+tty+from+l.Password...)
	tacacsMask(body, session, l.Secret, version, 1)
	head := append([]byte{version, 1, 1, 0}, session...)
	head = binary.BigEndian.AppendUint32(head, uint32(len(body)))
	c.Write(append(head, body...))
	r := &Result{}
	r.Facts.Add("address", t.IP.String())
	r.Facts.Add("user", l.Username)
	got := make([]byte, 12)
	if _, err := io.ReadFull(c, got); err != nil {
		if kindOf(err) == silent {
			return unreached("TACACS+", t, port, "tcp", err), nil
		}
		r.Summary = "TACACS+ on " + t.String() + " closes the connection without an answer"
		r.Why = "It does this if the test server is not one of its clients, or if the shared secret is wrong"
		r.Next = "Look into the log of the TACACS+ server"
		return r, nil
	}
	n := binary.BigEndian.Uint32(got[8:])
	reply := readUpTo(c, int64(min(n, 65535)))
	if got[3]&1 == 0 {
		tacacsMask(reply, session, l.Secret, got[0], got[2])
	}
	r.Facts.Add("ms", ms(time.Since(start)))
	if len(reply) < 6 || reply[0] < 1 || reply[0] > 7 && reply[0] != 0x21 || 6+int(binary.BigEndian.Uint16(reply[2:]))+int(binary.BigEndian.Uint16(reply[4:])) != len(reply) {
		r.Summary = "TACACS+ on " + t.String() + " answers, but the shared secret is wrong"
		r.Why = "The answer cannot be decoded with the secret of this login"
		r.Next = "Compare the secret for this client on the TACACS+ server with the login in the configuration of netquerymcp"
		return r, nil
	}
	if text := clean(string(reply[6:6+binary.BigEndian.Uint16(reply[2:])]), 200); text != "" {
		r.Facts.Add("message", text)
	}
	switch reply[0] {
	case 1:
		r.OK, r.Summary = true, fmt.Sprintf("TACACS+ on %s accepts %s", t, l.Username)
	case 2:
		r.Summary = fmt.Sprintf("TACACS+ on %s rejects %s", t, l.Username)
		r.Why = "The server works and the shared secret is right. The user, its password or a policy is the cause"
	case 7:
		r.Summary = fmt.Sprintf("TACACS+ on %s reports an error", t)
		r.Why = "The server may not know this user, may be unable to reach its user database, or the shared secret is wrong"
		r.Next = "Look into the log of the TACACS+ server"
	default:
		r.Summary = fmt.Sprintf("TACACS+ on %s asks for more input (status %d)", t, reply[0])
		r.Why = "The server works. It wants a dialog, for example for a second factor"
	}
	return r, nil
}

var _ = policy.Target{}

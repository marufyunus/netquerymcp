// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package probe tests network services the way a real client uses them.
package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/marufyunus/netquerymcp/internal/policy"
)

// Facts are details in the order in which they were found.
type Facts []Fact

type Fact struct {
	Name  string
	Value any
}

func (f *Facts) Add(name string, value any) { *f = append(*f, Fact{name, value}) }

// Result is what every test gives back.
type Result struct {
	OK      bool
	Summary string // one sentence that answers the question
	Why     string // the likely cause, if something is wrong
	Next    string // what to try next
	Facts   Facts
}

func good(format string, a ...any) *Result {
	return &Result{OK: true, Summary: fmt.Sprintf(format, a...)}
}
func bad(why, format string, a ...any) *Result {
	return &Result{Summary: fmt.Sprintf(format, a...), Why: why}
}

func (r *Result) next(s string) *Result { r.Next = s; return r }

// Prober runs tests under the rules of a guard.
type Prober struct {
	Guard *policy.Guard
	Look  policy.Resolver
}

func (p *Prober) find(ctx context.Context, host string) (policy.Target, error) {
	return p.Guard.Find(ctx, p.Look, host, false)
}

func (p *Prober) find4(ctx context.Context, host string) (policy.Target, error) {
	return p.Guard.Find(ctx, p.Look, host, true)
}

func (p *Prober) dial(ctx context.Context, network string, t policy.Target, port int, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, network, t.Addr(port))
	if err == nil {
		hearRefusals(c)
		c.SetDeadline(time.Now().Add(timeout))
	}
	return c, err
}

// The ways in which reaching a port can fail.
const (
	silent  = "silent"
	refused = "refused"
	noRoute = "no route"
	other   = "other"
)

func kindOf(err error) string {
	var n net.Error
	var op *net.OpError
	switch {
	case errors.As(err, &op) && strings.HasPrefix(op.Net, "udp") && errors.Is(err, errUDPRefused):
		return refused
	case errors.Is(err, errRefused) || strings.Contains(err.Error(), "refused"):
		return refused
	case errors.Is(err, errNoHost), errors.Is(err, errNoNetwork), strings.Contains(err.Error(), "unreachable"):
		return noRoute
	case errors.As(err, &n) && n.Timeout(), errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return silent
	}
	return other
}

// unreached explains why a port could not be used.
func unreached(what string, t policy.Target, port int, network string, err error) *Result {
	r := &Result{Next: fmt.Sprintf("Use diagnose with target=%s and port=%d to see how far it gets", t.Host, port)}
	r.Facts.Add("address", t.IP.String())
	switch kindOf(err) {
	case refused:
		r.Summary = fmt.Sprintf("%s on %s refuses port %d/%s", what, t, port, network)
		r.Why = "The machine is up, but no program listens on this port, or a firewall rejects it"
		r.Next = "Check on the server that the service runs and listens on this port"
	case noRoute:
		r.Summary = fmt.Sprintf("%s cannot be reached: there is no route to it", t)
		r.Why = "A router says the network or the machine cannot be reached, often because the machine is off or a route is missing"
		r.Next = fmt.Sprintf("Use trace_path with target=%s", t.Host)
	case silent:
		r.Summary = fmt.Sprintf("%s on %s gives no answer on port %d/%s", what, t, port, network)
		r.Why = "Usually a firewall drops the packets, or the machine is off"
		if network == "udp" {
			r.Why = "UDP gives no hint: a firewall may drop the packets, the service may be off, or it ignores requests from this address"
		}
	default:
		r.Summary = fmt.Sprintf("%s on %s could not be used: %s", what, t, clean(err.Error(), 200))
	}
	return r
}

// ask sends a UDP request up to three times until an answer fits.
func ask(c net.Conn, request []byte, timeout time.Duration, fits func([]byte) bool) ([]byte, time.Duration, error) {
	buf := make([]byte, 65535)
	var last error = os.ErrDeadlineExceeded
	for range 3 {
		sent := time.Now()
		c.SetDeadline(sent.Add(timeout / 3))
		if _, err := c.Write(request); err != nil {
			last = err
			if kindOf(err) != silent {
				return nil, 0, err
			}
			continue
		}
		for {
			n, err := c.Read(buf)
			if err != nil {
				last = err
				if kindOf(err) == silent {
					break
				}
				return nil, 0, err
			}
			if fits(buf[:n]) {
				return append([]byte(nil), buf[:n]...), time.Since(sent), nil
			}
		}
	}
	return nil, 0, last
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func random32() uint32 { return binary.BigEndian.Uint32(random(4)) }

// clean makes text from a server safe to show: one line, printable, short.
func clean(s string, most int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }), " ")
	if r := []rune(s); len(r) > most {
		s = string(r[:most]) + "..."
	}
	return strings.ToValidUTF8(s, "?")
}

func ms(d time.Duration) float64 {
	return float64(d.Round(10*time.Microsecond)) / float64(time.Millisecond)
}

func readUpTo(r io.Reader, n int64) []byte {
	b, _ := io.ReadAll(io.LimitReader(r, n))
	return b
}

func family(ip netip.Addr) string {
	if ip.Is4() {
		return "4"
	}
	return "6"
}

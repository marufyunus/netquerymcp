// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"time"
)

const since1900 = 2208988800

func ntpTime(b []byte) time.Time {
	s, f := binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])
	return time.Unix(int64(s)-since1900, int64(float64(f)/(1<<32)*1e9))
}

func span(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d < 10*time.Millisecond:
		return fmt.Sprintf("%.2f ms", float64(d)/1e6)
	case d < time.Second:
		return fmt.Sprintf("%.0f ms", float64(d)/1e6)
	case d < 2*time.Minute:
		return fmt.Sprintf("%.1f seconds", d.Seconds())
	}
	return d.Round(time.Second).String()
}

// NTP compares the clocks of time servers.
func (p *Prober) NTP(ctx context.Context, servers []string, most time.Duration, timeout time.Duration) (*Result, error) {
	type view struct {
		Server  string  `json:"server"`
		Status  string  `json:"status"`
		Offset  float64 `json:"offset_ms"`
		Delay   float64 `json:"delay_ms,omitempty"`
		Stratum int     `json:"stratum,omitempty"`
		Source  string  `json:"source,omitempty"`
		Note    string  `json:"note,omitempty"`
		offset  time.Duration
	}
	var views []view
	for _, s := range servers {
		t, err := p.find(ctx, s)
		if err != nil {
			return nil, err
		}
		v := view{Server: s, Status: "ok"}
		c, err := p.dial(ctx, "udp", t, 123, timeout)
		if err != nil {
			return unreached("The time server", t, 123, "udp", err), nil
		}
		req := make([]byte, 48)
		req[0] = 4<<3 | 3
		copy(req[40:], random(8)) // a cookie instead of our time
		b, took, err := ask(c, req, timeout, func(b []byte) bool { return len(b) >= 48 && b[0]&7 == 4 && string(b[24:32]) == string(req[40:]) })
		got := time.Now()
		c.Close()
		if err != nil {
			if len(servers) == 1 {
				return unreached("The time server", t, 123, "udp", err), nil
			}
			v.Status, v.Note = "no answer", kindOf(err)
			views = append(views, v)
			continue
		}
		in, out := ntpTime(b[32:]), ntpTime(b[40:])
		sent := got.Add(-took)
		v.offset = (in.Sub(sent) + out.Sub(got)) / 2
		v.Offset, v.Delay, v.Stratum = ms(v.offset), ms(took-out.Sub(in)), int(b[1])
		if v.Stratum <= 1 {
			v.Source = clean(string(b[12:16]), 4)
		} else if ip, ok := netip.AddrFromSlice(b[12:16]); ok && t.IP.Is4() {
			v.Source = ip.String()
		}
		switch {
		case v.Stratum == 0:
			v.Status, v.Note = "refuses", "it asks clients to go away with the code "+v.Source
		case b[0]>>6 == 3 || v.Stratum >= 16:
			v.Status, v.Note = "not synchronised", "it answers, but says that its own clock is not set"
		}
		views = append(views, v)
	}
	var usable []time.Duration
	r := &Result{OK: true}
	for _, v := range views {
		if v.Status == "ok" {
			usable = append(usable, v.offset)
		} else {
			r.OK = false
			r.Summary = fmt.Sprintf("%s: %s", v.Server, v.Status)
			r.Why = v.Note
		}
	}
	r.Facts.Add("servers", views)
	r.Facts.Add("note", "offset_ms is how far the server is ahead of the clock of the test server")
	if len(usable) == 0 {
		if len(views) > 1 {
			r.Summary = "None of the time servers can be used"
		}
		return r, nil
	}
	sort.Slice(usable, func(i, j int) bool { return usable[i] < usable[j] })
	middle := usable[len(usable)/2]
	spread := usable[len(usable)-1] - usable[0]
	switch {
	case len(usable) >= 3 && middle.Abs() > most && spread < most:
		r.OK, r.Summary = false, fmt.Sprintf("The time servers agree with each other, but the clock of the test server is off by %s", span(middle))
		r.Why = "The clock of the machine that runs netquerymcp is wrong, not the time servers"
	case spread > most:
		worst := views[0]
		for _, v := range views {
			if v.Status == "ok" && (v.offset-middle).Abs() > (worst.offset-middle).Abs() {
				worst = v
			}
		}
		r.OK, r.Summary = false, fmt.Sprintf("The time servers disagree by %s", span(spread))
		r.Why = "One of the clocks is wrong"
		if len(usable) >= 3 {
			r.Why = worst.Server + " is the one that differs"
		}
	case middle.Abs() > most:
		r.OK, r.Summary = false, fmt.Sprintf("%s differs from the clock of the test server by %s", views[0].Server, span(middle))
		r.Why = "Either of the two clocks can be the wrong one"
		r.Next = "Ask three or more time servers at once to see which one is wrong"
	case r.OK:
		r.Summary = fmt.Sprintf("Time is right: within %s, stratum %d", span(time.Duration(math.Max(float64(usable[0].Abs()), float64(usable[len(usable)-1].Abs())))), views[0].Stratum)
	}
	return r, nil
}

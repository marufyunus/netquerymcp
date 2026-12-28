// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// TFTP asks for a file and reads its beginning.
func (p *Prober) TFTP(ctx context.Context, server, file string, port int, timeout time.Duration) (*Result, error) {
	t, err := p.find(ctx, server)
	if err != nil {
		return nil, err
	}
	if file == "" || strings.ContainsAny(file, "\x00\r\n") || len(file) > 400 {
		return nil, errors.New("give the name of a file on the TFTP server in \"file\"")
	}
	conn, err := net.ListenPacket("udp"+family(t.IP), ":0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	msg := append([]byte{0, 1}, file+"\x00octet\x00tsize\x000\x00"...)
	to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(t.IP, uint16(port)))
	buf := make([]byte, 2048)
	start := time.Now()
	for range 3 {
		if _, err := conn.WriteTo(msg, to); err != nil {
			return unreached("TFTP", t, port, "udp", err), nil
		}
		conn.SetReadDeadline(time.Now().Add(timeout / 3))
		n, from, err := conn.ReadFrom(buf) // the answer comes from a new port
		if err != nil {
			continue
		}
		if a, ok := netip.AddrFromSlice(from.(*net.UDPAddr).IP); !ok || a.Unmap() != t.IP || n < 4 {
			continue
		}
		stop := append([]byte{0, 5, 0, 0}, "test finished\x00"...)
		conn.WriteTo(stop, from)
		r := &Result{OK: true}
		r.Facts.Add("address", t.IP.String())
		r.Facts.Add("ms", ms(time.Since(start)))
		switch binary.BigEndian.Uint16(buf) {
		case 5:
			r.OK, r.Summary = false, fmt.Sprintf("TFTP on %s works, but does not hand out %s", t, clean(file, 200))
			r.Why = clean(strings.TrimRight(string(buf[4:n]), "\x00"), 200)
			if code := buf[3]; code == 1 {
				r.Why = "The file does not exist: " + r.Why
			} else if code == 2 {
				r.Why = "The server may not read the file: " + r.Why
			}
			return r, nil
		case 3, 6:
			r.Summary = fmt.Sprintf("TFTP on %s hands out %s", t, clean(file, 200))
			if buf[1] == 6 {
				parts := strings.Split(string(buf[2:n]), "\x00")
				for i := 0; i+1 < len(parts); i += 2 {
					if size, err := strconv.Atoi(parts[i+1]); err == nil && strings.EqualFold(parts[i], "tsize") {
						r.Summary += fmt.Sprintf(", %d bytes", size)
						r.Facts.Add("size", size)
					}
				}
			}
			return r, nil
		}
	}
	x := unreached("TFTP", t, port, "udp", os.ErrDeadlineExceeded)
	x.Why = "TFTP answers from a new port, which many firewalls drop. The service may also be off"
	return x, nil
}

// Syslog sends one message that is easy to find in the log.
func (p *Prober) Syslog(ctx context.Context, server, network, text string, port int, timeout time.Duration) (*Result, error) {
	t, err := p.find(ctx, server)
	if err != nil {
		return nil, err
	}
	if network = strings.ToLower(network); network == "" {
		network = "udp"
	}
	if network != "udp" && network != "tcp" {
		return nil, errors.New("protocol is udp or tcp")
	}
	mark := fmt.Sprintf("netquerymcp-%08x", random32())
	if text == "" {
		text = "test message"
	}
	host, _ := os.Hostname()
	msg := fmt.Sprintf("<134>1 %s %s netquerymcp - - - %s %s", time.Now().UTC().Format(time.RFC3339), clean(host, 100), mark, clean(text, 300))
	c, err := p.dial(ctx, network, t, port, timeout)
	if err != nil {
		return unreached("The log server", t, port, network, err), nil
	}
	defer c.Close()
	if network == "tcp" {
		msg = strconv.Itoa(len(msg)) + " " + msg
	}
	if _, err = c.Write([]byte(msg)); err != nil {
		return unreached("The log server", t, port, network, err), nil
	}
	r := good("A test message was sent to %s. Search the log for %s", t, mark)
	r.Facts.Add("marker", mark)
	if network == "udp" {
		c.SetReadDeadline(time.Now().Add(min(timeout, time.Second)))
		if _, err := c.Read(make([]byte, 1)); err != nil && kindOf(err) == refused {
			return unreached("The log server", t, port, network, err), nil
		}
		r.Why = "Syslog over UDP never confirms anything, so only the log itself proves that it arrived"
	}
	return r, nil
}

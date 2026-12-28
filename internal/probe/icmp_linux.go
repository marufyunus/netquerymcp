// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"time"
)

type pinger struct {
	fd  int
	raw bool
	id  uint16
	seq uint16
}

func newPinger() (*pinger, error) {
	p := &pinger{raw: true, id: binary.BigEndian.Uint16(random(2))}
	var err error
	if p.fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP); err != nil {
		p.raw = false
		if p.fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP); err != nil {
			return nil, errors.New("the test server may not send pings. Run netquerymcp as root, give it the capability with: setcap cap_net_raw+ep netquerymcp, or allow pings with: sysctl net.ipv4.ping_group_range=\"0 2147483647\"")
		}
		syscall.SetsockoptInt(p.fd, syscall.IPPROTO_IP, syscall.IP_RECVERR, 1)
	}
	const probeMTU = 3 // do not split packets, and do not use the remembered size
	syscall.SetsockoptInt(p.fd, syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, probeMTU)
	return p, nil
}

func (p *pinger) Close() { syscall.Close(p.fd) }

func checksum(b []byte) uint16 {
	s := uint32(0)
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// echo sends one ping. size is that of the whole IP packet.
func (p *pinger) echo(to netip.Addr, ttl, size int, timeout time.Duration) hop {
	p.seq++
	msg := make([]byte, max(size-20, 16))
	msg[0] = 8
	binary.BigEndian.PutUint16(msg[4:], p.id)
	binary.BigEndian.PutUint16(msg[6:], p.seq)
	binary.BigEndian.PutUint16(msg[2:], checksum(msg))
	syscall.SetsockoptInt(p.fd, syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	start := time.Now()
	if err := syscall.Sendto(p.fd, msg, 0, &syscall.SockaddrInet4{Addr: to.As4()}); err != nil {
		if errors.Is(err, syscall.EMSGSIZE) {
			return hop{kind: hopTooBig}
		}
		if !p.raw { // an older problem can show up here
			if h, ok := p.fromQueue(start); ok {
				return h
			}
		}
		return hop{kind: hopUnreachable, note: err.Error()}
	}
	buf := make([]byte, 65536)
	for {
		left := timeout - time.Since(start)
		if left <= 0 {
			return hop{kind: hopSilent}
		}
		tv := syscall.NsecToTimeval(max(left, time.Millisecond).Nanoseconds())
		syscall.SetsockoptTimeval(p.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		n, from, err := syscall.Recvfrom(p.fd, buf, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			if !p.raw {
				if h, ok := p.fromQueue(start); ok {
					return h
				}
			}
			if errors.Is(err, syscall.EAGAIN) {
				return hop{kind: hopSilent}
			}
			continue
		}
		who := netip.Addr{}
		if a, ok := from.(*syscall.SockaddrInet4); ok {
			who = netip.AddrFrom4(a.Addr)
		}
		b := buf[:n]
		if p.raw {
			if len(b) < 20 || len(b) < int(b[0]&15)*4+8 {
				continue
			}
			b = b[int(b[0]&15)*4:]
		}
		if len(b) < 8 {
			continue
		}
		if b[0] == 0 && binary.BigEndian.Uint16(b[6:]) == p.seq && (!p.raw || binary.BigEndian.Uint16(b[4:]) == p.id) {
			return hop{kind: hopReply, from: who, rtt: time.Since(start)}
		}
		if (b[0] == 11 || b[0] == 3) && len(b) >= 8+20 { // it carries the start of our packet
			in := b[8:]
			if at := int(in[0]&15) * 4; len(in) >= at+8 && in[9] == 1 && binary.BigEndian.Uint16(in[at+4:]) == p.id && binary.BigEndian.Uint16(in[at+6:]) == p.seq {
				return about(b[0], b[1], int(binary.BigEndian.Uint16(b[6:])), who, start)
			}
		}
	}
}

func about(kind, code byte, mtu int, who netip.Addr, start time.Time) hop {
	h := hop{from: who, rtt: time.Since(start), kind: hopUnreachable, note: unreachableCodes[code]}
	if kind == 11 {
		h.kind, h.note = hopPassing, ""
	} else if code == 4 {
		h.kind, h.mtu, h.note = hopTooBig, mtu, ""
	}
	return h
}

// fromQueue reads what routers said about our packet, which Linux keeps apart
// for programs that may not open raw sockets.
func (p *pinger) fromQueue(start time.Time) (hop, bool) {
	buf, extra := make([]byte, 512), make([]byte, 512)
	const errQueue = 0x2000
	_, n, _, _, err := syscall.Recvmsg(p.fd, buf, extra, errQueue|syscall.MSG_DONTWAIT)
	if err != nil {
		return hop{}, false
	}
	list, err := syscall.ParseSocketControlMessage(extra[:n])
	if err != nil {
		return hop{}, false
	}
	for _, m := range list {
		if m.Header.Level != syscall.IPPROTO_IP || m.Header.Type != syscall.IP_RECVERR || len(m.Data) < 16 {
			continue
		}
		who := netip.Addr{}
		if len(m.Data) >= 24 {
			who, _ = netip.AddrFromSlice(m.Data[20:24])
		}
		if m.Data[4] == 2 {
			return about(m.Data[5], m.Data[6], int(binary.NativeEndian.Uint32(m.Data[8:])), who, start), true
		}
		if binary.NativeEndian.Uint32(m.Data) == uint32(syscall.EMSGSIZE) {
			return hop{kind: hopTooBig, mtu: int(binary.NativeEndian.Uint32(m.Data[8:]))}, true
		}
	}
	return hop{}, false
}

func bindInterface(fd uintptr, name string) error {
	return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, name)
}

func shareable(fd uintptr) {
	syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
}

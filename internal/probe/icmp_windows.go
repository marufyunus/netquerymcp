// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapi   = syscall.NewLazyDLL("iphlpapi.dll")
	icmpCreate = iphlpapi.NewProc("IcmpCreateFile")
	icmpClose  = iphlpapi.NewProc("IcmpCloseHandle")
	icmpSend   = iphlpapi.NewProc("IcmpSendEcho")
)

type pinger struct{ handle uintptr }

func newPinger() (*pinger, error) {
	h, _, err := icmpCreate.Call()
	if h == 0 || h == ^uintptr(0) {
		return nil, err
	}
	return &pinger{h}, nil
}

func (p *pinger) Close() { icmpClose.Call(p.handle) }

type ipOptions struct {
	TTL, TOS, Flags, Size byte
	Data                  uintptr
}

type echoReply struct {
	Address, Status, RoundTrip uint32
	Size, Reserved             uint16
	Data                       uintptr
	Options                    ipOptions
}

func (p *pinger) echo(to netip.Addr, ttl, size int, timeout time.Duration) hop {
	data := make([]byte, max(size-28, 8))
	const dontSplit = 2
	options := ipOptions{TTL: byte(ttl), Flags: dontSplit}
	out := make([]byte, int(unsafe.Sizeof(echoReply{}))+len(data)+64)
	a := to.As4()
	start := time.Now()
	n, _, err := icmpSend.Call(p.handle, uintptr(binary.LittleEndian.Uint32(a[:])), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)),
		uintptr(unsafe.Pointer(&options)), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(timeout.Milliseconds()))
	took := time.Since(start)
	reply := (*echoReply)(unsafe.Pointer(&out[0]))
	status := reply.Status
	if n == 0 {
		if e, ok := err.(syscall.Errno); ok {
			status = uint32(e)
		}
	}
	var from [4]byte
	binary.LittleEndian.PutUint32(from[:], reply.Address)
	h := hop{from: netip.AddrFrom4(from), rtt: took}
	switch status {
	case 0:
		h.kind = hopReply
	case 11013, 11014:
		h.kind = hopPassing
	case 11009:
		h.kind = hopTooBig
	case 11002, 11003, 11004, 11005:
		h.kind, h.note = hopUnreachable, map[uint32]string{11002: "the network cannot be reached", 11003: "the machine cannot be reached", 11004: "the protocol is refused", 11005: "the port is closed"}[status]
	default:
		h.kind = hopSilent
	}
	return h
}

func bindInterface(uintptr, string) error { return nil }

func shareable(fd uintptr) {
	syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
}

// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"net"
	"syscall"
	"unsafe"
)

// The numbers Windows uses, as its messages depend on the language.
const (
	errRefused    = syscall.Errno(10061)
	errNoNetwork  = syscall.Errno(10051)
	errNoHost     = syscall.Errno(10065)
	errUDPRefused = syscall.Errno(10054)
)

// hearRefusals makes Windows report that a UDP port is closed. Go turns that
// off for every socket.
func hearRefusals(c net.Conn) {
	u, ok := c.(*net.UDPConn)
	if !ok {
		return
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		const connReset = syscall.IOC_IN | syscall.IOC_VENDOR | 12
		on, got := uint32(1), uint32(0)
		syscall.WSAIoctl(syscall.Handle(fd), connReset, (*byte)(unsafe.Pointer(&on)), 4, nil, 0, &got, nil, 0)
	})
}

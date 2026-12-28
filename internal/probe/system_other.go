// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package probe

import (
	"net"
	"syscall"
)

const (
	errRefused    = syscall.ECONNREFUSED
	errNoNetwork  = syscall.ENETUNREACH
	errNoHost     = syscall.EHOSTUNREACH
	errUDPRefused = syscall.ECONNREFUSED
)

func hearRefusals(net.Conn) {}

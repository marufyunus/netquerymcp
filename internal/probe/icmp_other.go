// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package probe

import (
	"errors"
	"net/netip"
	"time"
)

type pinger struct{}

func newPinger() (*pinger, error) {
	return nil, errors.New("ping, trace_path and path_mtu work when netquerymcp runs on Linux or Windows")
}

func (p *pinger) Close()                                           {}
func (p *pinger) echo(netip.Addr, int, int, time.Duration) (h hop) { return }

func bindInterface(uintptr, string) error { return nil }

func shareable(uintptr) {}

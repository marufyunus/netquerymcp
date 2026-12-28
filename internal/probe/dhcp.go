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
	"sort"
	"strings"
	"syscall"
	"time"
)

type offer struct {
	Server  string         `json:"server"`
	Address string         `json:"offered_address,omitempty"`
	Options map[string]any `json:"options"`
}

var dhcpOptions = map[byte]string{1: "subnet_mask", 3: "gateway", 6: "dns_servers", 12: "host_name", 15: "domain", 26: "mtu", 42: "ntp_servers", 43: "vendor_options", 51: "lease_time", 54: "server_id",
	60: "vendor_class", 66: "tftp_server", 67: "boot_file", 119: "search_domains", 121: "static_routes", 150: "tftp_servers"}

func dhcpPacket(kind byte, xid []byte, mac net.HardwareAddr, client, relay netip.Addr, broadcast bool, extra []byte) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 1, 1, 6
	copy(b[4:8], xid)
	if broadcast {
		b[10] = 0x80
	}
	if client.Is4() {
		copy(b[12:16], client.AsSlice())
	}
	if relay.Is4() {
		copy(b[24:28], relay.AsSlice())
	}
	copy(b[28:34], mac)
	copy(b[236:], []byte{99, 130, 83, 99})
	b = append(b, 53, 1, kind, 55, 13, 1, 3, 6, 15, 26, 42, 43, 51, 66, 67, 119, 121, 150)
	b = append(b, extra...)
	b = append(b, 255)
	for len(b) < 300 {
		b = append(b, 0)
	}
	return b
}

func readOffer(b []byte, xid []byte) (o offer, kind byte, ok bool) {
	if len(b) < 240 || b[0] != 2 || string(b[4:8]) != string(xid) || string(b[236:240]) != "\x63\x82\x53\x63" {
		return o, 0, false
	}
	o.Options = map[string]any{}
	if ip := netip.AddrFrom4([4]byte(b[16:20])); !ip.IsUnspecified() {
		o.Address = ip.String()
	}
	for at := b[240:]; len(at) > 0 && at[0] != 255; {
		if at[0] == 0 {
			at = at[1:]
			continue
		}
		if len(at) < 2 || len(at) < 2+int(at[1]) {
			break
		}
		t, v := at[0], at[2:2+int(at[1])]
		at = at[2+len(v):]
		name := dhcpOptions[t]
		switch {
		case t == 53 && len(v) == 1:
			kind = v[0]
		case t == 54 && len(v) == 4:
			o.Server = netip.AddrFrom4([4]byte(v)).String()
		case name == "" || t == 43:
		case (t == 1 || t == 3 || t == 6 || t == 42 || t == 150) && len(v)%4 == 0:
			var list []string
			for i := 0; i < len(v); i += 4 {
				list = append(list, netip.AddrFrom4([4]byte(v[i:i+4])).String())
			}
			o.Options[name] = strings.Join(list, ", ")
		case t == 51 && len(v) == 4:
			o.Options[name] = (time.Duration(binary.BigEndian.Uint32(v)) * time.Second).String()
		case t == 26 && len(v) == 2:
			o.Options[name] = binary.BigEndian.Uint16(v)
		case t == 121:
			var list []string
			for len(v) > 0 && v[0] <= 32 {
				n := (int(v[0]) + 7) / 8
				if len(v) < 5+n {
					break
				}
				var net4 [4]byte
				copy(net4[:], v[1:1+n])
				list = append(list, fmt.Sprintf("%s/%d via %s", netip.AddrFrom4(net4), v[0], netip.AddrFrom4([4]byte(v[1+n:5+n]))))
				v = v[5+n:]
			}
			o.Options[name] = strings.Join(list, ", ")
		case t == 119:
			var list []string
			for i := 0; i < len(v); {
				n, next, err := readName(v, i)
				if err != nil {
					break
				}
				list, i = append(list, strings.TrimSuffix(n, ".")), next
			}
			o.Options[name] = strings.Join(list, ", ")
		default:
			o.Options[name] = clean(strings.TrimRight(string(v), "\x00"), 200)
		}
	}
	return o, kind, true
}

// DHCPOptions are the inputs of DHCP.
type DHCPOptions struct {
	Interface, Server, Subnet, Expect string
	Port                              int // for tests; 0 means the real ports
	Timeout                           time.Duration
}

// DHCP asks for an address without taking it. Either everybody on a network
// that this machine is attached to, or one server on behalf of a subnet.
func (p *Prober) DHCP(ctx context.Context, o DHCPOptions) (*Result, error) {
	if o.Server == "" {
		return p.dhcpNearby(ctx, o)
	}
	t, err := p.find4(ctx, o.Server)
	if err != nil {
		return nil, err
	}
	route, err := net.Dial("udp4", t.Addr(67)) // sends nothing, but tells our own address
	if err != nil {
		return unreached("DHCP", t, 67, "udp", err), nil
	}
	own := route.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	route.Close()
	var extra []byte
	if o.Subnet != "" {
		net4, err := netip.ParsePrefix(o.Subnet)
		if err != nil {
			a, err2 := netip.ParseAddr(o.Subnet)
			if err2 != nil {
				return nil, fmt.Errorf("%q is not a subnet such as 10.1.20.0/24", o.Subnet)
			}
			net4 = netip.PrefixFrom(a, 32)
		}
		if !net4.Addr().Is4() {
			return nil, errors.New("this test works with IPv4 only")
		}
		s := net4.Addr().AsSlice()
		extra = append(append([]byte{118, 4}, s...), append([]byte{82, 6, 5, 4}, s...)...)
	}
	listen, to := 67, 67
	if o.Port != 0 {
		listen, to = 0, o.Port
	}
	conn, err := openDHCP(ctx, listen, "")
	if err != nil {
		return nil, fmt.Errorf("the test server cannot use UDP port 67, which a DHCP relay needs. Run netquerymcp as root or administrator, on a machine that is not a DHCP server or relay itself: %w", err)
	}
	defer conn.Close()
	xid, mac := random(4), append(net.HardwareAddr{2}, random(5)...)
	r, offers, err := collect(ctx, conn, dhcpPacket(1, xid, mac, netip.Addr{}, own, false, extra), xid, netip.AddrPortFrom(t.IP, uint16(to)), o.Timeout, true)
	if err != nil {
		return unreached("DHCP", t, 67, "udp", err), nil
	}
	if len(offers) == 0 {
		r.OK, r.Summary = false, fmt.Sprintf("The DHCP server %s offers no address", t)
		if o.Subnet != "" {
			r.Summary += " for " + o.Subnet
		}
		r.Why = "It may have no free address or no range for this subnet, may ignore requests on behalf of other subnets, or a firewall drops the request"
		r.Next = "Look into the log of the DHCP server for requests from " + own.String()
		return r, nil
	}
	return judge(r, offers, o), nil
}

func openDHCP(ctx context.Context, port int, device string) (net.PacketConn, error) {
	var problem error
	l := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		c.Control(func(fd uintptr) {
			shareable(fd)
			if device != "" {
				problem = bindInterface(fd, device)
			}
		})
		return problem
	}}
	return l.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", port))
}

func collect(ctx context.Context, conn net.PacketConn, msg, xid []byte, to netip.AddrPort, timeout time.Duration, first bool) (*Result, []offer, error) {
	r := &Result{OK: true}
	var offers []offer
	seen := map[string]bool{}
	start := time.Now()
	buf := make([]byte, 4096)
	for range 2 {
		if _, err := conn.WriteTo(msg, net.UDPAddrFromAddrPort(to)); err != nil {
			return nil, nil, err
		}
		until := time.Now().Add(timeout / 2)
		for time.Now().Before(until) && ctx.Err() == nil {
			conn.SetReadDeadline(until)
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				break
			}
			o, kind, ok := readOffer(buf[:n], xid)
			if !ok || kind != 2 && kind != 5 {
				continue
			}
			if o.Server == "" {
				o.Server = from.(*net.UDPAddr).IP.String()
			}
			if !seen[o.Server] {
				seen[o.Server] = true
				offers = append(offers, o)
				if len(offers) == 1 {
					r.Facts.Add("ms", ms(time.Since(start)))
				}
			}
			if first {
				return r, offers, nil
			}
		}
		if len(offers) > 0 {
			break
		}
	}
	return r, offers, nil
}

func judge(r *Result, offers []offer, o DHCPOptions) *Result {
	sort.Slice(offers, func(i, j int) bool { return offers[i].Server < offers[j].Server })
	r.Facts.Add("offers", offers)
	r.Facts.Add("note", "No address was taken. The offers simply run out")
	f := offers[0]
	r.Summary = fmt.Sprintf("DHCP works: %s offers %s", f.Server, f.Address)
	if g, ok := f.Options["gateway"]; ok {
		r.Summary += fmt.Sprintf(" with gateway %v", g)
	}
	if g, ok := f.Options["dns_servers"]; ok {
		r.Summary += fmt.Sprintf(" and DNS %v", g)
	}
	var strange, all []string
	for _, x := range offers {
		all = append(all, x.Server)
		if o.Expect != "" && !strings.Contains(","+strings.ReplaceAll(o.Expect, " ", "")+",", ","+x.Server+",") {
			strange = append(strange, x.Server)
		}
	}
	switch {
	case len(strange) > 0:
		r.OK, r.Summary = false, "An unexpected DHCP server answers: "+strings.Join(strange, ", ")
		r.Why = "Somebody may have connected a router or a machine that hands out addresses"
		r.Next = "Find the port of this address in the switch, and turn on DHCP snooping"
	case len(offers) > 1 && o.Expect == "":
		r.Summary = fmt.Sprintf("%d DHCP servers answer: %s", len(offers), strings.Join(all, ", "))
		r.Why = "That is fine for a pair of servers. Otherwise one of them does not belong here"
	}
	return r
}

func (p *Prober) dhcpNearby(ctx context.Context, o DHCPOptions) (*Result, error) {
	list, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var names []string
	var device *net.Interface
	var own netip.Addr
	for _, i := range list {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 || len(i.HardwareAddr) != 6 {
			continue
		}
		address := netip.Addr{}
		as, _ := i.Addrs()
		for _, a := range as {
			if n, err := netip.ParsePrefix(a.String()); err == nil && n.Addr().Is4() {
				address = n.Addr()
			}
		}
		label := i.Name
		if address.IsValid() {
			label += " (" + address.String() + ")"
		}
		names = append(names, label)
		if i.Name == o.Interface || address.IsValid() && address.String() == o.Interface {
			device, own = &i, address
		}
	}
	if o.Interface == "" && len(names) == 1 {
		for _, i := range list {
			if strings.HasPrefix(names[0]+" ", i.Name+" ") {
				device = &i
			}
		}
	}
	if device == nil {
		return nil, fmt.Errorf("say where to ask. Either \"interface\", for a network that the test server is attached to: %s. Or \"target\", and if you like \"subnet\", to ask one DHCP server", strings.Join(names, ", "))
	}
	if own.IsValid() {
		if err := p.Guard.Permit("", own); err != nil {
			return nil, err
		}
	}
	listen, to := 68, 67
	if o.Port != 0 {
		listen, to = 0, o.Port
	}
	conn, err := openDHCP(ctx, listen, device.Name)
	if err != nil {
		return nil, fmt.Errorf("the test server cannot use UDP port 68. Run netquerymcp as root or administrator: %w", err)
	}
	defer conn.Close()
	xid := random(4)
	r, offers, err := collect(ctx, conn, dhcpPacket(1, xid, device.HardwareAddr, netip.Addr{}, netip.Addr{}, true, nil), xid, netip.AddrPortFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), uint16(to)), o.Timeout, false)
	if err != nil {
		return nil, fmt.Errorf("the request could not be sent on %s: %w", device.Name, err)
	}
	if len(offers) == 0 {
		r.OK, r.Summary = false, "No DHCP server answers on "+device.Name
		r.Why = "There is no DHCP server or relay on this network, it has no free address, or the switch blocks it"
		r.Next = "Ask the DHCP server directly with \"target\" and \"subnet\". If that works, the relay is the problem"
		return r, nil
	}
	return judge(r, offers, o), nil
}

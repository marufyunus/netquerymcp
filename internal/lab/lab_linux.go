// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package lab builds small networks out of network namespaces, for tests.
package lab

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

const (
	cloneNewNet = 0x40000000
	infoKind    = 1
	infoData    = 2
	vethPeer    = 1
	linkInfo    = 18
	netNsFd     = 28
)

// The syscall package does not know this call.
var setns = map[string]uintptr{"amd64": 308, "arm64": 268, "riscv64": 268, "386": 346, "arm": 375}[runtime.GOARCH]

// Node is a machine of the lab.
type Node struct {
	t    *testing.T
	Name string
	ns   *os.File
}

// Need skips the test unless it can build networks.
func Need(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"nsenter", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}
}

// New makes a machine without any links.
func New(t *testing.T, name string, router bool) *Node {
	t.Helper()
	n := &Node{t: t, Name: name}
	n.do(func() error {
		if err := syscall.Unshare(cloneNewNet); err != nil {
			return err
		}
		var err error
		n.ns, err = os.Open("/proc/thread-self/ns/net")
		return err
	})
	t.Cleanup(func() { n.ns.Close() })
	n.do(func() error { return up("lo", 0) })
	n.Sysctl("net/ipv4/conf/all/rp_filter", "0")
	n.Sysctl("net/ipv4/conf/default/rp_filter", "0")
	if router {
		n.Sysctl("net/ipv4/ip_forward", "1")
		n.Sysctl("net/ipv4/fib_multipath_hash_policy", "1")
	}
	return n
}

// do runs work in the network of the node.
func (n *Node) do(work func() error) {
	n.t.Helper()
	failed := make(chan error)
	go func() {
		runtime.LockOSThread() // and never unlock: the thread ends with the goroutine
		if n.ns != nil {
			if _, _, errno := syscall.RawSyscall(setns, n.ns.Fd(), cloneNewNet, 0); errno != 0 {
				failed <- errno
				return
			}
		}
		failed <- work()
	}()
	if err := <-failed; err != nil {
		n.t.Fatalf("%s: %v", n.Name, err)
	}
}

// Do runs a test function in the network of the node.
func (n *Node) Do(work func() error) { n.t.Helper(); n.do(work) }

// Sysctl changes a kernel setting.
func (n *Node) Sysctl(name, value string) {
	n.t.Helper()
	n.do(func() error { return os.WriteFile("/proc/sys/"+name, []byte(value), 0o644) })
}

// Command prepares a program that will run on the node.
func (n *Node) Command(name string, args ...string) *exec.Cmd {
	return exec.Command("nsenter", append([]string{n.Enter(), "--", name}, args...)...)
}

// Enter is the option that makes nsenter use the network of the node.
func (n *Node) Enter() string { return fmt.Sprintf("--net=/proc/%d/fd/%d", os.Getpid(), n.ns.Fd()) }

// Firewall loads nftables rules, given as the inside of a table.
func (n *Node) Firewall(rules string) {
	n.t.Helper()
	c := n.Command("nft", "-f", "-")
	c.Stdin = strings.NewReader("table inet lab {\n" + rules + "\n}\n")
	if out, err := c.CombinedOutput(); err != nil {
		n.t.Fatalf("nft on %s: %v\n%s", n.Name, err, out)
	}
}

// Link joins two nodes with a cable. The addresses have the form 192.0.2.1/24.
func Link(a, b *Node, first, second string, mtu int) {
	a.t.Helper()
	near, far := "to-"+b.Name, "to-"+a.Name
	a.do(func() error { return veth(near, far, int(b.ns.Fd()), mtu) })
	a.do(func() error { return configure(near, first, mtu) })
	b.do(func() error { return configure(far, second, mtu) })
}

// Route sends traffic for a network through one gateway, or spreads it over several.
func (n *Node) Route(network string, gateways ...string) {
	n.t.Helper()
	n.do(func() error {
		prefix := netip.MustParsePrefix(network)
		b := []byte{syscall.AF_INET, byte(prefix.Bits()), 0, 0, syscall.RT_TABLE_MAIN, syscall.RTPROT_STATIC, syscall.RT_SCOPE_UNIVERSE, syscall.RTN_UNICAST, 0, 0, 0, 0}
		b = attribute(b, syscall.RTA_DST, prefix.Addr().AsSlice())
		if len(gateways) == 1 {
			b = attribute(b, syscall.RTA_GATEWAY, netip.MustParseAddr(gateways[0]).AsSlice())
		} else {
			var hops []byte
			for _, g := range gateways {
				gateway := attribute(nil, syscall.RTA_GATEWAY, netip.MustParseAddr(g).AsSlice())
				hops = binary.NativeEndian.AppendUint16(hops, uint16(8+len(gateway)))
				hops = append(hops, 0, 0, 0, 0, 0, 0)
				hops = append(hops, gateway...)
			}
			b = attribute(b, syscall.RTA_MULTIPATH, hops)
		}
		return request(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, b)
	})
}

func attribute(b []byte, kind uint16, value []byte) []byte {
	b = binary.NativeEndian.AppendUint16(b, uint16(4+len(value)))
	b = binary.NativeEndian.AppendUint16(b, kind)
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func number(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func request(kind, flags uint16, body []byte) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	b := make([]byte, 16, 16+len(body))
	binary.NativeEndian.PutUint32(b, uint32(16+len(body)))
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint16(b[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|flags)
	b = append(b, body...)
	if err := syscall.Sendto(fd, b, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	answer := make([]byte, 8192)
	size, _, err := syscall.Recvfrom(fd, answer, 0)
	if err != nil {
		return err
	}
	if size < 20 {
		return errors.New("short answer from the kernel")
	}
	if code := int32(binary.NativeEndian.Uint32(answer[16:])); code != 0 {
		return syscall.Errno(-code)
	}
	return nil
}

func veth(name, peer string, ns, mtu int) error {
	head := make([]byte, 16)
	other := attribute(append([]byte{}, head...), syscall.IFLA_IFNAME, append([]byte(peer), 0))
	other = attribute(other, netNsFd, number(uint32(ns)))
	other = attribute(other, syscall.IFLA_MTU, number(uint32(mtu)))
	info := attribute(nil, infoKind, []byte("veth"))
	info = attribute(info, infoData, attribute(nil, vethPeer, other))
	b := attribute(head, syscall.IFLA_IFNAME, append([]byte(name), 0))
	b = attribute(b, syscall.IFLA_MTU, number(uint32(mtu)))
	b = attribute(b, linkInfo, info)
	return request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, b)
}

func index(name string) (int, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return i.Index, nil
}

func up(name string, mtu int) error {
	i, err := index(name)
	if err != nil {
		return err
	}
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[4:], uint32(i))
	binary.NativeEndian.PutUint32(b[8:], syscall.IFF_UP)
	binary.NativeEndian.PutUint32(b[12:], syscall.IFF_UP)
	if mtu > 0 {
		b = attribute(b, syscall.IFLA_MTU, number(uint32(mtu)))
	}
	return request(syscall.RTM_NEWLINK, 0, b)
}

func configure(name, address string, mtu int) error {
	if err := up(name, mtu); err != nil {
		return err
	}
	return assign(name, address)
}

func assign(name, address string) error {
	i, err := index(name)
	if err != nil {
		return err
	}
	prefix := netip.MustParsePrefix(address)
	b := []byte{syscall.AF_INET, byte(prefix.Bits()), 0, 0}
	b = append(b, number(uint32(i))...)
	b = attribute(b, syscall.IFA_LOCAL, prefix.Addr().AsSlice())
	b = attribute(b, syscall.IFA_ADDRESS, prefix.Addr().AsSlice())
	return request(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE, b)
}

// Address adds an address to the link that leads to another node.
func (n *Node) Address(to *Node, address string) {
	n.t.Helper()
	n.do(func() error { return assign("to-"+to.Name, address) })
}

// MTU changes the MTU of the link that leads to another node, on this side.
func (n *Node) MTU(to *Node, mtu int) {
	n.t.Helper()
	n.do(func() error { return up("to-"+to.Name, mtu) })
}

// Switch joins nodes to one Ethernet network. Each gets an interface called to-switch.
func Switch(t *testing.T, addresses map[*Node]string) {
	t.Helper()
	s := New(t, "switch", false)
	s.do(func() error {
		b := attribute(make([]byte, 16), syscall.IFLA_IFNAME, []byte("br0\x00"))
		b = attribute(b, linkInfo, attribute(nil, infoKind, []byte("bridge")))
		if err := request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, b); err != nil {
			return err
		}
		return up("br0", 1500)
	})
	count := 0
	for n, address := range addresses {
		count++
		port := fmt.Sprintf("port%d", count)
		s.do(func() error {
			if err := veth(port, "to-switch", int(n.ns.Fd()), 1500); err != nil {
				return err
			}
			bridge, err := index("br0")
			if err != nil {
				return err
			}
			i, err := index(port)
			if err != nil {
				return err
			}
			b := make([]byte, 16)
			binary.NativeEndian.PutUint32(b[4:], uint32(i))
			if err := request(syscall.RTM_NEWLINK, 0, attribute(b, syscall.IFLA_MASTER, number(uint32(bridge)))); err != nil {
				return err
			}
			return up(port, 1500)
		})
		n.do(func() error { return configure("to-switch", address, 1500) })
	}
}

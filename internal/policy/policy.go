// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package policy holds the configuration, and decides what may be tested.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config is the file that the administrator writes.
type Config struct {
	Allow      []string           `json:"allow"`
	Deny       []string           `json:"deny,omitempty"`
	DNSServers []string           `json:"dns_servers,omitempty"`
	Logins     map[string]Login   `json:"logins,omitempty"`
	Services   map[string]Service `json:"services,omitempty"`
	PerMinute  int                `json:"tests_per_minute,omitempty"`
	LogFile    string             `json:"log_file,omitempty"`
	dir        string
}

// Login is a test account. Agents use it by name and never see what is in it.
type Login struct {
	For         string   `json:"for"` // radius, tacacs, ldap or snmp
	Servers     []string `json:"servers"`
	Username    string   `json:"username,omitempty"`
	Password    string   `json:"password,omitempty"`
	Secret      string   `json:"secret,omitempty"`    // shared secret of RADIUS and TACACS+, SNMP community
	Privacy     string   `json:"privacy,omitempty"`   // SNMPv3 encryption password
	AuthHash    string   `json:"auth_hash,omitempty"` // SNMPv3: md5, sha or sha256
	PasswordEnv string   `json:"password_env,omitempty"`
	SecretEnv   string   `json:"secret_env,omitempty"`
	PrivacyEnv  string   `json:"privacy_env,omitempty"`
}

// Service is an entry of the list that check_services goes through.
type Service struct {
	Test  string         `json:"test"`
	Group string         `json:"group,omitempty"`
	Args  map[string]any `json:"args"`
}

// Load reads and checks a configuration.
func Load(file string) (*Config, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	c := &Config{dir: filepath.Dir(file)}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if len(c.Allow) == 0 {
		return nil, fmt.Errorf("%s: \"allow\" is empty, so nothing could be tested. List networks such as \"10.0.0.0/8\" and names such as \"*.example.com\"", file)
	}
	for _, rule := range append(append([]string{}, c.Allow...), c.Deny...) {
		if err := checkRule(rule); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
	}
	for name, l := range c.Logins {
		switch l.For {
		case "radius", "tacacs", "ldap", "snmp":
		default:
			return nil, fmt.Errorf("%s: login %q needs \"for\": \"radius\", \"tacacs\", \"ldap\" or \"snmp\"", file, name)
		}
		if len(l.Servers) == 0 {
			return nil, fmt.Errorf("%s: login %q needs \"servers\", the only ones that may ever receive it", file, name)
		}
		for _, v := range []struct {
			env  string
			into *string
		}{{l.PasswordEnv, &l.Password}, {l.SecretEnv, &l.Secret}, {l.PrivacyEnv, &l.Privacy}} {
			if v.env != "" {
				if *v.into = os.Getenv(v.env); *v.into == "" {
					return nil, fmt.Errorf("%s: login %q takes a value from the variable %s, which is not set", file, name, v.env)
				}
			}
		}
		c.Logins[name] = l
	}
	if c.PerMinute == 0 {
		c.PerMinute = 300
	}
	if c.LogFile != "" && !filepath.IsAbs(c.LogFile) {
		c.LogFile = filepath.Join(c.dir, c.LogFile)
	}
	return c, nil
}

func checkRule(rule string) error {
	if rule == "any" {
		return nil
	}
	if strings.Contains(rule, "/") {
		if _, err := netip.ParsePrefix(rule); err != nil {
			return fmt.Errorf("%q is not a network such as 10.0.0.0/8", rule)
		}
	}
	return nil
}

// Guard answers whether a target may be tested.
type Guard struct {
	*Config
	mu    sync.Mutex
	spent []time.Time
}

// New makes a guard for a configuration.
func New(c *Config) *Guard { return &Guard{Config: c} }

// Spend counts a test, and refuses it when there were too many.
func (g *Guard) Spend() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for len(g.spent) > 0 && now.Sub(g.spent[0]) > time.Minute {
		g.spent = g.spent[1:]
	}
	if len(g.spent) >= g.PerMinute {
		return &Refused{fmt.Sprintf("more than %d tests in one minute. Wait a little, then go on", g.PerMinute)}
	}
	g.spent = append(g.spent, now)
	return nil
}

// Refused is an answer of the guard, not of the network.
type Refused struct{ Why string }

func (r *Refused) Error() string { return r.Why }

func matchName(rules []string, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, r := range rules {
		r = strings.ToLower(r)
		if r == "any" || r == host {
			return true
		}
		if ok, _ := path.Match(r, host); ok && !strings.Contains(r, "/") {
			return true
		}
	}
	return false
}

func matchIP(rules []string, ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, r := range rules {
		if r == "any" {
			return true
		}
		if p, err := netip.ParsePrefix(r); err == nil && p.Contains(ip) {
			return true
		}
		if a, err := netip.ParseAddr(r); err == nil && a.Unmap() == ip {
			return true
		}
	}
	return false
}

// metadata services hand out cloud credentials, so they need a rule of their own.
var metadata = []netip.Addr{netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("fd00:ec2::254")}

// Permit decides about a host that has this address.
func (g *Guard) Permit(host string, ip netip.Addr) error {
	ip = ip.Unmap()
	refuse := func(why string) error {
		return &Refused{fmt.Sprintf("%s may not be tested: %s. Allowed are: %s", describe(host, ip), why, strings.Join(g.Allow, ", "))}
	}
	if matchName(g.Deny, host) || matchIP(g.Deny, ip) {
		return refuse("it is on the deny list")
	}
	for _, m := range metadata {
		if ip == m && !slices.Contains(g.Allow, ip.String()) {
			return refuse("this address can hand out cloud credentials")
		}
	}
	if matchIP(g.Allow, ip) {
		return nil
	}
	if _, err := netip.ParseAddr(host); err != nil && matchName(g.Allow, host) {
		return nil
	}
	return refuse("it is not on the allow list")
}

func describe(host string, ip netip.Addr) string {
	if host == "" || host == ip.String() {
		return ip.String()
	}
	return host + " (" + ip.String() + ")"
}

// Resolver looks names up. Tests replace it.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// SystemResolver uses the settings of this machine.
func SystemResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Target is a host with the address that all of a test uses. Looking it up
// only once keeps a name from changing its address after it was permitted.
type Target struct {
	Host string
	IP   netip.Addr
}

func (t Target) Addr(port int) string { return netip.AddrPortFrom(t.IP, uint16(port)).String() }

func (t Target) String() string { return describe(t.Host, t.IP) }

// Find looks a host up and makes sure that it may be tested.
func (g *Guard) Find(ctx context.Context, look Resolver, host string, v4only bool) (Target, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if v4only && !ip.Is4() {
			return Target{}, errors.New("this test works with IPv4 only")
		}
		return Target{host, ip}, g.Permit(host, ip)
	}
	if host == "" || strings.ContainsAny(host, " /@:\\") {
		return Target{}, fmt.Errorf("%q is not a host name or an address", host)
	}
	list, err := look(ctx, host)
	if err != nil {
		var d *net.DNSError
		if errors.As(err, &d) && d.IsNotFound {
			return Target{}, fmt.Errorf("the name %s does not exist in DNS as seen from the test server. Check the spelling, or use dns_lookup to ask a certain DNS server", host)
		}
		return Target{}, fmt.Errorf("the name %s could not be looked up: %w", host, err)
	}
	var refused error
	for _, want4 := range []bool{true, false} {
		for _, ip := range list {
			ip = ip.Unmap()
			if ip.Is4() != want4 || v4only && !want4 {
				continue
			}
			if err := g.Permit(host, ip); err != nil {
				refused = err
				continue
			}
			return Target{host, ip}, nil
		}
	}
	if refused == nil {
		refused = fmt.Errorf("%s has no address that this test can use", host)
	}
	return Target{}, refused
}

// Login returns a test account, if it is made for this use and this server.
// Without a name it takes the only one that fits.
func (g *Guard) Login(name, use string, t Target) (Login, error) {
	var names, fitting []string
	for n, x := range g.Logins {
		if x.For == use {
			names = append(names, n)
			if matchIP(x.Servers, t.IP) || matchName(x.Servers, t.Host) {
				fitting = append(fitting, n)
			}
		}
	}
	slices.Sort(names)
	slices.Sort(fitting)
	if len(names) == 0 {
		return Login{}, &Refused{fmt.Sprintf("the test server has no %s login. Its administrator can add one under \"logins\"", use)}
	}
	if name == "" {
		if len(fitting) == 1 {
			return g.Logins[fitting[0]], nil
		}
		if len(fitting) > 1 {
			return Login{}, &Refused{fmt.Sprintf("say which login to use for %s: %s", t.Host, strings.Join(fitting, ", "))}
		}
		return Login{}, &Refused{fmt.Sprintf("no %s login may be sent to %s. The administrator decides that with \"servers\" in the login", use, t)}
	}
	l, ok := g.Logins[name]
	if !ok || l.For != use {
		return Login{}, &Refused{fmt.Sprintf("there is no %s login called %q. Use one of: %s", use, name, strings.Join(names, ", "))}
	}
	if !slices.Contains(fitting, name) {
		return Login{}, &Refused{fmt.Sprintf("the login %q may only be sent to: %s", name, strings.Join(l.Servers, ", "))}
	}
	return l, nil
}

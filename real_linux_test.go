// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/marufyunus/netquerymcp/internal/lab"
)

// The tests in this file use real servers. They install nothing, but change
// the configuration of the machine, so they only run with NETQUERYMCP_REAL=1
// on a machine made for that. See .github/workflows/ci.yml.
func real(t *testing.T) {
	if os.Getenv("NETQUERYMCP_REAL") == "" {
		t.Skip("needs NETQUERYMCP_REAL=1")
	}
}

func put(t *testing.T, file, text string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sh(t *testing.T, script string) {
	t.Helper()
	if out, err := exec.Command("bash", "-ec", script).CombinedOutput(); err != nil {
		t.Fatalf("%s\n%v\n%s", script, err, out)
	}
}

// see runs a test and looks for words in its answer.
func (p *place) see(words string, args ...string) {
	p.t.Helper()
	out, _ := exec.Command(program, append(append([]string{"test"}, args...), "--config", p.file)...).CombinedOutput()
	p.t.Logf("%s\n%s", strings.Join(args, " "), out)
	for _, w := range strings.Split(words, "|") {
		if !strings.Contains(string(out), w) {
			p.t.Errorf("%v: %q is missing from: %s", args, w, out)
		}
	}
}

const realConfig = `{
  "allow": ["any"],
  "logins": {
    "radius": {"for": "radius", "servers": ["127.0.0.1"], "username": "ann", "password": "a password longer than 16", "secret": "testing123"},
    "radius-user": {"for": "radius", "servers": ["127.0.0.1"], "username": "ann", "password": "no", "secret": "testing123"},
    "radius-secret": {"for": "radius", "servers": ["127.0.0.1"], "username": "ann", "password": "a password longer than 16", "secret": "wrong"},
    "ldap": {"for": "ldap", "servers": ["127.0.0.1"], "username": "uid=ann,dc=example,dc=com", "password": "annpw"},
    "ldap-user": {"for": "ldap", "servers": ["127.0.0.1"], "username": "uid=ann,dc=example,dc=com", "password": "no"},
    "v2": {"for": "snmp", "servers": ["127.0.0.1"], "secret": "public"},
    "v2-wrong": {"for": "snmp", "servers": ["127.0.0.1"], "secret": "nope"},
    "v3": {"for": "snmp", "servers": ["127.0.0.1"], "username": "ops", "password": "authpass1", "privacy": "privpass1"},
    "v3-md5": {"for": "snmp", "servers": ["127.0.0.1"], "username": "opsmd5", "auth_hash": "md5", "password": "authpass1", "privacy": "privpass1"},
    "v3-sha256": {"for": "snmp", "servers": ["127.0.0.1"], "username": "ops256", "auth_hash": "sha256", "password": "authpass1", "privacy": "privpass1"},
    "v3-user": {"for": "snmp", "servers": ["127.0.0.1"], "username": "eve", "password": "authpass1", "privacy": "privpass1"},
    "v3-pass": {"for": "snmp", "servers": ["127.0.0.1"], "username": "ops", "password": "wrongpass", "privacy": "privpass1"},
    "v3-priv": {"for": "snmp", "servers": ["127.0.0.1"], "username": "ops", "password": "authpass1", "privacy": "wrongpass"},
    "tacacs": {"for": "tacacs", "servers": ["127.0.0.1"], "username": "ann", "password": "annpw", "secret": "tackey"},
    "tacacs-user": {"for": "tacacs", "servers": ["127.0.0.1"], "username": "ann", "password": "no", "secret": "tackey"},
    "tacacs-secret": {"for": "tacacs", "servers": ["127.0.0.1"], "username": "ann", "password": "annpw", "secret": "wrong"}
  }
}`

func TestRealRADIUS(t *testing.T) {
	real(t)
	users := "/etc/freeradius/3.0/mods-config/files/authorize"
	old, err := os.ReadFile(users)
	if err != nil {
		t.Fatal(err)
	}
	put(t, users, "ann Cleartext-Password := \"a password longer than 16\"\n\tReply-Message := \"welcome\",\n\tFramed-IP-Address := 10.1.2.3\n\n"+string(old))
	sh(t, "systemctl restart freeradius; sleep 2")
	p := setup(t, realConfig)
	p.see("OK: RADIUS on 127.0.0.1 accepts ann|Reply-Message: welcome|Framed-IP-Address: 10.1.2.3", "radius_login", "target=127.0.0.1", "login=radius")
	p.see("accepts ann", "radius_login", "target=127.0.0.1", "login=radius", "method=chap")
	p.see("rejects ann|shared secret is right", "radius_login", "target=127.0.0.1", "login=radius-user")
	p.see("PROBLEM|secret", "radius_login", "target=127.0.0.1", "login=radius-secret")
}

func TestRealLDAP(t *testing.T) {
	real(t)
	put(t, "/tmp/ann.ldif", "dn: uid=ann,dc=example,dc=com\nobjectClass: inetOrgPerson\nuid: ann\ncn: Ann\nsn: A\nmail: ann@example.com\nuserPassword: annpw\n")
	sh(t, "systemctl restart slapd; sleep 1; ldapadd -x -H ldap://127.0.0.1 -D cn=admin,dc=example,dc=com -w adminpw -f /tmp/ann.ldif")
	p := setup(t, realConfig)
	p.see("OK: LDAP on 127.0.0.1 answers|dc=example,dc=com", "ldap_check", "target=127.0.0.1")
	p.see("OK: LDAP on 127.0.0.1 accepts uid=ann,dc=example,dc=com, and ann@example.com is in it", "ldap_check", "target=127.0.0.1", "login=ldap", "security=none", "find=ann@example.com")
	p.see("PROBLEM|Wrong name or password", "ldap_check", "target=127.0.0.1", "login=ldap-user", "security=none")
	p.see("PROBLEM|eve is not in the directory", "ldap_check", "target=127.0.0.1", "find=eve")
	p.see("PROBLEM|refuses encryption", "ldap_check", "target=127.0.0.1", "login=ldap")
}

func TestRealKerberos(t *testing.T) {
	real(t)
	put(t, "/etc/krb5.conf", "[libdefaults]\ndefault_realm = EXAMPLE.COM\ndns_lookup_kdc = false\n[realms]\nEXAMPLE.COM = {\nkdc = 127.0.0.1\n}\n")
	sh(t, `rm -f /var/lib/krb5kdc/principal*; kdb5_util create -s -P master -r EXAMPLE.COM
kadmin.local -q "addprinc -pw annpw +requires_preauth ann"; kadmin.local -q "addprinc -pw bobpw -requires_preauth bob"
systemctl restart krb5-kdc; sleep 1`)
	p := setup(t, realConfig)
	p.see("OK: Kerberos works for EXAMPLE.COM", "kerberos_check", "realm=example.com", "target=127.0.0.1")
	p.see("OK: Kerberos works for EXAMPLE.COM, and it knows ann", "kerberos_check", "realm=EXAMPLE.COM", "target=127.0.0.1", "user=ann")
	p.see("PROBLEM|does not know eve", "kerberos_check", "realm=EXAMPLE.COM", "target=127.0.0.1", "user=eve")
	p.see("PROBLEM|without a password", "kerberos_check", "realm=EXAMPLE.COM", "target=127.0.0.1", "user=bob")
	p.see("PROBLEM", "kerberos_check", "realm=OTHER.COM", "target=127.0.0.1", "user=ann")
}

func TestRealSNMP(t *testing.T) {
	real(t)
	put(t, "/etc/snmp/snmpd.conf", `agentaddress udp:127.0.0.1:161
rocommunity public
sysName real-device
createUser ops SHA authpass1 AES privpass1
createUser opsmd5 MD5 authpass1 AES privpass1
createUser ops256 SHA-256 authpass1 AES privpass1
rouser ops priv
rouser opsmd5 priv
rouser ops256 priv
`)
	sh(t, "systemctl restart snmpd; sleep 2")
	p := setup(t, realConfig)
	for _, l := range []string{"v2", "v3", "v3-md5", "v3-sha256"} {
		p.see("OK: SNMP on 127.0.0.1 answers: real-device|sysUpTime", "snmp_read", "target=127.0.0.1", "login="+l)
	}
	p.see(`OK|"ifDescr.1":"lo"`, "snmp_read", "target=127.0.0.1", "login=v3", "oids=ifDescr,ifOperStatus")
	p.see("PROBLEM|community is wrong", "snmp_read", "target=127.0.0.1", "login=v2-wrong")
	p.see("PROBLEM|does not know this SNMPv3 user", "snmp_read", "target=127.0.0.1", "login=v3-user")
	p.see("PROBLEM|password or its hash method is wrong", "snmp_read", "target=127.0.0.1", "login=v3-pass")
	p.see("PROBLEM", "snmp_read", "target=127.0.0.1", "login=v3-priv")
}

func TestRealTACACS(t *testing.T) {
	real(t)
	binary, err := exec.LookPath("tac_plus")
	if err != nil {
		t.Skip("tac_plus is not installed")
	}
	put(t, "/tmp/tac.conf", `id = spawnd {
  listen = { port = 49 }
}
id = tac_plus {
  host = world { address = 0.0.0.0/0 key = tackey }
  user = ann { login = clear annpw pap = clear annpw }
}
`)
	c := exec.Command(binary, "-f", "/tmp/tac.conf")
	log := &strings.Builder{}
	c.Stdout, c.Stderr = log, log
	t.Cleanup(func() { t.Log(log.String()) })
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	time.Sleep(time.Second)
	p := setup(t, realConfig)
	p.see("OK: TACACS+ on 127.0.0.1 accepts ann", "tacacs_login", "target=127.0.0.1", "login=tacacs")
	p.see("PROBLEM|rejects ann", "tacacs_login", "target=127.0.0.1", "login=tacacs-user")
	p.see("PROBLEM|secret", "tacacs_login", "target=127.0.0.1", "login=tacacs-secret")
}

func TestRealServices(t *testing.T) {
	real(t)
	put(t, "/etc/chrony/chrony.conf", "local stratum 8\nallow 127.0.0.0/8\ndriftfile /var/lib/chrony/chrony.drift\n")
	sh(t, "systemctl restart chrony; sleep 2; mkdir -p /srv/tftp; echo hello > /srv/tftp/boot.0; systemctl restart tftpd-hpa postfix ssh; sleep 2")
	p := setup(t, realConfig)
	p.see("OK: Time is right|stratum 8", "ntp_check", "target=127.0.0.1")
	p.see("OK: TFTP on 127.0.0.1 hands out boot.0, 6 bytes", "tftp_check", "target=127.0.0.1", "file=boot.0")
	p.see("PROBLEM|does not hand out nope|does not exist", "tftp_check", "target=127.0.0.1", "file=nope")
	p.see("OK: The mail server 127.0.0.1 works|takes mail for root@localhost", "smtp_check", "target=127.0.0.1", "recipient=root@localhost")
	p.see("OK: SSH on 127.0.0.1 works: SSH-2.0-OpenSSH|host_keys", "ssh_check", "target=127.0.0.1")
	p.see("389 (ldap)|smtp|ssh", "diagnose", "target=127.0.0.1")
}

// TestRealDHCP asks two well-known DHCP servers, nearby and as a relay.
func TestRealDHCP(t *testing.T) {
	real(t)
	lab.Need(t)
	client, server := lab.New(t, "client", false), lab.New(t, "server", false)
	lab.Link(client, server, "192.0.2.2/24", "192.0.2.1/24", 1500)
	p := setup(t, realConfig)
	put(t, "/etc/netquerymcp-dnsmasq.conf", `port=0
interface-name=x,lo
dhcp-range=192.0.2.50,192.0.2.99,255.255.255.0,1h
dhcp-range=10.1.20.10,10.1.20.50,255.255.255.0,1h
dhcp-option=option:router,192.0.2.1
dhcp-option=option:dns-server,192.0.2.53
dhcp-leasefile=/run/netquerymcp-dnsmasq.leases
dhcp-authoritative
`)
	put(t, "/etc/dhcp/netquerymcp.conf", `authoritative;
subnet 192.0.2.0 netmask 255.255.255.0 { range 192.0.2.50 192.0.2.99; option routers 192.0.2.1; option domain-name-servers 192.0.2.53; }
subnet 10.1.20.0 netmask 255.255.255.0 { range 10.1.20.10 10.1.20.50; option routers 10.1.20.1; }
`)
	put(t, "/var/lib/dhcp/dhcpd.leases", "")
	exec.Command("aa-disable", "/usr/sbin/dhcpd").Run() // only allows the files of its own service
	exec.Command("apparmor_parser", "-R", "/etc/apparmor.d/usr.sbin.dhcpd").Run()
	for name, start := range map[string][]string{
		"dnsmasq": {"dnsmasq", "--keep-in-foreground", "--log-dhcp", "--log-facility=-", "--conf-file=/etc/netquerymcp-dnsmasq.conf"},
		"isc":     {"dhcpd", "-f", "-d", "-4", "-cf", "/etc/dhcp/netquerymcp.conf", "-lf", "/var/lib/dhcp/dhcpd.leases", "-pf", "/run/netquerymcp-dhcpd.pid"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := exec.LookPath(start[0]); err != nil {
				t.Skip(start[0] + " is not installed")
			}
			log := &strings.Builder{}
			c := server.Command(start[0], start[1:]...)
			c.Stdout, c.Stderr = log, log
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Second)
			look := func(words string, args ...string) {
				t.Helper()
				out, _ := client.Command(program, append([]string{"test", "dhcp_check", "--config", p.file}, args...)...).CombinedOutput()
				t.Logf("%v\n%s", args, out)
				for _, w := range strings.Split(words, "|") {
					if !strings.Contains(string(out), w) {
						t.Errorf("%v: %q is missing", args, w)
					}
				}
			}
			look("OK: DHCP works: 192.0.2.1 offers 192.0.2.|gateway 192.0.2.1|DNS 192.0.2.53", "timeout=8")
			look("OK: DHCP works: 192.0.2.1 offers 192.0.2.", "target=192.0.2.1", "timeout=8")
			look("OK: DHCP works: 192.0.2.1 offers 10.1.20.", "target=192.0.2.1", "subnet=10.1.20.0/24", "timeout=8")
			look("PROBLEM|offers no address for 10.9.9.0/24", "target=192.0.2.1", "subnet=10.9.9.0/24", "timeout=4")
			look("PROBLEM|unexpected DHCP server answers: 192.0.2.1", "expect=192.0.2.9", "timeout=8")
			c.Process.Kill()
			exec.Command("pkill", start[0]).Run()
			c.Wait()
			t.Log(log.String())
		})
	}
}

// TestRealInternet needs a way out.
func TestRealInternet(t *testing.T) {
	real(t)
	p := setup(t, realConfig)
	p.see("OK: example.com A is ", "dns_lookup", "name=example.com", "servers=8.8.8.8")
	p.see("OK: gmail.com MX is |smtp", "dns_lookup", "name=gmail.com", "type=MX", "servers=8.8.8.8,1.1.1.1")
	p.see("OK|dns.google", "dns_lookup", "name=8.8.8.8", "servers=1.1.1.1")
	p.see("PROBLEM|SERVFAIL|DNSSEC", "dns_lookup", "name=dnssec-failed.org", "servers=8.8.8.8")
	p.see("OK: Time is right|time.google.com", "ntp_check", "targets=time.google.com,time.cloudflare.com")
	p.see("OK: The certificate of example.com is fine", "tls_check", "target=example.com")
	p.see("OK|answers with 200", "http_check", "url=http://github.com")
	p.see("PROBLEM|ran out on", "tls_check", "target=expired.badssl.com")
	p.see("PROBLEM|not for wrong.host.badssl.com", "tls_check", "target=wrong.host.badssl.com")
}

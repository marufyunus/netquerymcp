# All tests

This is what an agent sees. `radius_login`, `tacacs_login` and `snmp_read` only show up when the configuration has a
[login](setup.md#logins) for them, and `check_services` when it has [services](setup.md#services).

## overview

Shows which networks may be tested, which test accounts and services are set up, and the network settings of the test server. Call it first if you do not know the network.

## diagnose

The best first step when something does not work. Looks the name up, pings, checks the port, tests the service behind it, and says where it stops and why. Without a port it tries the usual ones.

| Input | | |
|---|---|---|
| `target` | string, required | Host name or IP address |
| `port` | integer | TCP port of the service, such as 443. Leave it out to try the usual ones |
| `timeout_seconds` | integer, normally 3 | How long to wait for an answer |

## check_services

Tests all services that the administrator listed, at once. Shows only problems, and what changed since the last check. Good for "is everything all right?"

| Input | | |
|---|---|---|
| `services` | list | Only these services, by name |
| `show_all` | boolean, normally false | Also show the services that work |

## dns_lookup

Asks DNS servers for a name, or for the name of an IP address. Give several servers to compare them, for example an internal and a public one.

| Input | | |
|---|---|---|
| `name` | string, required | Name such as www.example.com, or an IP address to get its name |
| `type` | string, normally A | A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, PTR, CAA, DS, DNSKEY or HTTPS |
| `servers` | list | DNS servers to ask. Without it, those of the test server are used |
| `expect` | string | Report a problem unless the answer contains this value |
| `timeout_seconds` | integer, normally 5 | How long to wait for an answer |

## ntp_check

Asks time servers (NTP) for the time and compares their clocks. Give three or more to find out which clock is wrong.

| Input | | |
|---|---|---|
| `targets` | list, required | One or more time servers |
| `max_offset_ms` | integer, normally 1000 | Report a problem if clocks differ by more |
| `timeout_seconds` | integer, normally 3 | How long to wait for an answer |

## dhcp_check

Asks for an IP address like a new computer does, but never takes it. Shows the address, gateway, DNS and other options on offer. Use interface for a network that the test server is attached to: this also finds foreign DHCP servers. Use target, and subnet for other networks, to ask one DHCP server like a relay does.

| Input | | |
|---|---|---|
| `interface` | string | Interface of the test server, such as eth0. overview lists them |
| `target` | string | DHCP server to ask instead |
| `subnet` | string | With target: the subnet to ask for, such as 10.1.20.0/24 |
| `expect_servers` | string | The DHCP servers that belong here, with commas. Any other is reported |
| `timeout_seconds` | integer, normally 6 | How long to wait for an answer |

## radius_login

Logs a test account in through RADIUS. Tells apart a wrong shared secret, a rejected user and a silent server, and shows the attributes that come back.

| Input | | |
|---|---|---|
| `target` | string, required | RADIUS server |
| `login` | string | Which test account to use. Can be left out if only one fits the target |
| `method` | string, normally pap | How to send the password. One of: pap, chap |
| `port` | integer, normally 1812 | Only if the service does not use the usual port 1812 |
| `timeout_seconds` | integer, normally 5 | How long to wait for an answer |

## tacacs_login

Logs a test account in through TACACS+. Tells apart a wrong shared secret, a rejected user and a server that does not accept this client.

| Input | | |
|---|---|---|
| `target` | string, required | TACACS+ server |
| `login` | string | Which test account to use. Can be left out if only one fits the target |
| `port` | integer, normally 49 | Only if the service does not use the usual port 49 |
| `timeout_seconds` | integer, normally 5 | How long to wait for an answer |

## ldap_check

Checks an LDAP directory such as Active Directory: whether it answers, whether a test account can log in and why not, and whether a user exists.

| Input | | |
|---|---|---|
| `target` | string, required | LDAP server or domain controller |
| `login` | string | Test account to log in with. Without it, only the server itself is checked |
| `find` | string | User to look for, by name or mail address |
| `security` | string | Normally chosen by itself: ldaps on port 636, starttls when a password is sent. One of: none, starttls, ldaps |
| `base` | string | Where to search. Normally found by itself |
| `port` | integer | Only if the server does not use 389 or 636 |
| `timeout_seconds` | integer, normally 5 | How long to wait for an answer |

## kerberos_check

Checks a Kerberos server or Active Directory domain without a password: whether it serves the realm, whether it knows a user, and whether its clock is right.

| Input | | |
|---|---|---|
| `realm` | string, required | Realm or domain, such as EXAMPLE.COM |
| `target` | string | Kerberos server. Without it, DNS is asked |
| `user` | string | User that should exist |
| `timeout_seconds` | integer, normally 5 | How long to wait for an answer |

## snmp_read

Reads values from a switch, router or other device with SNMP. Without oids it shows name, description, uptime and place. A column such as ifOperStatus gives one value for each interface.

| Input | | |
|---|---|---|
| `target` | string, required | Device |
| `login` | string | Which test account to use. Can be left out if only one fits the target |
| `oids` | list | Numbers such as 1.3.6.1.2.1.1.5.0, or names: sysName, sysDescr, sysUpTime, ifName, ifAlias, ifOperStatus, ifAdminStatus, ifHighSpeed, ifInErrors, ifOutErrors, ifHCInOctets, ifHCOutOctets, bgpPeerState, lldpRemSysName, lldpRemPortId |
| `max_values` | integer, normally 50 | Most values to read of each column |
| `timeout_seconds` | integer, normally 5 | How long to wait for an answer |

## ping

Measures delay and packet loss to a machine. No answer does not prove that it is off: use diagnose then.

| Input | | |
|---|---|---|
| `target` | string, required | Host name or IP address |
| `count` | integer, normally 5 | How many pings |
| `size` | integer, normally 84 | Size of the whole packet in bytes |
| `timeout_seconds` | integer, normally 2 | How long to wait for an answer |

## trace_path

Shows each router on the way to a machine, with delay and name, and where the path ends.

| Input | | |
|---|---|---|
| `target` | string, required | Host name or IP address |
| `max_hops` | integer, normally 30 | Most routers to go through |
| `names` | boolean, normally true | Look up the names of the routers |
| `timeout_seconds` | integer, normally 1 | How long to wait for an answer |

## path_mtu

Finds the largest packet that reaches a machine in one piece. Use it when small things work but large transfers, logins or VPN traffic hang.

| Input | | |
|---|---|---|
| `target` | string, required | Machine that answers to ping |
| `expect` | integer, normally 1500 | Size that should work, such as 1500, or 9000 for jumbo frames |
| `timeout_seconds` | integer, normally 1 | How long to wait for an answer |

## check_ports

Tells which TCP ports accept connections. Tells apart closed (nothing listens) and no answer (a firewall drops it).

| Input | | |
|---|---|---|
| `target` | string, required | Host name or IP address |
| `ports` | list, required | Ports and ranges, such as 22, 443, 8000-8010. At most 100 |
| `timeout_seconds` | integer, normally 3 | How long to wait for an answer |

## tls_check

Checks the certificate and TLS versions of a service: who it is for, when it runs out, and whether clients trust it.

| Input | | |
|---|---|---|
| `target` | string, required | Host name or IP address |
| `port` | integer, normally 443 | TCP port |
| `server_name` | string | Name to ask for, if it is not the target |
| `warn_days` | integer, normally 21 | Report a problem if it runs out sooner |
| `timeout_seconds` | integer, normally 5 | How long to wait for an answer |

## http_check

Opens a web page or API address and shows status, redirects, time and certificate problems. It does not return the page itself.

| Input | | |
|---|---|---|
| `url` | string, required | Address such as https://www.example.com/health |
| `expect_status` | integer | Report a problem unless the status is this |
| `expect_text` | string | Report a problem unless the page contains this |
| `follow_redirects` | boolean, normally true | Go where the server points to |
| `timeout_seconds` | integer, normally 10 | How long to wait for an answer |

## smtp_check

Checks a mail server and its encryption, and whether it takes mail for an address. It never sends a message.

| Input | | |
|---|---|---|
| `target` | string, required | Mail server |
| `port` | integer, normally 25 | Only if the service does not use the usual port 25 |
| `recipient` | string | Mail address to ask about |
| `timeout_seconds` | integer, normally 10 | How long to wait for an answer |

## ssh_check

Checks whether SSH answers, its version, and whether it offers outdated methods. It does not log in.

| Input | | |
|---|---|---|
| `target` | string, required | Host name or IP address |
| `port` | integer, normally 22 | Only if the service does not use the usual port 22 |
| `timeout_seconds` | integer, normally 5 | How long to wait for an answer |

## tftp_check

Checks whether a TFTP server hands out a file, such as a boot file for PXE. It reads only the beginning.

| Input | | |
|---|---|---|
| `target` | string, required | TFTP server |
| `file` | string, required | File name, such as pxelinux.0 |
| `port` | integer, normally 69 | Only if the service does not use the usual port 69 |
| `timeout_seconds` | integer, normally 5 | How long to wait for an answer |

## syslog_test

Sends one harmless message to a log server, with a marker to search for. This writes into the log.

| Input | | |
|---|---|---|
| `target` | string, required | Log server |
| `protocol` | string, normally udp | How to send it. One of: udp, tcp |
| `message` | string | Text of the message |
| `port` | integer, normally 514 | Only if the service does not use the usual port 514 |
| `timeout_seconds` | integer, normally 3 | How long to wait for an answer |

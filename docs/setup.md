# Setup

- [The configuration](#the-configuration)
- [Logins](#logins)
- [Services](#services)
- [Tokens](#tokens)
- [HTTPS](#https)
- [Rights](#rights)
- [Running it all the time](#running-it-all-the-time)
- [Problems](#problems)

## The configuration

netquerymcp looks for `netquerymcp.json` in the current folder, then in `/etc/netquerymcp/`, or in
`C:\ProgramData\netquerymcp\` on Windows. `--config file` or the variable `NETQUERYMCP_CONFIG` names another one.

```json
{
  "allow": [
    "10.0.0.0/8",
    "192.0.2.53",
    "*.example.com"
  ],
  "deny": [
    "10.99.0.0/16"
  ],
  "dns_servers": [
    "10.0.0.53",
    "10.0.1.53"
  ],
  "tests_per_minute": 300,
  "log_file": "netquerymcp.log",
  "logins": {},
  "services": {}
}
```

| | |
|---|---|
| `allow` | What may be tested: networks, addresses, and names with `*`. `"any"` allows everything |
| `deny` | Exceptions. They always win |
| `dns_servers` | Used when a question names no DNS server. Normally those of the machine |
| `tests_per_minute` | Limit for all clients together, 300 if left out |
| `log_file` | Writes one line of JSON for each request |

An address such as `169.254.169.254`, where clouds hand out credentials, is only tested if it is on the list by itself.

After a change, start netquerymcp again.

## Logins

Test accounts for RADIUS, TACACS+, LDAP and SNMP. Agents see their names, never what is inside. Use accounts that are made for
tests and have no rights. If you enter a wrong password here, repeated tests can lock the account.

```json
{
  "logins": {
    "switch-radius": {
      "for": "radius",
      "servers": ["10.0.0.20", "10.0.0.21"],
      "username": "svc-test",
      "password_env": "RADIUS_TEST_PASSWORD",
      "secret_env": "RADIUS_SECRET"
    },
    "ad": {
      "for": "ldap",
      "servers": ["*.example.com"],
      "username": "svc-test@example.com",
      "password_env": "AD_TEST_PASSWORD"
    },
    "routers": {
      "for": "snmp",
      "servers": ["10.1.0.0/16"],
      "username": "monitor",
      "auth_hash": "sha256",
      "password_env": "SNMP_AUTH",
      "privacy_env": "SNMP_PRIVACY"
    },
    "old-switches": {
      "for": "snmp",
      "servers": ["10.2.0.0/16"],
      "secret": "public"
    }
  }
}
```

| | |
|---|---|
| `for` | `radius`, `tacacs`, `ldap` or `snmp` |
| `servers` | The only servers that ever receive this account |
| `username`, `password` | The account. For LDAP the user name is a full DN, or `user@domain` for Active Directory |
| `secret` | The shared secret of RADIUS and TACACS+, or the SNMP community |
| `auth_hash` | SNMPv3: `md5`, `sha` or `sha256`. Normally `sha` |
| `privacy` | SNMPv3: password for encryption with AES-128 |

`password_env`, `secret_env` and `privacy_env` take the value from a variable instead of the file.

An SNMP login with a user name uses version 3. One with only a `secret` uses version 2c.

The RADIUS or TACACS+ server has to know the machine that runs netquerymcp as a client.

## Services

A list of what has to work. `check_services` and `netquerymcp check` test all of it at once.

```json
{
  "services": {
    "website": {
      "test": "http_check",
      "group": "public",
      "args": {
        "url": "https://www.example.com/health",
        "expect_status": 200
      }
    },
    "internal-dns": {
      "test": "dns_lookup",
      "group": "core",
      "args": {
        "name": "intranet.example.com",
        "servers": ["10.0.0.53", "10.0.1.53"],
        "expect": "10.0.5.80"
      }
    },
    "clocks": {
      "test": "ntp_check",
      "group": "core",
      "args": {
        "targets": ["ntp1.example.com", "ntp2.example.com", "ntp3.example.com"],
        "max_offset_ms": 100
      }
    }
  }
}
```

`test` is one of [all tests](tests.md), and `args` are its inputs. `group` is up to you. netquerymcp checks the whole list when it
starts and says what is wrong with it.

## Tokens

```sh
netquerymcp token add laptop --days 90
netquerymcp token list
netquerymcp token remove laptop
```

A token is shown once. `tokens.json`, beside the configuration, keeps only a fingerprint of it. New and removed tokens count at
once, without a restart. Give each person or agent its own: the log shows the name.

## HTTPS

```sh
netquerymcp serve --listen 0.0.0.0:8137 --cert server.crt --key server.key
```

Use a certificate that your clients trust, from your own authority or a public one. The file has the server certificate first and
then the intermediate ones.

Without a certificate, netquerymcp only serves its own machine. If a proxy such as nginx does the encryption, let netquerymcp
listen on `127.0.0.1`, or add `--plain-http` if the proxy is another machine.

`/health` answers without a token, for load balancers.

## Rights

| What | Needs |
|---|---|
| `ping`, `trace_path`, `path_mtu` | `cap_net_raw`, or root. Administrator rights are not needed on Windows |
| `dhcp_check` | `cap_net_bind_service` and `cap_net_raw`, or root. On Windows an administrator |
| Everything else | Nothing |

```sh
sudo setcap cap_net_raw,cap_net_bind_service+ep netquerymcp
```

`dhcp_check` uses the ports of a DHCP client and relay, so the machine must not be a DHCP server or relay itself.

## Running it all the time

`/etc/systemd/system/netquerymcp.service`:

```ini
[Unit]
Description=netquerymcp
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/netquerymcp serve --listen 0.0.0.0:8137 --cert /etc/netquerymcp/server.crt --key /etc/netquerymcp/server.key
User=netquerymcp
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
EnvironmentFile=-/etc/netquerymcp/secrets.env
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```sh
sudo useradd --system netquerymcp
sudo chown -R root:netquerymcp /etc/netquerymcp
sudo chmod 640 /etc/netquerymcp/*
sudo systemctl enable --now netquerymcp
```

With `log_file`, add `LogsDirectory=netquerymcp` and use `/var/log/netquerymcp/requests.log`.

## Problems

| | |
|---|---|
| `NOT TESTED: ... is not on the allow list` | Add the network or name to `allow` |
| `the test server may not send pings` | See [rights](#rights) |
| RADIUS gives no answer | The RADIUS server has to know this machine as a client |
| LDAP does not send the password | It only does so over encryption that clients would trust. Use a proper certificate, or `security=none` in a lab |
| DHCP offers nothing for another subnet | The server has to support relays that name the subnet (option 82 or 118). Otherwise test from a machine in that subnet |
| The client gets 401 | The token is wrong, removed or has run out: `netquerymcp token list` |

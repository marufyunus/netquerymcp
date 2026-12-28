<h1 align="center">netquerymcp</h1>

<p align="center"><b>Your AI agent asks about your network. This answers, with real tests.</b></p>

<p align="center">
  <a href="https://github.com/marufyunus/netquerymcp/actions/workflows/ci.yml"><img src="https://github.com/marufyunus/netquerymcp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/marufyunus/netquerymcp/releases/latest"><img src="https://img.shields.io/github/v/release/marufyunus/netquerymcp" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue" alt="License"></a>
</p>

An AI agent can explain RADIUS to you, but it can't tell whether *your* RADIUS server works. It isn't on your network, and it has no `dig`, no `ldapsearch` and no test account.

**netquerymcp gives it all three.** It is an [MCP](https://modelcontextprotocol.io) server that runs on one machine inside your network. Any agent with a token can ask it to test a service, the way a real client would use it, and gets back what is wrong, why, and what to try next. The agent needs no access to your network and no tools of its own.

![An agent finds out why logins fail](docs/demo.svg)

## What you can ask

- *"Nobody can log in to the switches. Is it RADIUS or Active Directory?"*
- *"Does VLAN 20 get addresses from the DHCP server, and with the right gateway?"*
- *"This name works in the office but not in the data center. Why?"*
- *"Which of our clocks is wrong?"*
- *"Large uploads through the VPN hang. Find out where."*
- *"Is everything all right after the change?"*

| | |
|---|---|
| **Names and time** | DNS on any server, compared side by side, with DNSSEC. NTP offset, and which clock is the wrong one |
| **Addresses** | DHCP offers with all options, for other subnets too, and foreign DHCP servers |
| **Logins** | RADIUS, TACACS+, LDAP, Active Directory and Kerberos, with a test account |
| **Reachability** | Ping, path, TCP ports, and the largest packet that gets through |
| **Services** | HTTP, TLS certificates, mail, SSH, SNMP v2c and v3, TFTP, syslog |
| **All at once** | One question for every service on your list: only problems, and what changed |

[All tests](docs/tests.md) with their inputs.

## Answers that explain

Each answer begins with `OK`, `PROBLEM` or `NOT TESTED`, followed by the likely cause:

```
PROBLEM: RADIUS on 10.0.0.20 answers, but the shared secret is wrong
Why: The signature of the answer does not fit the secret of this login
Next: Compare the secret for this client on the RADIUS server with the login in the configuration of netquerymcp
```

```
PROBLEM: LDAP on dc1.example.com works, but rejects svc-test
Why: The account is locked
```

```
PROBLEM: The time servers disagree by 90.0 seconds
Why: ntp3.example.com is the one that differs
```

## Quick start

**1. Install** one file on a machine that can reach your network. Nothing else is needed.

```sh
curl -fLo netquerymcp https://github.com/marufyunus/netquerymcp/releases/latest/download/netquerymcp-linux-amd64
chmod +x netquerymcp
sudo setcap cap_net_raw,cap_net_bind_service+ep netquerymcp
```

The last line allows ping, path and DHCP tests without root.

**2. Say what may be tested.** `./netquerymcp init` writes `netquerymcp.json`:

```json
{
  "allow": [
    "10.0.0.0/8",
    "*.example.com"
  ]
}
```

Try it yourself, without any agent:

```sh
./netquerymcp test diagnose target=www.example.com
```

**3. Serve it**, with a token for each client:

```sh
./netquerymcp token add laptop
./netquerymcp serve --listen 0.0.0.0:8137 --cert server.crt --key server.key
```

**4. Connect your agent:**

```sh
claude mcp add --transport http netquery https://tools.example.com:8137/mcp \
  --header "Authorization: Bearer $NETQUERY_TOKEN"
```

[Connecting clients](docs/clients.md) covers GitHub Copilot, Claude Code, OpenCode and others. [Setup](docs/setup.md) covers test accounts, the list of services, HTTPS and running it all the time.

## Safe to hand to an agent

- **Only what you allow.** Nothing outside your list is tested. Names are looked up once and checked by address, so a name can't lead somewhere else.
- **Secrets stay on the server.** An agent uses a test account by its name. It never sees the password, and each account only goes to the servers you name.
- **No commands.** There is no way to run a program or to send free-form traffic. Every test is built in.
- **It changes nothing.** Tests only ask. The one exception is `syslog_test`, which writes a harmless line into your log and says so.
- **Limits and a log.** There is a limit on tests per minute, and every request can be logged with the name of its token.

## For everyday use too

The same tests work from the command line, and `netquerymcp check` goes through your list of services. It exits with 1 if something is wrong, so it fits into scripts and scheduled jobs.

## License

Apache 2.0. Copyright 2026 Maruf Yunus.

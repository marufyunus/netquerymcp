// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package cli is the command line of netquerymcp.
package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/marufyunus/netquerymcp/internal/mcp"
	"github.com/marufyunus/netquerymcp/internal/policy"
	"github.com/marufyunus/netquerymcp/internal/tools"
)

const usage = `netquerymcp lets AI agents test network services: DNS, DHCP, NTP, RADIUS,
TACACS+, LDAP, Kerberos, SNMP, TLS, web, mail and more. It runs on one machine
that can reach your network. The agents need nothing but its address and a token.

  netquerymcp init                      write a first configuration
  netquerymcp token add laptop          make a token for a client (--days 90)
  netquerymcp token list                show who has one
  netquerymcp token remove laptop       take it away

  netquerymcp serve                     serve agents over HTTP or HTTPS
      --listen 0.0.0.0:8137             address and port (default 127.0.0.1:8137)
      --cert server.crt --key server.key
      --plain-http                      allow HTTP without encryption on a network
  netquerymcp stdio                     serve one agent on this machine

  netquerymcp tools                     list the tests
  netquerymcp test dns_lookup name=www.example.com
                                        run one test yourself
  netquerymcp check                     test all services of the configuration

All commands take --config file. Without it, netquerymcp looks for
netquerymcp.json here, then in %s.
`

const example = `{
  "allow": [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16"
  ],
  "deny": [],
  "logins": {},
  "services": {
    "dns": {
      "test": "dns_lookup",
      "group": "basics",
      "args": {
        "name": "www.example.com"
      }
    }
  }
}
`

func systemDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "netquerymcp")
	}
	return "/etc/netquerymcp"
}

func findConfig(given string) (string, error) {
	if given == "" {
		given = os.Getenv("NETQUERYMCP_CONFIG")
	}
	if given != "" {
		return given, nil
	}
	for _, f := range []string{"netquerymcp.json", filepath.Join(systemDir(), "netquerymcp.json")} {
		if _, err := os.Stat(f); err == nil {
			return f, nil
		}
	}
	return "", errors.New("there is no netquerymcp.json yet. Run: netquerymcp init")
}

// Main runs the program and returns its exit code.
func Main(args []string, version string, in io.Reader, out, problems io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(problems, "netquerymcp:", err)
		return 2
	}
	help := fmt.Sprintf(usage, systemDir())
	if len(args) == 0 {
		fmt.Fprint(problems, help)
		return 2
	}
	f := flag.NewFlagSet("netquerymcp", flag.ContinueOnError)
	f.SetOutput(problems)
	f.Usage = func() { fmt.Fprint(problems, help) }
	config := f.String("config", "", "")
	listen := f.String("listen", "127.0.0.1:8137", "")
	cert, key, plain := f.String("cert", "", ""), f.String("key", "", ""), f.Bool("plain-http", false, "")
	days := f.Int("days", 0, "")
	var words []string
	for rest := args; len(rest) > 0; {
		if err := f.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if rest = f.Args(); len(rest) > 0 {
			words, rest = append(words, rest[0]), rest[1:]
		}
	}
	if len(words) == 0 {
		words = []string{"help"}
	}
	switch words[0] {
	case "help":
		fmt.Fprint(out, help)
		return 0
	case "version":
		fmt.Fprintln(out, "netquerymcp", version)
		return 0
	case "init":
		file := *config
		if file == "" {
			file = "netquerymcp.json"
		}
		h, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fail(err)
		}
		io.WriteString(h, example)
		h.Close()
		fmt.Fprintf(out, "Wrote %s. Next:\n\n  1. Put the networks that may be tested into \"allow\".\n  2. Try it:            netquerymcp test overview\n"+
			"  3. Make a token:      netquerymcp token add laptop\n  4. Start the server:  netquerymcp serve --listen 0.0.0.0:8137 --cert server.crt --key server.key\n", file)
		return 0
	}
	file, err := findConfig(*config)
	if err != nil {
		return fail(err)
	}
	if words[0] == "token" {
		return tokenCommand(words[1:], *days, tokensBeside(file), out, fail)
	}
	c, err := policy.Load(file)
	if err != nil {
		return fail(err)
	}
	set, err := tools.New(policy.New(c))
	if err != nil {
		return fail(fmt.Errorf("%s: %w", file, err))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server := &mcp.Server{Tools: set, Version: version}
	switch words[0] {
	case "stdio":
		if err := server.Stdio(ctx, in, out); err != nil {
			return fail(err)
		}
		return 0
	case "tools":
		for _, t := range set.List {
			var inputs []string
			for _, p := range t.Params {
				n := p.Name
				if !p.Required {
					n = "[" + n + "]"
				}
				inputs = append(inputs, n)
			}
			fmt.Fprintf(out, "%-15s %s\n%-15s %s\n\n", t.Name, t.Title, "", strings.Join(inputs, " "))
		}
		return 0
	case "test", "check":
		name, in := "check_services", map[string]any{}
		rest := words[1:]
		if words[0] == "test" {
			if len(rest) == 0 {
				return fail(errors.New("say which test: netquerymcp tools lists them"))
			}
			name, rest = rest[0], rest[1:]
		} else {
			in["show_all"] = true
		}
		for _, w := range rest {
			k, v, ok := strings.Cut(w, "=")
			if !ok {
				return fail(fmt.Errorf("write inputs as name=value, not %q", w))
			}
			in[k] = v
		}
		a := set.Call(ctx, "command line", name, in)
		fmt.Fprintln(out, a.Text)
		if a.Failed {
			return 2
		}
		if !a.OK {
			return 1
		}
		return 0
	case "serve":
		if (*cert == "") != (*key == "") {
			return fail(errors.New("HTTPS needs both --cert and --key"))
		}
		host, _, err := net.SplitHostPort(*listen)
		if err != nil {
			return fail(fmt.Errorf("--listen has to look like 0.0.0.0:8137: %w", err))
		}
		ip := net.ParseIP(host)
		if *cert == "" && !*plain && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fail(errors.New("without encryption, anyone on the network could read the tokens. Give --cert and --key for HTTPS. If a proxy in front does the encryption, add --plain-http"))
		}
		t := tokensBeside(file)
		if err := t.load(); err != nil {
			return fail(err)
		}
		if len(t.list) == 0 {
			return fail(errors.New("nobody could connect, because there are no tokens yet. Run: netquerymcp token add laptop"))
		}
		l, err := net.Listen("tcp", *listen)
		if err != nil {
			return fail(err)
		}
		h := &http.Server{Handler: server.Handler(t.check), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		go func() {
			<-ctx.Done()
			end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			h.Shutdown(end)
		}()
		scheme := "http"
		if *cert != "" {
			scheme = "https"
		}
		fmt.Fprintf(problems, "netquerymcp %s serves %d tests at %s://%s/mcp\n", version, len(set.List), scheme, l.Addr())
		if *cert != "" {
			err = h.ServeTLS(l, *cert, *key)
		} else {
			err = h.Serve(l)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fail(err)
		}
		return 0
	}
	return fail(fmt.Errorf("there is no command %q. Run netquerymcp help", words[0]))
}

func tokenCommand(words []string, days int, t *tokens, out io.Writer, fail func(error) int) int {
	if err := t.load(); err != nil {
		return fail(err)
	}
	switch {
	case len(words) == 2 && words[0] == "add":
		secret, err := t.add(words[1], days)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(out, "%s\n\nKeep it safe: it is shown only this once.\n", secret)
		return 0
	case len(words) == 1 && words[0] == "list":
		var names []string
		for n := range t.list {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			x := t.list[n]
			until := "no end"
			if x.Expires != "" {
				until = "until " + x.Expires
			}
			fmt.Fprintf(out, "%-20s made %s, %s\n", n, x.Created, until)
		}
		return 0
	case len(words) == 2 && words[0] == "remove":
		if _, ok := t.list[words[1]]; !ok {
			return fail(fmt.Errorf("there is no token called %s", words[1]))
		}
		delete(t.list, words[1])
		if err := t.save(); err != nil {
			return fail(err)
		}
		fmt.Fprintf(out, "Removed %s. It stops working at once.\n", words[1])
		return 0
	}
	return fail(errors.New("use: netquerymcp token add NAME, token list, or token remove NAME"))
}

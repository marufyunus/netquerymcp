// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var program string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "program")
	if err != nil {
		panic(err)
	}
	program = filepath.Join(dir, "program.exe")
	if out, err := exec.Command("go", "build", "-o", program, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type place struct {
	t    *testing.T
	file string
}

func setup(t *testing.T, config string) *place {
	p := &place{t, filepath.Join(t.TempDir(), "config.json")}
	if err := os.WriteFile(p.file, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *place) run(code int, args ...string) string {
	p.t.Helper()
	c := exec.Command(program, append(args, "--config", p.file)...)
	out, _ := c.CombinedOutput()
	if got := c.ProcessState.ExitCode(); got != code {
		p.t.Errorf("%v returned %d instead of %d: %s", args, got, code, out)
	}
	return string(out)
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func (p *place) serve(args ...string) string {
	p.t.Helper()
	at := freePort(p.t)
	c := exec.Command(program, append([]string{"serve", "--config", p.file, "--listen", at}, args...)...)
	var problems bytes.Buffer
	c.Stderr = &problems
	if err := c.Start(); err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	for range 100 {
		if x, err := net.Dial("tcp", at); err == nil {
			x.Close()
			return at
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.t.Fatal("the server did not start: " + problems.String())
	return ""
}

const small = `{"allow": ["127.0.0.0/8"], "log_file": "log.jsonl"}`

func post(t *testing.T, client *http.Client, url, token, body string, headers ...string) (int, string) {
	t.Helper()
	q, _ := http.NewRequest("POST", url, strings.NewReader(body))
	if token != "" {
		q.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		q.Header.Set(headers[i], headers[i+1])
	}
	r, err := client.Do(q)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(raw)
}

func call(tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, args)
}

func TestHTTPAndTokens(t *testing.T) {
	p := setup(t, small)
	if text := p.run(2, "serve"); !strings.Contains(text, "token add") {
		t.Error(text)
	}
	token, _, _ := strings.Cut(p.run(0, "token", "add", "laptop"), "\n")
	other, _, _ := strings.Cut(p.run(0, "token", "add", "phone", "--days", "5"), "\n")
	p.run(2, "token", "add", "laptop")
	p.run(2, "token", "add", "a b")
	if text := p.run(0, "token", "list"); strings.Contains(text, token) || !strings.Contains(text, "phone") || !strings.Contains(text, "until ") {
		t.Error(text)
	}
	if raw, _ := os.ReadFile(filepath.Join(filepath.Dir(p.file), "tokens.json")); bytes.Contains(raw, []byte(token)) {
		t.Error("the token itself is in the file")
	}
	if text := p.run(2, "serve", "--listen", "0.0.0.0:0"); !strings.Contains(text, "without encryption") {
		t.Error(text)
	}
	url := "http://" + p.serve() + "/mcp"
	web := http.DefaultClient
	ping := `{"jsonrpc":"2.0","id":"x","method":"ping"}`
	for _, bad := range []string{"", "wrong", token + "x"} {
		if code, _ := post(t, web, url, bad, ping); code != 401 {
			t.Errorf("token %q: %d", bad, code)
		}
	}
	if code, text := post(t, web, url, token, ping); code != 200 || text != `{"jsonrpc":"2.0","id":"x","result":{}}` {
		t.Error(code, text)
	}
	if code, _ := post(t, web, url, token, ping, "Origin", "https://evil.example"); code != 403 {
		t.Error("a foreign web page got in: ", code)
	}
	if code, text := post(t, web, url, token, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != 202 || text != "" {
		t.Error(code, text)
	}
	if _, text := post(t, web, url, token, `nonsense`); !strings.Contains(text, "-32700") {
		t.Error(text)
	}
	if _, text := post(t, web, url, token, `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`); !strings.Contains(text, "-32601") {
		t.Error(text)
	}
	if code, text := post(t, web, url, other, call("check_ports", `{"host":"127.0.0.1","port":1}`)); code != 200 || !strings.Contains(text, "closed: 1") {
		t.Error(code, text)
	}
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"%s","io.modelcontextprotocol/clientCapabilities":{}}`
	list := func(version string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + fmt.Sprintf(meta, version) + `}}`
	}
	now := "2026-07-28"
	if code, text := post(t, web, url, token, list(now), "Mcp-Protocol-Version", now, "Mcp-Method", "tools/list"); code != 200 || !strings.Contains(text, `"resultType":"complete"`) || !strings.Contains(text, `"ttlMs":`) {
		t.Error(code, text)
	}
	if code, text := post(t, web, url, token, list(now), "Mcp-Protocol-Version", now, "Mcp-Method", "tools/call"); code != 400 || !strings.Contains(text, "-32020") {
		t.Error(code, text)
	}
	if code, text := post(t, web, url, token, list("2027-01-01"), "Mcp-Protocol-Version", "2027-01-01", "Mcp-Method", "tools/list"); code != 400 || !strings.Contains(text, "-32022") || !strings.Contains(text, `"supported":["2026-07-28"`) {
		t.Error(code, text)
	}
	p.run(0, "token", "remove", "phone")
	if code, _ := post(t, web, url, other, ping); code != 401 {
		t.Error("a removed token still works")
	}
	log, _ := os.ReadFile(filepath.Join(filepath.Dir(p.file), "log.jsonl"))
	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(log), &line); err != nil || line["client"] != "phone" || line["tool"] != "check_ports" {
		t.Errorf("%v: %s", err, log)
	}
}

func certificate(t *testing.T) (cert, key string) {
	dir := t.TempDir()
	cert, key = filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=localhost",
		"-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert).CombinedOutput()
	if err != nil {
		t.Skip("needs openssl: " + string(out))
	}
	return cert, key
}

func TestHTTPS(t *testing.T) {
	p := setup(t, small)
	token, _, _ := strings.Cut(p.run(0, "token", "add", "laptop"), "\n")
	cert, key := certificate(t)
	at := p.serve("--cert", cert, "--key", key)
	raw, _ := os.ReadFile(cert)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(raw)
	web := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	if code, text := post(t, web, "https://"+at+"/mcp", token, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`); code != 200 || !strings.Contains(text, `"protocolVersion":"2025-06-18"`) {
		t.Error(code, text)
	}
}

// TestOfficialClient connects with the client library of the MCP project.
func TestOfficialClient(t *testing.T) {
	if err := exec.Command("python3", "-c", "import mcp, httpx2; from mcp.client.streamable_http import streamable_http_client").Run(); err != nil {
		t.Skip("needs version 2 of the Python package mcp")
	}
	p := setup(t, small)
	token, _, _ := strings.Cut(p.run(0, "token", "add", "laptop"), "\n")
	cert, key := certificate(t)
	try := func(how map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(how)
		out, err := exec.Command("python3", "tests/client.py", string(raw)).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "fine") {
			t.Errorf("%v: %s", err, out)
		}
	}
	try(map[string]any{"command": program, "args": []string{"stdio", "--config", p.file}})
	headers := map[string]string{"Authorization": "Bearer " + token}
	try(map[string]any{"url": "http://" + p.serve() + "/mcp", "headers": headers, "ca": true})
	try(map[string]any{"url": "https://" + p.serve("--cert", cert, "--key", key) + "/mcp", "headers": headers, "ca": cert})
}

func TestForgivingInputs(t *testing.T) {
	p := setup(t, `{"allow": ["127.0.0.0/8"], "logins": {"lab": {"for": "radius", "servers": ["127.0.0.1"], "username": "ann", "password": "very-secret-pw", "secret": "very-secret-key"}}}`)
	for _, x := range [][]string{
		{"check_ports", "host=127.0.0.1", "port=1"},
		{"check_ports", "target=127.0.0.1", "ports=1, 2,3-5"},
		{"dns_lookup", "hostname=a.test", "nameserver=127.0.0.1", "record_type=a"},
		{"ntp_check", "server=127.0.0.1"},
		{"http_check", "url=http://127.0.0.1:1", "timeout=2"},
	} {
		if text := p.run(1, append([]string{"test"}, x...)...); !strings.HasPrefix(text, "PROBLEM") {
			t.Error(x, text)
		}
	}
	for text, x := range map[string][]string{
		`needs "target"`:              {"ping"},
		"It takes: target, count":     {"ping", "target=127.0.0.1", "colour=red"},
		"from 1 to 50":                {"ping", "target=127.0.0.1", "count=5000"},
		"has to be one of: pap, chap": {"radius_login", "target=127.0.0.1", "method=x"},
		"at most 100 ports":           {"check_ports", "target=127.0.0.1", "ports=1-65535"},
		"The tools are: overview":     {"nmap"},
		"may not be tested":           {"tls_check", "target=192.0.2.1"},
		"no radius login may be sent": {"radius_login", "target=127.0.0.2"},
	} {
		if got := p.run(2, append([]string{"test"}, x...)...); !strings.HasPrefix(got, "NOT TESTED") || !strings.Contains(got, text) {
			t.Errorf("%v: %s", x, got)
		}
	}
	for _, x := range [][]string{{"overview"}, {"radius_login", "target=127.0.0.1"}} {
		c := exec.Command(program, append(append([]string{"test"}, x...), "--config", p.file)...)
		out, _ := c.CombinedOutput()
		if strings.Contains(string(out), "very-secret") {
			t.Errorf("a secret got out: %s", out)
		}
	}
}

func TestServices(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			if c, err := l.Accept(); err == nil {
				c.Close()
			} else {
				return
			}
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	p := setup(t, `{"allow": ["127.0.0.0/8"], "services": {
		"web": {"test": "check_ports", "group": "a", "args": {"target": "127.0.0.1", "ports": [`+port+`]}},
		"mail": {"test": "smtp_check", "group": "b", "args": {"target": "127.0.0.1", "port": 1}}}}`)
	if text := p.run(1, "check"); !strings.Contains(text, "1 of 2 services have a problem: mail") {
		t.Error(text)
	}
	p.run(0, "test", "check_services", "group=a")
	p.run(0, "test", "check_services", "service=web")
	p.run(2, "test", "check_services", "service=x")
	token, _, _ := strings.Cut(p.run(0, "token", "add", "laptop"), "\n")
	url := "http://" + p.serve() + "/mcp"
	if _, text := post(t, http.DefaultClient, url, token, call("check_services", "{}")); strings.Contains(text, "changed") {
		t.Error(text)
	}
	l.Close()
	if _, text := post(t, http.DefaultClient, url, token, call("check_services", "{}")); !strings.Contains(text, "2 of 2") || !strings.Contains(text, "worked at the last check") {
		t.Error(text)
	}
}

func TestConfiguration(t *testing.T) {
	for text, config := range map[string]string{
		`\"allow\" is empty`:            `{}`,
		"unknown field":                 `{"allow": ["any"], "alow": []}`,
		"is not a network":              `{"allow": ["10.0.0.0/99"]}`,
		`needs \"servers\"`:             `{"allow": ["any"], "logins": {"x": {"for": "ldap"}}}`,
		"which is not set":              `{"allow": ["any"], "logins": {"x": {"for": "ldap", "servers": ["any"], "password_env": "NOT_THERE_X"}}}`,
		"which does not exist or needs": `{"allow": ["any"], "services": {"x": {"test": "radius_login", "args": {}}}}`,
		`needs \"target\"`:              `{"allow": ["any"], "services": {"x": {"test": "ping", "args": {}}}}`,
		"writes something each time":    `{"allow": ["any"], "services": {"x": {"test": "syslog_test", "args": {"target": "x"}}}}`,
	} {
		text = strings.ReplaceAll(text, `\"`, `"`)
		if got := setup(t, config).run(2, "test", "overview"); !strings.Contains(got, text) {
			t.Errorf("%s: %s", config, got)
		}
	}
	busy := setup(t, `{"allow": ["127.0.0.0/8"], "tests_per_minute": 2}`)
	token, _, _ := strings.Cut(busy.run(0, "token", "add", "x"), "\n")
	url := "http://" + busy.serve() + "/mcp"
	last := ""
	for range 3 {
		_, last = post(t, http.DefaultClient, url, token, call("check_ports", `{"target":"127.0.0.1","ports":[1]}`))
	}
	if !strings.Contains(last, "more than 2 tests in one minute") {
		t.Error(last)
	}
	cloud := setup(t, `{"allow": ["any"]}`)
	if text := cloud.run(2, "test", "http_check", "url=http://169.254.169.254/"); !strings.Contains(text, "cloud credentials") {
		t.Error(text)
	}
}

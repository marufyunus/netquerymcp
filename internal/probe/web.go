// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/marufyunus/netquerymcp/internal/policy"
)

func serverName(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return strings.TrimSuffix(host, ".")
}

// distrust says why a client would not trust a certificate.
func distrust(chain []*x509.Certificate, host string) string {
	if len(chain) == 0 {
		return "the server sent no certificate"
	}
	leaf, now := chain[0], time.Now()
	if now.After(leaf.NotAfter) {
		return "the certificate ran out on " + leaf.NotAfter.Format("2 January 2006")
	}
	if now.Before(leaf.NotBefore) {
		return "the certificate is not valid before " + leaf.NotBefore.Format("2 January 2006")
	}
	if err := leaf.VerifyHostname(strings.TrimSuffix(host, ".")); err != nil {
		names := append([]string{}, leaf.DNSNames...)
		for _, ip := range leaf.IPAddresses {
			names = append(names, ip.String())
		}
		if len(names) == 0 {
			names = []string{"no name at all"}
		}
		return "the certificate is for " + clean(strings.Join(names, ", "), 200) + ", not for " + host
	}
	pool := x509.NewCertPool()
	for _, c := range chain[1:] {
		pool.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Intermediates: pool}); err != nil {
		if leaf.Issuer.String() == leaf.Subject.String() {
			return "the certificate is self-signed"
		}
		if len(chain) == 1 {
			return "the certificate comes from " + clean(leaf.Issuer.CommonName, 80) + ", which this machine does not know. The server may have left out the intermediate certificate"
		}
		return "the certificate comes from an authority that this machine does not know: " + clean(chain[len(chain)-1].Issuer.CommonName, 80)
	}
	return ""
}

func certificateFacts(f *Facts, leaf *x509.Certificate) int {
	days := int(time.Until(leaf.NotAfter).Hours() / 24)
	f.Add("names", leaf.DNSNames)
	f.Add("issuer", clean(leaf.Issuer.CommonName, 100))
	f.Add("valid_until", leaf.NotAfter.UTC().Format(time.DateOnly))
	f.Add("days_left", days)
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		f.Add("key", fmt.Sprintf("RSA %d", k.N.BitLen()))
	case *ecdsa.PublicKey:
		f.Add("key", "ECDSA "+k.Curve.Params().Name)
	default:
		f.Add("key", leaf.PublicKeyAlgorithm.String())
	}
	return days
}

// TLS looks at the certificate and the versions of an encrypted service.
func (p *Prober) TLS(ctx context.Context, host string, port int, name string, warn int, timeout time.Duration) (*Result, error) {
	t, err := p.find(ctx, host)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = t.Host
	}
	once := func(version uint16) (*tls.ConnectionState, error) {
		c, err := p.dial(ctx, "tcp", t, port, timeout)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		conf := &tls.Config{InsecureSkipVerify: true, ServerName: serverName(name), MinVersion: tls.VersionTLS10}
		if version != 0 {
			conf.MinVersion, conf.MaxVersion = version, version
			for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
				conf.CipherSuites = append(conf.CipherSuites, s.ID)
			}
		}
		s := tls.Client(c, conf)
		if err := s.Handshake(); err != nil {
			return nil, err
		}
		state := s.ConnectionState()
		return &state, nil
	}
	// A connection that breaks says nothing about the server, unless it does so again.
	try := func(version uint16) (*tls.ConnectionState, error) {
		state, err := once(version)
		var op *net.OpError
		if errors.Is(err, io.EOF) || errors.As(err, &op) && op.Op == "read" && !op.Timeout() {
			state, err = once(version)
		}
		return state, err
	}
	state, err := try(0)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			return unreached("The service", t, port, "tcp", err), nil
		}
		r := bad("The service may not use encryption on this port, may need another server name, or wants a client certificate", "%s port %d is open, but the TLS handshake fails: %s", t, port, clean(err.Error(), 150))
		return r.next("Try tls_check with server_name set, or http_check with http://"), nil
	}
	r := &Result{OK: true}
	r.Facts.Add("address", t.IP.String())
	days := certificateFacts(&r.Facts, state.PeerCertificates[0])
	var versions []string
	old := false
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		if _, err := try(v); err == nil {
			versions = append(versions, tls.VersionName(v))
			old = old || v < tls.VersionTLS12
		}
	}
	r.Facts.Add("versions", versions)
	why := distrust(state.PeerCertificates, name)
	switch {
	case why != "":
		r.OK, r.Summary, r.Why = false, "Clients will not trust "+t.String()+" on port "+strconv.Itoa(port), strings.ToUpper(why[:1])+why[1:]
	case days < warn:
		r.OK, r.Summary = false, fmt.Sprintf("The certificate of %s runs out in %d days", t.Host, days)
		r.Why = "It was not renewed yet"
	case old:
		r.Summary = fmt.Sprintf("The certificate of %s is fine for %d more days, but the server still accepts old TLS versions", t.Host, days)
	default:
		r.Summary = fmt.Sprintf("The certificate of %s is fine for %d more days", t.Host, days)
	}
	return r, nil
}

// HTTPOptions are the inputs of HTTP.
type HTTPOptions struct {
	URL, Expect string
	Status      int
	Follow      bool
	Timeout     time.Duration
}

// HTTP opens a web address like a browser, step by step.
func (p *Prober) HTTP(ctx context.Context, o HTTPOptions) (*Result, error) {
	at := strings.TrimSpace(o.URL)
	if !strings.Contains(at, "://") {
		at = "https://" + at
	}
	var steps []map[string]any
	start := time.Now()
	for range 6 {
		u, err := url.Parse(at)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
			return nil, fmt.Errorf("%q is not a web address such as https://www.example.com/health", at)
		}
		t, err := p.find(ctx, u.Hostname())
		if err != nil {
			var no *policy.Refused
			if len(steps) > 0 && errors.As(err, &no) {
				r := bad("The redirect leaves the area that may be tested", "%s redirects to %s, which was not opened", o.URL, clean(at, 200))
				r.OK = true
				r.Facts.Add("steps", steps)
				return r, nil
			}
			return nil, err
		}
		port := map[string]int{"http": 80, "https": 443}[u.Scheme]
		if u.Port() != "" {
			port, _ = strconv.Atoi(u.Port())
		}
		c, err := p.dial(ctx, "tcp", t, port, o.Timeout)
		if err != nil {
			r := unreached("The website", t, port, "tcp", err)
			if len(steps) > 0 {
				r.Facts.Add("steps", steps)
			}
			return r, nil
		}
		note := ""
		if u.Scheme == "https" {
			s, why, err := wrapTLS(c, u.Hostname(), o.Timeout)
			if err != nil {
				c.Close()
				return bad("The service may not use encryption on this port", "%s port %d is open, but the TLS handshake fails: %s", t, port, clean(err.Error(), 150)).next("Try http:// instead of https://"), nil
			}
			c, note = s, why
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
		req.Header.Set("User-Agent", "netquerymcp")
		req.Close = true
		req.Write(c)
		res, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil {
			c.Close()
			return bad("The program behind this port may be stuck, or does not talk HTTP", "%s port %d is open, but gives no valid HTTP answer: %s", t, port, clean(err.Error(), 150)), nil
		}
		body := readUpTo(res.Body, 256<<10)
		c.Close()
		step := map[string]any{"url": u.String(), "address": t.IP.String(), "status": res.StatusCode, "ms": ms(time.Since(start))}
		if v := res.Header.Get("Server"); v != "" {
			step["server"] = clean(v, 80)
		}
		if note != "" {
			step["certificate"] = note
		}
		steps = append(steps, step)
		if to := res.Header.Get("Location"); to != "" && res.StatusCode >= 300 && res.StatusCode < 400 && o.Follow {
			next, err := u.Parse(to)
			if err == nil {
				at = next.String()
				continue
			}
		}
		r := &Result{OK: true}
		r.Facts.Add("steps", steps)
		r.Facts.Add("content_type", clean(res.Header.Get("Content-Type"), 80))
		r.Summary = fmt.Sprintf("%s answers with %d %s in %s", clean(u.String(), 200), res.StatusCode, http.StatusText(res.StatusCode), span(time.Since(start)))
		if i := strings.Index(strings.ToLower(string(body)), "<title"); i >= 0 {
			if _, rest, ok := strings.Cut(string(body[i:]), ">"); ok {
				title, _, _ := strings.Cut(rest, "<")
				r.Facts.Add("title", clean(title, 120))
			}
		}
		switch {
		case o.Status != 0 && res.StatusCode != o.Status:
			r.OK, r.Why = false, fmt.Sprintf("Status %d was expected", o.Status)
		case o.Status == 0 && res.StatusCode >= 500:
			r.OK, r.Why = false, "The web server works, but the program behind it fails"
		case o.Status == 0 && (res.StatusCode == 401 || res.StatusCode == 403):
			r.Why = "The server is up and wants a login or refuses this address"
		case o.Status == 0 && res.StatusCode >= 400:
			r.OK, r.Why = false, "The server is up, but does not have this page"
		case o.Expect != "" && !strings.Contains(string(body), o.Expect):
			r.OK, r.Why = false, "The page does not contain the expected text"
		case note != "":
			r.OK, r.Why = false, "Browsers warn about it: "+note
		}
		return r, nil
	}
	r := bad("The addresses send visitors around in a circle", "%s redirects more than 5 times", o.URL)
	r.Facts.Add("steps", steps)
	return r, nil
}

// SMTP talks to a mail server up to the point where a message would be sent.
func (p *Prober) SMTP(ctx context.Context, server string, port int, recipient string, timeout time.Duration) (*Result, error) {
	t, err := p.find(ctx, server)
	if err != nil {
		return nil, err
	}
	c, err := p.dial(ctx, "tcp", t, port, timeout)
	if err != nil {
		return unreached("The mail server", t, port, "tcp", err), nil
	}
	defer func() { c.Close() }()
	r := &Result{OK: true}
	r.Facts.Add("address", t.IP.String())
	if port == 465 {
		s, note, err := wrapTLS(c, t.Host, timeout)
		if err != nil {
			return bad("Port 465 expects encryption from the start", "The TLS handshake with %s fails: %s", t, clean(err.Error(), 150)), nil
		}
		c = s
		if note != "" {
			r.Facts.Add("certificate", note)
		}
	}
	in := bufio.NewReader(c)
	read := func() (int, []string, error) {
		var lines []string
		for range 100 {
			l, err := in.ReadString('\n')
			if err != nil {
				return 0, lines, err
			}
			if len(l) < 4 {
				return 0, lines, errors.New("not a mail server")
			}
			lines = append(lines, clean(l[4:], 200))
			if l[3] != '-' {
				code, err := strconv.Atoi(l[:3])
				return code, lines, err
			}
		}
		return 0, lines, errors.New("the answer never ends")
	}
	say := func(s string) (int, []string, error) {
		c.SetDeadline(time.Now().Add(timeout))
		if _, err := io.WriteString(c, s+"\r\n"); err != nil {
			return 0, nil, err
		}
		return read()
	}
	fail := func(err error) (*Result, error) {
		x := bad("The server may be busy, may block the test server, or another program uses this port", "%s port %d is open, but does not talk like a mail server: %s", t, port, clean(err.Error(), 150))
		x.Facts = r.Facts
		return x, nil
	}
	code, lines, err := read()
	if err != nil {
		return fail(err)
	}
	r.Facts.Add("greeting", strings.Join(lines, " "))
	if code != 220 {
		r.OK, r.Summary, r.Why = false, fmt.Sprintf("The mail server %s refuses the connection with code %d", t, code), strings.Join(lines, " ")
		return r, nil
	}
	code, lines, err = say("EHLO netquerymcp.invalid")
	if err != nil {
		return fail(err)
	}
	starttls := false
	for _, l := range lines {
		starttls = starttls || strings.EqualFold(l, "STARTTLS")
	}
	r.Facts.Add("offers", lines[min(1, len(lines)):])
	if starttls {
		if code, _, err = say("STARTTLS"); err != nil {
			return fail(err)
		}
		if code == 220 {
			s, note, err := wrapTLS(c, t.Host, timeout)
			if err != nil {
				r.OK, r.Summary, r.Why = false, "The mail server "+t.String()+" offers encryption, but it does not work", clean(err.Error(), 200)
				return r, nil
			}
			certificateFacts(&r.Facts, s.(*tls.Conn).ConnectionState().PeerCertificates[0])
			if note != "" {
				r.Facts.Add("certificate", note)
			}
			c, in = s, bufio.NewReader(s)
			if _, _, err = say("EHLO netquerymcp.invalid"); err != nil {
				return fail(err)
			}
		}
	}
	r.Summary = fmt.Sprintf("The mail server %s works", t)
	if starttls {
		r.Summary += " and offers encryption"
	} else if port != 465 {
		r.Summary += ", but without encryption"
	}
	if recipient != "" {
		if strings.ContainsAny(recipient, " <>\r\n") || !strings.Contains(recipient, "@") {
			return nil, fmt.Errorf("%q is not a mail address", recipient)
		}
		code, lines, err = say("MAIL FROM:<>")
		if err == nil && code/100 == 2 {
			code, lines, err = say("RCPT TO:<" + recipient + ">")
		}
		if err != nil {
			return fail(err)
		}
		r.Facts.Add("recipient_answer", fmt.Sprintf("%d %s", code, strings.Join(lines, " ")))
		if code/100 == 2 {
			r.Summary += ". It takes mail for " + recipient + ". No message was sent"
		} else {
			r.OK, r.Summary = false, fmt.Sprintf("The mail server %s does not take mail for %s", t, recipient)
			r.Why = strings.Join(lines, " ")
		}
	}
	say("QUIT")
	return r, nil
}

var weakSSH = []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "ssh-dss", "ssh-rsa", "3des-cbc", "aes128-cbc", "aes256-cbc", "arcfour", "hmac-md5", "hmac-sha1-96"}

// SSH reads the greeting and the methods of an SSH server.
func (p *Prober) SSH(ctx context.Context, server string, port int, timeout time.Duration) (*Result, error) {
	t, err := p.find(ctx, server)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	c, err := p.dial(ctx, "tcp", t, port, timeout)
	if err != nil {
		return unreached("SSH", t, port, "tcp", err), nil
	}
	defer c.Close()
	io.WriteString(c, "SSH-2.0-netquerymcp\r\n")
	in := bufio.NewReader(c)
	banner := ""
	for range 20 {
		l, err := in.ReadString('\n')
		if err != nil {
			return bad("The server may be overloaded, may block the test server, or another program uses this port", "%s port %d is open, but does not talk SSH: %s", t, port, clean(err.Error(), 150)), nil
		}
		if strings.HasPrefix(l, "SSH-") {
			banner = clean(l, 100)
			break
		}
	}
	if banner == "" {
		return bad("Another program uses this port", "%s port %d does not talk SSH", t, port), nil
	}
	r := good("SSH on %s works: %s", t, banner)
	r.Facts.Add("address", t.IP.String())
	r.Facts.Add("ms", ms(time.Since(start)))
	head := make([]byte, 5)
	if _, err := io.ReadFull(in, head); err != nil {
		return r, nil
	}
	n := binary.BigEndian.Uint32(head)
	if n > 35000 || n < 20 {
		return r, nil
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(in, body); err != nil || body[0] != 20 {
		return r, nil
	}
	body = body[17:]
	var weak []string
	for _, name := range []string{"key_exchange", "host_keys", "ciphers", "", "macs"} {
		if len(body) < 4 || int(binary.BigEndian.Uint32(body)) > len(body)-4 {
			break
		}
		size := binary.BigEndian.Uint32(body)
		list := strings.Split(clean(string(body[4:4+size]), 2000), ",")
		body = body[4+size:]
		if name == "" {
			continue
		}
		if name == "host_keys" {
			r.Facts.Add(name, list)
		}
		for _, x := range list {
			for _, w := range weakSSH {
				if x == w {
					weak = append(weak, x)
				}
			}
		}
	}
	if len(weak) > 0 {
		r.Facts.Add("outdated_methods", weak)
		r.Summary += ". It still offers outdated methods"
	}
	return r, nil
}

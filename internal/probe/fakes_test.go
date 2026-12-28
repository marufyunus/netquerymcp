// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marufyunus/netquerymcp/internal/policy"
)

const wait = 900 * time.Millisecond

func prober(logins map[string]policy.Login) *Prober {
	return &Prober{Guard: policy.New(&policy.Config{Allow: []string{"127.0.0.0/8"}, Logins: logins, PerMinute: 10000}),
		Look: func(_ context.Context, host string) ([]netip.Addr, error) {
			if strings.HasSuffix(host, ".test") {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}}
}

func port(t *testing.T, a net.Addr) int {
	_, p, err := net.SplitHostPort(a.String())
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

// udp answers packets with a function. nil means silence.
func udp(t *testing.T, address string, answer func([]byte) []byte) int {
	t.Helper()
	c, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Skip("cannot listen on " + address + ": " + err.Error())
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if a := answer(append([]byte(nil), b[:n]...)); a != nil {
				c.WriteTo(a, from)
			}
		}
	}()
	return port(t, c.LocalAddr())
}

func tcp(t *testing.T, address string, serve func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Skip("cannot listen on " + address + ": " + err.Error())
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	return port(t, l.Addr())
}

func certificate(t *testing.T, days int, names ...string) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, DNSNames: names, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: time.Now().AddDate(0, 0, days).Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, x, x, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
}

// want checks a result: whether it is fine, and words that its text must have.
func want(t *testing.T, r *Result, err error, ok bool, words ...string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	text := r.Summary + " | " + r.Why + " | " + r.Next
	if r.OK != ok {
		t.Errorf("ok is %v: %s", r.OK, text)
	}
	for _, w := range words {
		if !strings.Contains(text, w) {
			t.Errorf("%q is missing from: %s", w, text)
		}
	}
}

var bg = context.Background()

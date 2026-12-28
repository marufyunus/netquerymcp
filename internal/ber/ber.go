// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package ber writes and reads the encoding that LDAP, SNMP and Kerberos share.
package ber

import "errors"

// The tags used here.
const (
	Boolean     = 0x01
	Integer     = 0x02
	BitString   = 0x03
	OctetString = 0x04
	Null        = 0x05
	OID         = 0x06
	Enumerated  = 0x0a
	Time        = 0x18
	General     = 0x1b
	Sequence    = 0x30
	Set         = 0x31
)

// TLV wraps content in a tag and its length.
func TLV(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := []byte{tag}
	switch {
	case n < 128:
		out = append(out, byte(n))
	case n < 256:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func Seq(parts ...[]byte) []byte { return TLV(Sequence, parts...) }
func Str(s string) []byte        { return TLV(OctetString, []byte(s)) }

func Int(v int64) []byte { return IntTag(Integer, v) }

func IntTag(tag byte, v int64) []byte {
	b := []byte{byte(v)}
	for v >>= 8; v != 0 && v != -1 || v == 0 && b[0]&0x80 != 0 || v == -1 && b[0]&0x80 == 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return TLV(tag, b)
}

// Item is one element with its content still encoded.
type Item struct {
	Tag  byte
	Body []byte
	Raw  []byte
}

var ErrShort = errors.New("the answer is cut off or not valid")

// Next takes the first element off b.
func Next(b []byte) (Item, []byte, error) {
	if len(b) < 2 {
		return Item{}, nil, ErrShort
	}
	n, at := int(b[1]), 2
	if n >= 0x80 {
		count := n & 0x7f
		if count == 0 || count > 3 || len(b) < 2+count {
			return Item{}, nil, ErrShort
		}
		n = 0
		for _, c := range b[2 : 2+count] {
			n = n<<8 | int(c)
		}
		at += count
	}
	if len(b) < at+n {
		return Item{}, nil, ErrShort
	}
	return Item{b[0], b[at : at+n], b[:at+n]}, b[at+n:], nil
}

// List reads all elements inside b.
func List(b []byte) (out []Item, err error) {
	for len(b) > 0 {
		var i Item
		if i, b, err = Next(b); err != nil {
			return out, err
		}
		out = append(out, i)
	}
	return out, nil
}

// Int reads a signed number.
func (i Item) Int() (v int64) {
	for k, c := range i.Body {
		if k == 0 && c&0x80 != 0 {
			v = -1
		}
		v = v<<8 | int64(c)
	}
	return v
}

// Uint reads a counter, which SNMP sends without a sign.
func (i Item) Uint() (v uint64) {
	for _, c := range i.Body {
		v = v<<8 | uint64(c)
	}
	return v
}

func (i Item) String() string { return string(i.Body) }

// List reads the elements inside.
func (i Item) List() ([]Item, error) { return List(i.Body) }

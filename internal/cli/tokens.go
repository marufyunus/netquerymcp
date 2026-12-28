// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// token is what the file keeps: enough to recognise a token, not to use it.
type token struct {
	SHA256  string `json:"sha256"`
	Created string `json:"created"`
	Expires string `json:"expires,omitempty"`
}

type tokens struct {
	file string
	mu   sync.Mutex
	seen time.Time
	list map[string]token
}

func tokensBeside(config string) *tokens {
	return &tokens{file: filepath.Join(filepath.Dir(config), "tokens.json")}
}

func (t *tokens) load() error {
	info, err := os.Stat(t.file)
	if errors.Is(err, os.ErrNotExist) {
		t.list = map[string]token{}
		return nil
	}
	if err != nil {
		return err
	}
	if t.list != nil && info.ModTime().Equal(t.seen) {
		return nil
	}
	raw, err := os.ReadFile(t.file)
	if err != nil {
		return err
	}
	list := map[string]token{}
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("%s: %w", t.file, err)
	}
	t.list, t.seen = list, info.ModTime()
	return nil
}

func (t *tokens) save() error {
	raw, err := json.MarshalIndent(t.list, "", "  ")
	if err != nil {
		return err
	}
	next := t.file + ".new"
	if err := os.WriteFile(next, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(next, t.file)
}

func hashed(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

func (t *tokens) add(name string, days int) (string, error) {
	if !regexp.MustCompile(`^[\w.@-]{1,64}$`).MatchString(name) {
		return "", errors.New("a token name has letters, digits and . _ - @ only")
	}
	if err := t.load(); err != nil {
		return "", err
	}
	if _, ok := t.list[name]; ok {
		return "", fmt.Errorf("there is a token called %s already. Remove it first", name)
	}
	b := make([]byte, 32)
	rand.Read(b)
	secret := "nsi_" + base64.RawURLEncoding.EncodeToString(b)
	x := token{SHA256: hashed(secret), Created: time.Now().UTC().Format(time.DateOnly)}
	if days > 0 {
		x.Expires = time.Now().UTC().AddDate(0, 0, days).Format(time.DateOnly)
	}
	t.list[name] = x
	return secret, t.save()
}

// check finds the owner of a token. It reads the file again when it changed,
// so new and removed tokens count at once.
func (t *tokens) check(secret string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.load() != nil {
		return "", false
	}
	h, owner := []byte(hashed(secret)), ""
	for name, x := range t.list {
		if subtle.ConstantTimeCompare(h, []byte(x.SHA256)) == 1 && (x.Expires == "" || time.Now().UTC().Format(time.DateOnly) <= x.Expires) {
			owner = name
		}
	}
	return owner, owner != ""
}

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// exitSource is where exit nodes come from: the Mullvad relay list (one
// identity for every relay) or the pool (each entry has its own key, DNS and
// port).
type exitSource struct {
	pool    bool
	relays  []Relay
	list    *RelayList           // Mullvad
	id      Identity             // Mullvad
	entries map[string]PoolEntry // pool, by peer key
	keys    map[string]string    // pool private keys; nil when unreadable (dry-run, unelevated)
}

func (a *app) loadSource(provider string) (*exitSource, error) {
	if provider != "pool" {
		id, err := a.identity()
		if err != nil {
			return nil, err
		}
		l, err := a.relays(false)
		if err != nil {
			return nil, err
		}
		return &exitSource{relays: l.Relays, list: l, id: id}, nil
	}
	es, err := LoadPool(a.dir)
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return nil, errors.New("the pool is empty; import configs with: georotate config import <proton.conf|folder>")
	}
	src := &exitSource{pool: true, entries: map[string]PoolEntry{}}
	for _, e := range es {
		src.entries[e.PeerKey] = e
		src.relays = append(src.relays, e.Relay())
	}
	keys, err := LoadPoolKeys(a.plat.SecretDir())
	if err != nil && !a.dry {
		return nil, err
	}
	src.keys = keys
	return src, nil
}

// spec builds the tunnel for r.
func (src *exitSource) spec(r Relay, s Settings, goos string, dry bool) (TunnelSpec, error) {
	sp := TunnelSpec{Peer: r, KillSwitch: s.KillSwitch, AllowLAN: s.AllowLAN, GOOS: goos}
	if !src.pool {
		sp.ID, sp.DNS, sp.Port = src.id, src.list.Gateway, s.Port
		return sp, nil
	}
	e, ok := src.entries[r.PublicKey]
	if !ok {
		return TunnelSpec{}, fmt.Errorf("%s is no longer in the pool", r.Hostname)
	}
	priv := src.keys[r.PublicKey]
	if priv == "" {
		if !dry {
			return TunnelSpec{}, fmt.Errorf("no private key for %s; import its config again", e.Name)
		}
		priv = "(unreadable without elevation)"
	}
	sp.ID, sp.DNS, sp.Port = Identity{PrivateKey: priv, Address: e.Address}, e.DNS, e.Port
	return sp, nil
}

// baselineKey returns the HMAC key for the verification baseline, creating it
// on first use. It lives in the administrator-only folder, so the HMACs in
// the user-readable state.json cannot be reversed by trying all IPv4s.
func (a *app) baselineKey() ([]byte, error) {
	p := filepath.Join(a.plat.SecretDir(), "baseline.key")
	if b, err := os.ReadFile(p); err == nil && len(b) == 32 {
		return b, nil
	}
	if err := a.plat.EnsureSecretDir(); err != nil {
		return nil, err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, writeAtomic(p, b, 0o600)
}

// readBaselineKey returns the key, or nil when it cannot be read (unelevated).
func (a *app) readBaselineKey() []byte {
	b, err := os.ReadFile(filepath.Join(a.plat.SecretDir(), "baseline.key"))
	if err != nil || len(b) != 32 {
		return nil
	}
	return b
}

func macOf(key []byte, v string) string {
	if v == "" {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))
}

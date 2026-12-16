package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"os"
	"path"
	"strings"

	"golang.org/x/crypto/ssh"
)

func loadOrCreateHostKey(p string) (ssh.Signer, error) {
	data, err := os.ReadFile(p)
	if err == nil {
		return ssh.ParsePrivateKey(data)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "gossh host key")
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(block)
	if err := os.WriteFile(p, pemBytes, 0o600); err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(p+".pub", ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o644); err != nil {
		return nil, err
	}
	log.Printf("generated new host key: %s", p)
	return signer, nil
}

type authorizedKey struct {
	key  []byte
	from []string // patterns from the from="..." option; empty means any

	noPortForwarding bool
}

type authorizedKeys []authorizedKey

func loadAuthorizedKeys(p string) (authorizedKeys, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("read authorized_keys: %w", err)
	}
	var keys authorizedKeys
	// ParseAuthorizedKey skips blank, comment and invalid lines and returns
	// an error only when no further key exists.
	rest := data
	for len(bytes.TrimSpace(rest)) > 0 {
		pk, _, opts, r, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			break
		}
		ak := authorizedKey{key: pk.Marshal()}
		for _, o := range opts {
			if v, ok := strings.CutPrefix(o, "from="); ok {
				ak.from = strings.Split(strings.Trim(v, `"`), ",")
			} else if strings.EqualFold(o, "no-port-forwarding") || strings.EqualFold(o, "restrict") {
				ak.noPortForwarding = true
			}
		}
		keys = append(keys, ak)
		rest = r
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no valid keys in %s", p)
	}
	return keys, nil
}

// match returns the first entry for key whose from= option allows ip, or nil.
func (ks authorizedKeys) match(key ssh.PublicKey, ip net.IP) *authorizedKey {
	kb := key.Marshal()
	for i, k := range ks {
		if bytes.Equal(k.key, kb) && fromAllowed(k.from, ip) {
			return &ks[i]
		}
	}
	return nil
}

// fromAllowed implements the subset of OpenSSH's from= semantics that applies
// to IPs: exact IPs, CIDRs, '*'/'?' wildcards and '!' negation.
func fromAllowed(patterns []string, ip net.IP) bool {
	if len(patterns) == 0 {
		return true
	}
	if ip == nil {
		return false
	}
	ipStr := ip.String()
	matched := false
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		neg := strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(p, "!")
		var ok bool
		if n, err := parseIPOrCIDR(p); err == nil {
			ok = n.Contains(ip)
		} else {
			ok, _ = path.Match(p, ipStr)
		}
		if ok {
			if neg {
				return false
			}
			matched = true
		}
	}
	return matched
}

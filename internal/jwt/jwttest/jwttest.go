// Package jwttest signs test tokens and serves their public keys as a JWKS.
// Test support only: nothing here is used by the resolver itself.
package jwttest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"testing"
)

var enc = base64.RawURLEncoding.EncodeToString

// Key is one signing key: alg is RS256, ES256 or EdDSA.
type Key struct {
	Kid, Alg string
	priv     crypto.PrivateKey
}

// New generates a key for alg.
func New(t testing.TB, alg, kid string) *Key {
	t.Helper()
	var priv crypto.PrivateKey
	var err error
	switch alg {
	case "RS256":
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ES256":
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "EdDSA":
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("jwttest: unknown alg %q", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &Key{Kid: kid, Alg: alg, priv: priv}
}

// JWK is the public key as a JWK (no "alg" member: add one to pin it).
func (k *Key) JWK(t testing.TB) map[string]string {
	t.Helper()
	switch p := k.priv.(type) {
	case *rsa.PrivateKey:
		return map[string]string{"kid": k.Kid, "kty": "RSA",
			"n": enc(p.N.Bytes()), "e": enc(big.NewInt(int64(p.E)).Bytes())}
	case *ecdsa.PrivateKey:
		pub, err := p.PublicKey.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		b := pub.Bytes() // 0x04 || X || Y
		return map[string]string{"kid": k.Kid, "kty": "EC", "crv": "P-256", "x": enc(b[1:33]), "y": enc(b[33:])}
	case ed25519.PrivateKey:
		return map[string]string{"kid": k.Kid, "kty": "OKP", "crv": "Ed25519", "x": enc(p.Public().(ed25519.PublicKey))}
	}
	t.Fatal("jwttest: unknown key type")
	return nil
}

// Sign returns a compact JWS over claims, signed with k.
func (k *Key) Sign(t testing.TB, claims any) string {
	t.Helper()
	return k.SignAs(t, k.Alg, claims)
}

// SignAs signs with k but writes headerAlg into the header: for tests where
// the header lies about the algorithm.
func (k *Key) SignAs(t testing.TB, headerAlg string, claims any) string {
	t.Helper()
	j := func(v any) string { b, _ := json.Marshal(v); return enc(b) }
	in := j(map[string]string{"alg": headerAlg, "kid": k.Kid}) + "." + j(claims)
	h := sha256.Sum256([]byte(in))
	var sig []byte
	var err error
	switch p := k.priv.(type) {
	case *rsa.PrivateKey:
		sig, err = rsa.SignPKCS1v15(rand.Reader, p, crypto.SHA256, h[:])
	case *ecdsa.PrivateKey:
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, p, h[:])
		if err == nil {
			sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		}
	case ed25519.PrivateKey:
		sig = ed25519.Sign(p, []byte(in))
	}
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + enc(sig)
}

// JWKS serves the public keys of keys as a JWKS document.
func JWKS(t testing.TB, keys ...*Key) http.Handler {
	t.Helper()
	list := make([]map[string]string, 0, len(keys))
	for _, k := range keys {
		list = append(list, k.JWK(t))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": list})
	})
}

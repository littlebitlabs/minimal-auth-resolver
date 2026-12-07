// Command mint backs the harness self-test (run.sh): it writes a fresh
// JWKS into the directory given as the only argument and prints an RS256
// token whose claims are read as JSON from stdin. The key never leaves the
// process; nothing here is a production signer.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "mint:", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: mint <jwks-dir> < claims.json")
		os.Exit(2)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	fail(err)
	jwks, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "harness", "alg": "RS256", "use": "sig",
		"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
	}}})
	fail(err)
	fail(os.WriteFile(filepath.Join(os.Args[1], "jwks.json"), jwks, 0o644))

	var claims map[string]any
	fail(json.NewDecoder(os.Stdin).Decode(&claims))
	payload, err := json.Marshal(claims)
	fail(err)
	signing := b64([]byte(`{"alg":"RS256","kid":"harness","typ":"JWT"}`)) + "." + b64(payload)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	fail(err)
	fmt.Println(signing + "." + b64(sig))
}

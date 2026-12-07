// JWKS fetch + cache, stdlib only (no deps so it builds and tests offline).
package jwt

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// ErrKeysUnavailable: the issuer's keys could not be fetched and no cached
// key answers. The HTTP layer must blame the issuer (503), never the token
// (401): an app must not read an issuer outage as a bad login.
var ErrKeysUnavailable = errors.New("jwks: the issuer's keys are unavailable")

// fetchErrors counts failed key fetches across all key sets. A failure can be
// invisible otherwise: a cached key keeps verifying through keyGrace.
var fetchErrors atomic.Uint64

// FetchErrors is how many key fetches (or discoveries) have failed.
func FetchErrors() uint64 { return fetchErrors.Load() }

// pubKey is one usable signature key, with the algorithm its JWK declares
// ("" when the JWK names none).
type pubKey struct {
	key crypto.PublicKey
	alg string
}

const (
	// keyTTL: how long a fetched key set is trusted without asking again, so a
	// key removed at the issuer (rotation, or revocation after a compromise)
	// stops verifying within this window instead of living until restart.
	keyTTL = 10 * time.Minute
	// keyGrace: extra staleness tolerated ONLY while the issuer is unreachable
	// (never for an unknown kid): an issuer blip must not lock every user out.
	keyGrace = 50 * time.Minute
	// refetchGap bounds refetches so a junk kid cannot hammer the issuer.
	refetchGap = 30 * time.Second
)

// KeySet caches the issuer's JWKS with a TTL; an unknown kid forces one
// refetch (key rotation), bounded by refetchGap.
type KeySet struct {
	// URL is the JWKS endpoint. When empty it is discovered from Issuer.
	URL string
	// Issuer, used only when URL is empty: the JWKS endpoint is read from
	// the issuer's OpenID Connect discovery document on first use.
	Issuer string
	Client *http.Client
	// Host, when set, is sent as the Host header: some issuers (Zitadel)
	// resolve their instance from it, so an in-network fetch
	// (http://zitadel:8080) needs the PUBLIC host (auth.localhost).
	Host string

	// mu guards the cached data only and is never held across the network call:
	// verifications of a fresh key take the read lock and never queue
	// behind a refresh. fmu serializes the refresh itself (single-flight).
	mu        sync.RWMutex
	keys      map[string]pubKey
	fetchedAt time.Time // last SUCCESSFUL fetch

	fmu     sync.Mutex
	lastTry time.Time // last attempt, success or not; guarded by fmu
	lastErr error     // what that attempt returned; guarded by fmu

	now func() time.Time // test seam; nil = time.Now
}

func NewKeySet(url string) *KeySet {
	return &KeySet{URL: url, Client: &http.Client{Timeout: 5 * time.Second}}
}

func (ks *KeySet) clock() time.Time {
	if ks.now != nil {
		return ks.now()
	}
	return time.Now()
}

// lookup reads the cache under the read lock: the fast path for every token
// whose key is fresh, concurrent with (never behind) a running refresh.
func (ks *KeySet) lookup(kid string, now time.Time) (k pubKey, known bool, age time.Duration) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	k, known = ks.keys[kid]
	return k, known, now.Sub(ks.fetchedAt)
}

func (ks *KeySet) key(kid string) (pubKey, error) {
	now := ks.clock()
	k, known, age := ks.lookup(kid, now)
	if known && age < keyTTL {
		return k, nil
	}
	// Stale, or a kid we have never seen: ask the issuer (single-flight,
	// rate-limited). Only these verifications queue on fmu; fresh keys above
	// never do. lastTry throttles EVERY attempt, successful or not —
	// including the very first ones while the issuer is down (keys still nil):
	// otherwise any junk token would trigger a JWKS fetch per request.
	ks.fmu.Lock()
	defer ks.fmu.Unlock()
	// the refresh we queued behind may have answered already
	if k, known, age = ks.lookup(kid, now); known && age < keyTTL {
		return k, nil
	}
	if ks.lastTry.IsZero() || now.Sub(ks.lastTry) >= refetchGap {
		if err := ks.fetch(now); err != nil {
			fetchErrors.Add(1)
			ks.lastErr = err
			if known && age < keyTTL+keyGrace {
				return k, nil
			}
			return pubKey{}, fmt.Errorf("%w: %v", ErrKeysUnavailable, err)
		}
		ks.lastErr = nil
		if k, ok, _ := ks.lookup(kid, now); ok {
			return k, nil
		}
		return pubKey{}, fmt.Errorf("jwks: unknown kid %q after refresh", kid)
	}
	if known && age < keyTTL+keyGrace {
		return k, nil
	}
	if ks.lastErr != nil {
		// Throttled, and the last attempt failed: still the issuer's outage,
		// not an unknown kid.
		return pubKey{}, fmt.Errorf("%w (last attempt: %v)", ErrKeysUnavailable, ks.lastErr)
	}
	return pubKey{}, fmt.Errorf("jwks: unknown kid %q", kid)
}

// fetch asks the issuer and swaps the cache in. Caller holds fmu (never mu):
// the network call runs with the data lock free.
func (ks *KeySet) fetch(now time.Time) error {
	ks.lastTry = now
	if ks.URL == "" {
		if err := ks.discover(); err != nil {
			return err
		}
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := ks.getJSON(ks.URL, &doc); err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	keys := make(map[string]pubKey, len(doc.Keys))
	for _, k := range doc.Keys {
		// signature keys only: an encryption key (use=enc) must never verify
		// a token. The declared alg is kept and enforced at verify time.
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, err := parseJWK(k)
		if err != nil {
			continue // one bad or unsupported entry must not poison the set
		}
		keys[k.Kid] = pubKey{key: pub, alg: k.Alg}
	}
	if len(keys) == 0 {
		return fmt.Errorf("jwks: no usable keys at %s", ks.URL)
	}
	ks.mu.Lock()
	ks.keys = keys
	ks.fetchedAt = now
	ks.mu.Unlock()
	return nil
}

// discover reads the JWKS endpoint from the issuer's discovery document and
// keeps it in URL. Caller holds fmu. The document must name this very issuer
// (OpenID Connect Discovery §4.3): one issuer's document must never be
// accepted as another's.
func (ks *KeySet) discover() error {
	if ks.Issuer == "" {
		return fmt.Errorf("jwks: no URL and no issuer to discover it from")
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := ks.getJSON(strings.TrimRight(ks.Issuer, "/")+"/.well-known/openid-configuration", &doc); err != nil {
		return fmt.Errorf("discovery: %w", err)
	}
	if doc.Issuer != ks.Issuer {
		return fmt.Errorf("discovery: document is for issuer %q, not %q", doc.Issuer, ks.Issuer)
	}
	if doc.JWKSURI == "" {
		return fmt.Errorf("discovery: no jwks_uri")
	}
	ks.URL = doc.JWKSURI
	return nil
}

// getJSON fetches url and decodes at most 1 MiB of JSON into out.
func (ks *KeySet) getJSON(url string, out any) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	if ks.Host != "" {
		req.Host = ks.Host
	}
	resp, err := ks.Client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch %s: status %d", url, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	return nil
}

// parseJWK turns one JWK into a public key: RSA, EC on P-256, or Ed25519.
func parseJWK(k jwk) (crypto.PublicKey, error) {
	switch {
	case k.Kty == "RSA":
		return rsaKey(k)
	case k.Kty == "EC" && k.Crv == "P-256":
		return p256Key(k)
	case k.Kty == "OKP" && k.Crv == "Ed25519":
		return ed25519Key(k)
	}
	return nil, fmt.Errorf("jwk: unsupported key type %q %q", k.Kty, k.Crv)
}

// p256Key reads an EC key. The point is checked to be on the curve: an
// off-curve point must never reach signature verification.
func p256Key(k jwk) (*ecdsa.PublicKey, error) {
	x, errX := base64.RawURLEncoding.DecodeString(k.X)
	y, errY := base64.RawURLEncoding.DecodeString(k.Y)
	if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
		return nil, fmt.Errorf("jwk: bad P-256 coordinates")
	}
	point := append(append([]byte{4}, x...), y...) // uncompressed form
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return nil, fmt.Errorf("jwk: P-256 point: %w", err)
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
}

func ed25519Key(k jwk) (ed25519.PublicKey, error) {
	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(x) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("jwk: bad Ed25519 key")
	}
	return ed25519.PublicKey(x), nil
}

func rsaKey(k jwk) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, err
	}
	eb, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, err
	}
	e := 0
	for _, b := range eb {
		e = e<<8 | int(b)
	}
	if e < 3 {
		return nil, fmt.Errorf("jwk: bad exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, nil
}

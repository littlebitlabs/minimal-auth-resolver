// Package jwt verifies signed JWTs (JWS compact form) against an issuer's
// published keys, stdlib only. It checks the signature and offers the checks
// every issuer shares (issuer, validity window, audience). What the other
// claims MEAN is each verifier's business.
package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// The algorithms this package verifies. Asymmetric only: "none" and the HMAC
// family are never accepted, so a public key can never be replayed as a
// shared secret.
const (
	RS256 = "RS256"
	ES256 = "ES256"
	EdDSA = "EdDSA"
)

// Supported reports whether alg is one this package can verify.
func Supported(alg string) bool {
	return alg == RS256 || alg == ES256 || alg == EdDSA
}

// b64url rejects non-canonical encodings: the default decoder ignores the
// unused trailing bits of the last character, so several distinct strings
// decode to the SAME signature bytes — a malleable token encoding.
var b64url = base64.RawURLEncoding.Strict()

// Verify checks raw's signature against the key set and returns the claims
// JSON. The caller names the algorithms it accepts; the token's alg must be
// one of them, must be the one the key's JWK declares (when it declares
// one), and must fit the key's type. Claims are NOT judged here — see Claims.
//
// Errors are safe to log but are not meant for callers verbatim.
func (ks *KeySet) Verify(raw string, algs ...string) ([]byte, error) {
	// Go's Strict() decoder still skips CR and LF inside a segment, so a
	// newline-padded signature would verify as its clean twin: refuse them.
	if strings.ContainsAny(raw, "\r\n") {
		return nil, fmt.Errorf("token: malformed")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("token: not a JWS")
	}
	headB, err := b64url.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("token: header b64: %w", err)
	}
	var head struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headB, &head); err != nil {
		return nil, fmt.Errorf("token: header json: %w", err)
	}
	if !slices.Contains(algs, head.Alg) {
		return nil, fmt.Errorf("token: alg %q refused", head.Alg)
	}
	if head.Kid == "" {
		return nil, fmt.Errorf("token: no kid")
	}
	sig, err := b64url.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("token: sig b64: %w", err)
	}
	k, err := ks.key(head.Kid)
	if err != nil {
		return nil, fmt.Errorf("token: signature: %w", err)
	}
	if k.alg != "" && k.alg != head.Alg {
		return nil, fmt.Errorf("token: key %q is declared for %s, not %s", head.Kid, k.alg, head.Alg)
	}
	if err := checkSig(head.Alg, k.key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return nil, fmt.Errorf("token: signature: %w", err)
	}
	payload, err := b64url.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("token: payload b64: %w", err)
	}
	return payload, nil
}

// Issuer reads the iss claim WITHOUT verifying anything. Its only use is to
// pick which verifier gets the token; that verifier then checks the issuer
// for real. Returns "" for anything that is not a JWT with an iss.
func Issuer(raw string) string {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := b64url.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return ""
	}
	return c.Iss
}

// checkSig verifies sig over signed. The key's TYPE must fit the algorithm:
// that is what stops a token from choosing how its own key is used.
func checkSig(alg string, key crypto.PublicKey, signed, sig []byte) error {
	switch pub := key.(type) {
	case *rsa.PublicKey:
		if alg != RS256 {
			break
		}
		h := sha256.Sum256(signed)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig)
	case *ecdsa.PublicKey: // always P-256: parseJWK builds no other curve
		if alg != ES256 {
			break
		}
		if len(sig) != 64 { // JWS form: r || s, 32 bytes each (not ASN.1)
			return fmt.Errorf("bad ES256 signature length %d", len(sig))
		}
		h := sha256.Sum256(signed)
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, h[:], r, s) {
			return fmt.Errorf("ES256 verification failed")
		}
		return nil
	case ed25519.PublicKey:
		if alg != EdDSA {
			break
		}
		if !ed25519.Verify(pub, signed, sig) {
			return fmt.Errorf("EdDSA verification failed")
		}
		return nil
	}
	return fmt.Errorf("alg %s does not fit the key's type", alg)
}

// Claims are the registered claims every verifier judges the same way.
// Embed it in a verifier's own claims struct.
type Claims struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Exp float64  `json:"exp"` // NumericDate: a JSON number, usually whole
	Nbf float64  `json:"nbf"`
	Aud Audience `json:"aud"`
}

// maxDate is the last second of year 9999: anything later is not a date.
const maxDate = 253402300799

// Check judges the issuer and the validity window. exp is mandatory: an
// absent one must not mean "valid forever".
func (c *Claims) Check(issuer string, skew time.Duration, now time.Time) error {
	if c.Iss != issuer {
		return fmt.Errorf("token: iss %q != %q", c.Iss, issuer)
	}
	if c.Exp <= 0 || c.Exp > maxDate {
		return fmt.Errorf("token: no usable exp")
	}
	if now.Add(-skew).After(time.Unix(int64(c.Exp), 0)) {
		return fmt.Errorf("token: expired")
	}
	if c.Nbf < 0 || c.Nbf > maxDate {
		return fmt.Errorf("token: bad nbf")
	}
	if c.Nbf != 0 && now.Add(skew).Before(time.Unix(int64(c.Nbf), 0)) {
		return fmt.Errorf("token: not yet valid")
	}
	return nil
}

// Audience is the aud claim: issuers emit a string or a list.
type Audience []string

func (a *Audience) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*a = []string{s}
		return nil
	}
	var l []string
	if err := json.Unmarshal(b, &l); err != nil {
		return err
	}
	*a = l
	return nil
}

// Has reports whether the audience names v. An empty v never matches.
func (a Audience) Has(v string) bool {
	return v != "" && slices.Contains(a, v)
}

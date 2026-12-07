package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt/jwttest"
)

var allAlgs = []string{RS256, ES256, EdDSA}

func someClaims() map[string]any {
	return map[string]any{"iss": "iss", "sub": "u", "exp": time.Now().Add(time.Hour).Unix()}
}

// keySetFor serves the given JWKs and returns a key set reading them.
func keySetFor(t *testing.T, jwks ...map[string]string) *KeySet {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": jwks})
	}))
	t.Cleanup(srv.Close)
	return NewKeySet(srv.URL)
}

func TestVerifyEachAlgorithm(t *testing.T) {
	for _, alg := range allAlgs {
		k := jwttest.New(t, alg, "k")
		ks := keySetFor(t, k.JWK(t))
		tok := k.Sign(t, someClaims())

		payload, err := ks.Verify(tok, alg)
		if err != nil {
			t.Errorf("%s: a good token refused: %v", alg, err)
			continue
		}
		if !strings.Contains(string(payload), `"iss":"iss"`) {
			t.Errorf("%s: payload = %s", alg, payload)
		}

		// claims swapped in under the old signature
		parts := strings.Split(tok, ".")
		forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"iss","sub":"admin"}`)) + "." + parts[2]
		if _, err := ks.Verify(forged, alg); err == nil {
			t.Errorf("%s: forged claims verified", alg)
		}
		// a token signed by a different key with the same kid
		if _, err := ks.Verify(jwttest.New(t, alg, "k").Sign(t, someClaims()), alg); err == nil {
			t.Errorf("%s: another key's signature verified", alg)
		}
	}
}

// The caller's allow-list decides: a valid token in an algorithm the caller
// did not ask for is refused.
func TestVerifyRefusesAlgorithmNotAllowed(t *testing.T) {
	k := jwttest.New(t, ES256, "k")
	ks := keySetFor(t, k.JWK(t))
	tok := k.Sign(t, someClaims())
	if _, err := ks.Verify(tok, RS256, EdDSA); err == nil {
		t.Fatal("ES256 token verified although only RS256 and EdDSA were allowed")
	}
	if _, err := ks.Verify(tok); err == nil {
		t.Fatal("token verified with an empty allow-list")
	}
}

// Algorithm confusion: the header must never choose how the key is used.
func TestVerifyRefusesAlgorithmConfusion(t *testing.T) {
	rsaKey := jwttest.New(t, RS256, "k")
	jwk := rsaKey.JWK(t)
	ks := keySetFor(t, jwk)
	enc := base64.RawURLEncoding.EncodeToString

	// "none": no signature at all
	none := enc([]byte(`{"alg":"none","kid":"k"}`)) + "." + enc([]byte(`{"iss":"iss"}`)) + "."
	// HS256 keyed with the PUBLIC key: the classic RS256 -> HS256 downgrade
	in := enc([]byte(`{"alg":"HS256","kid":"k"}`)) + "." + enc([]byte(`{"iss":"iss"}`))
	mac := hmac.New(sha256.New, []byte(jwk["n"]))
	mac.Write([]byte(in))
	hs := in + "." + enc(mac.Sum(nil))
	// an RSA signature presented as another algorithm
	asES := rsaKey.SignAs(t, ES256, someClaims())
	asEd := rsaKey.SignAs(t, EdDSA, someClaims())

	for name, tok := range map[string]string{"none": none, "HS256": hs, "RSA as ES256": asES, "RSA as EdDSA": asEd} {
		// even a caller that (wrongly) allows everything must be refused
		if _, err := ks.Verify(tok, RS256, ES256, EdDSA, "none", "HS256"); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

// A JWK that declares its algorithm is only usable for that algorithm.
func TestVerifyHoldsKeyToItsDeclaredAlgorithm(t *testing.T) {
	k := jwttest.New(t, RS256, "k")
	jwk := k.JWK(t)
	jwk["alg"] = "RS384"
	ks := keySetFor(t, jwk)
	if _, err := ks.Verify(k.Sign(t, someClaims()), RS256); err == nil {
		t.Fatal("a key declared for RS384 verified an RS256 token")
	}
}

// Malformed or off-curve keys never enter the set.
func TestKeySetSkipsUnusableKeys(t *testing.T) {
	good := jwttest.New(t, ES256, "good")
	offCurve := good.JWK(t)
	offCurve["kid"] = "off"
	offCurve["y"] = offCurve["x"] // (x, x) is not on P-256 for a real key
	short := map[string]string{"kid": "short", "kty": "OKP", "crv": "Ed25519", "x": "AAAA"}
	p384 := map[string]string{"kid": "p384", "kty": "EC", "crv": "P-384", "x": offCurve["x"], "y": offCurve["x"]}

	ks := keySetFor(t, offCurve, short, p384, good.JWK(t))
	if _, err := ks.Verify(good.Sign(t, someClaims()), ES256); err != nil {
		t.Fatalf("the good key must survive bad neighbours: %v", err)
	}
	for _, kid := range []string{"off", "short", "p384"} {
		if _, err := ks.key(kid); err == nil {
			t.Errorf("unusable key %q entered the set", kid)
		}
	}
}

func TestClaimsCheck(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(d time.Duration) float64 { return float64(now.Add(d).Unix()) }
	skew := 30 * time.Second
	for name, c := range map[string]struct {
		cl Claims
		ok bool
	}{
		"valid":               {Claims{Iss: "iss", Exp: at(time.Hour)}, true},
		"fractional exp":      {Claims{Iss: "iss", Exp: at(time.Hour) + 0.5}, true},
		"expired within skew": {Claims{Iss: "iss", Exp: at(-10 * time.Second)}, true},
		"nbf within skew":     {Claims{Iss: "iss", Exp: at(time.Hour), Nbf: at(10 * time.Second)}, true},
		"wrong issuer":        {Claims{Iss: "other", Exp: at(time.Hour)}, false},
		"no exp":              {Claims{Iss: "iss"}, false},
		"negative exp":        {Claims{Iss: "iss", Exp: -1}, false},
		"absurd exp":          {Claims{Iss: "iss", Exp: 1e30}, false},
		"expired":             {Claims{Iss: "iss", Exp: at(-time.Minute)}, false},
		"not yet valid":       {Claims{Iss: "iss", Exp: at(time.Hour), Nbf: at(time.Minute)}, false},
		"absurd nbf":          {Claims{Iss: "iss", Exp: at(time.Hour), Nbf: 1e30}, false},
	} {
		if err := c.cl.Check("iss", skew, now); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, c.ok)
		}
	}
}

func TestAudience(t *testing.T) {
	for in, want := range map[string]bool{
		`{"aud":"api"}`:           true,
		`{"aud":["other","api"]}`: true,
		`{"aud":["other"]}`:       false,
		`{}`:                      false,
	} {
		var c Claims
		if err := json.Unmarshal([]byte(in), &c); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := c.Aud.Has("api"); got != want {
			t.Errorf("%s: Has(api) = %v, want %v", in, got, want)
		}
	}
	if (Audience{""}).Has("") {
		t.Error("an empty audience pin must never match")
	}
}

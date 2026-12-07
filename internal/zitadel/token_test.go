package zitadel

import (
	"errors"
	"testing"
)

// An unpinned verifier would accept a token minted for ANY project on the
// issuer: it must refuse before it looks at the token at all.
func TestVerifierWithoutProjectPinRefuses(t *testing.T) {
	v := &Verifier{Issuer: "iss"}
	if _, err := v.VerifyToken("any.token.value"); !errors.Is(err, ErrUnpinned) {
		t.Fatalf("err = %v, want ErrUnpinned", err)
	}
}

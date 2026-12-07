package oidc

// Lockstep with the guides: each test case reads the resolver.json snippet
// OUT OF its guide in docs/, builds the verifier from it, and verifies a
// locally signed token in that provider's documented claim shape — plus the
// refusal when the scoping claim names someone else. A guide whose snippet
// drifts from what the code accepts fails here.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

type guideCase struct {
	file      string         // guide path from the repo root
	claims    map[string]any // the provider's documented claim shape
	other     map[string]any // same shape, someone else's claims -> ErrNoRoles
	ws        *workspace.Record
	wantUser  string
	wantRoles string
}

func guideCases() []guideCase {
	acme := &workspace.Record{Slug: "acme"}
	return []guideCase{
		{
			file:   "docs/providers/keycloak.md",
			claims: map[string]any{"sub": "u-1", "realm_access": map[string]any{"roles": []string{"minimal-editors", "offline_access"}}},
			other:  map[string]any{"sub": "u-1", "realm_access": map[string]any{"roles": []string{"offline_access"}}},
			ws:     acme, wantUser: "u-1", wantRoles: "editor",
		},
		{
			file:     "docs/providers/auth0.md",
			claims:   map[string]any{"sub": "auth0|u1", "permissions": []string{"minimal:edit"}, "org_id": "org_a1B2c3D4e5F6g7H8"},
			other:    map[string]any{"sub": "auth0|u1", "permissions": []string{"read:other"}, "org_id": "org_a1B2c3D4e5F6g7H8"},
			ws:       &workspace.Record{Slug: "acme", Tenants: map[string]string{"auth0": "org_a1B2c3D4e5F6g7H8"}},
			wantUser: "auth0|u1", wantRoles: "editor",
		},
		{
			file:   "docs/providers/okta.md",
			claims: map[string]any{"sub": "00u1abcd", "groups": []string{"Everyone", "minimal-editors"}},
			other:  map[string]any{"sub": "00u1abcd", "groups": []string{"Everyone"}},
			ws:     acme, wantUser: "00u1abcd", wantRoles: "editor",
		},
		{
			file: "docs/providers/entra-id.md",
			claims: map[string]any{"oid": "aaaabbbb-cccc-dddd-eeee-ffff00001111", "sub": "pairwise",
				"roles": []string{"Minimal.Editor"}, "tid": "11111111-2222-3333-4444-555555555555"},
			other: map[string]any{"oid": "aaaabbbb-cccc-dddd-eeee-ffff00001111", "sub": "pairwise",
				"roles": []string{"User.Read"}, "tid": "11111111-2222-3333-4444-555555555555"},
			ws:       &workspace.Record{Slug: "acme", Tenants: map[string]string{"entra": "11111111-2222-3333-4444-555555555555"}},
			wantUser: "aaaabbbb-cccc-dddd-eeee-ffff00001111", wantRoles: "editor",
		},
		{
			file:   "docs/providers/cognito.md",
			claims: map[string]any{"sub": "c0g-u1", "cognito:groups": []string{"minimal-editors"}},
			other:  map[string]any{"sub": "c0g-u1", "cognito:groups": []string{"another-app-admins"}},
			ws:     acme, wantUser: "c0g-u1", wantRoles: "editor",
		},
		{
			file:   "docs/providers/google.md",
			claims: map[string]any{"sub": "109foo", "email": "ops@acme.example", "email_verified": true},
			other:  map[string]any{"sub": "109bar", "email": "stranger@gmail.example", "email_verified": true},
			ws:     acme, wantUser: "ops@acme.example", wantRoles: "owner",
		},
		{
			// o.rol is prefixed: the shape a real template-minted token
			// showed on 2026-12-06 (see the guide's Status section).
			file: "docs/providers/clerk.md",
			claims: map[string]any{"sub": "user_2abc",
				"o": map[string]any{"id": "org_2w9IfBrPmcpi0IeBVaKtA7R94W", "rol": "org:admin", "slg": "acme"}},
			other: map[string]any{"sub": "user_2abc",
				"o": map[string]any{"id": "org_2w9IfBrPmcpi0IeBVaKtA7R94W", "rol": "org:guest", "slg": "acme"}},
			ws:       &workspace.Record{Slug: "acme", Tenants: map[string]string{"clerk": "org_2w9IfBrPmcpi0IeBVaKtA7R94W"}},
			wantUser: "user_2abc", wantRoles: "owner",
		},
		{
			// sub carries the owner's and repository's ids: the shape a real
			// token showed on 2026-12-06 (see the guide's Status section).
			file: "docs/workload/github-actions.md",
			claims: map[string]any{"sub": "repo:octo-org@123456/api@7890123:ref:refs/heads/main",
				"repository": "octo-org/api", "ref": "refs/heads/main", "run_id": "42"},
			other: map[string]any{"sub": "repo:octo-org@123456/other@7890999:ref:refs/heads/main",
				"repository": "octo-org/other", "ref": "refs/heads/main", "run_id": "43"},
			ws: acme, wantUser: "repo:octo-org@123456/api@7890123:ref:refs/heads/main", wantRoles: "editor",
		},
		{
			file: "docs/workload/gitlab-ci.md",
			claims: map[string]any{"sub": "project_path:acme-group/api:ref_type:branch:ref:main",
				"project_path": "acme-group/api", "ref": "main"},
			other: map[string]any{"sub": "project_path:stranger/api:ref_type:branch:ref:main",
				"project_path": "stranger/api", "ref": "main"},
			ws: acme, wantUser: "project_path:acme-group/api:ref_type:branch:ref:main", wantRoles: "editor",
		},
		{
			file: "docs/workload/kubernetes.md",
			claims: map[string]any{"sub": "system:serviceaccount:ci:deployer",
				"kubernetes.io": map[string]any{"namespace": "ci", "serviceaccount": map[string]any{"name": "deployer"}}},
			other: map[string]any{"sub": "system:serviceaccount:default:default",
				"kubernetes.io": map[string]any{"namespace": "default", "serviceaccount": map[string]any{"name": "default"}}},
			ws: acme, wantUser: "system:serviceaccount:ci:deployer", wantRoles: "editor",
		},
	}
}

// fence matches a ```json block (and not ```jsonc, which is commentary).
var fence = regexp.MustCompile("(?s)```json\n(.*?)\n```")

// snippet reads the guide's resolver.json block.
func snippet(t *testing.T, file string) Config {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}
	m := fence.FindSubmatch(raw)
	if m == nil {
		t.Fatalf("%s: no ```json block", file)
	}
	var doc struct {
		OIDC []Config `json:"oidc"`
	}
	dec := json.NewDecoder(bytes.NewReader(m[1]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("%s: snippet is not a resolver config: %v", file, err)
	}
	if len(doc.OIDC) != 1 {
		t.Fatalf("%s: want exactly one oidc entry, got %d", file, len(doc.OIDC))
	}
	return doc.OIDC[0]
}

func TestGuideSnippetsVerify(t *testing.T) {
	for _, c := range guideCases() {
		c := c
		t.Run(filepath.Base(c.file), func(t *testing.T) {
			cfg := snippet(t, c.file)
			p := newProvider(t, "RS256")
			cfg.JWKSURL = p.url // everything else is the guide's, verbatim
			v := mustNew(t, cfg)

			sign := func(shape map[string]any) string {
				cl := map[string]any{"iss": cfg.Issuer, "exp": time.Now().Add(time.Hour).Unix()}
				audClaim := cfg.AudienceClaim
				if audClaim == "" {
					audClaim = "aud"
				}
				cl[audClaim] = cfg.Audience
				for k, v := range shape {
					cl[k] = v
				}
				return p.key.Sign(t, cl)
			}

			id, err := v.Verify(context.Background(), c.ws, sign(c.claims))
			if err != nil {
				t.Fatalf("documented shape refused: %v", err)
			}
			if id.UserID != c.wantUser || id.Roles != c.wantRoles {
				t.Fatalf("identity = %+v, want %s with %s", id, c.wantUser, c.wantRoles)
			}
			// The scoping claim names someone else: genuine token, no role here.
			if _, err := v.Verify(context.Background(), c.ws, sign(c.other)); !errors.Is(err, credential.ErrNoRoles) {
				t.Fatalf("someone else's claims: err = %v, want ErrNoRoles", err)
			}
		})
	}
}

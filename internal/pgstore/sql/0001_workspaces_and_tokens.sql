-- 0001: the resolver's two tables, owned by the resolver's own role.
--
-- Every file in this directory runs at EVERY start, in name order, so each
-- must stay idempotent. An upgrade is a NEW numbered file, never an edit to
-- an old one (an already-upgraded database would never see the edit).
--
-- A per-token database scope is deliberately NOT here: nothing in the
-- identity-header contract would enforce it, and a stored-but-unenforced
-- restriction would claim what does not ship.
CREATE TABLE IF NOT EXISTS workspaces (
  slug            text PRIMARY KEY,
  org_id          text NOT NULL,
  project_id      text NOT NULL,
  space_id        text NOT NULL,
  feature_id      text NOT NULL,
  zitadel_org_id  text NOT NULL,
  status          text NOT NULL DEFAULT 'active',
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS access_tokens (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  slug        text NOT NULL REFERENCES workspaces(slug),
  token_hash  text NOT NULL,
  minted_by   text NOT NULL,
  roles       text NOT NULL,
  expires_at  timestamptz,
  revoked_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (slug, token_hash)
);

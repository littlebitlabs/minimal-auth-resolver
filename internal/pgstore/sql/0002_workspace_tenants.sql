-- 0002: bind a workspace to identity providers beyond Zitadel — verifier
-- name -> required tenant (org) id. Upgrades databases created before the
-- column existed; idempotent, like every file here.
ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS tenants jsonb NOT NULL DEFAULT '{}';

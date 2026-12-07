# Security

## Reporting a vulnerability

- **Do not open a public issue** for a security problem.
- Report it privately: on this repository's **Security** tab, choose **Report a vulnerability** (GitHub private vulnerability reporting).
- Say what you did, what you expected, and what happened. A failing request or a small script helps most.
- You will get an answer in the report thread. Please give us time to ship a fix before you publish.

## What this component is

The resolver sits behind an API gateway. It checks a caller's credential and
answers with identity headers that the Minimal engine trusts.

## The rules it holds itself to

- **Fail closed.** Any doubt refuses: unknown workspace, no role, a provider that does not answer, an answer that does not fit.
- **Header-only credentials.** Nothing is read from the query string.
- **Hashes only at rest.** A minted workspace token is stored as a sha256 hash and shown once.
- **No credential in the log or the metrics.** Neither the credential nor a hash of it is written.
- **Named refusals, no oracle.** A refusal says why, but never how close a guess was.
- **The token never picks its own algorithm.** A signature must match the configured allow-list, the key's declared algorithm and the key's type. There is no `none` and no shared-secret (HMAC) path.
- **Nothing is implied.** A token's audience, the roles it maps to, and the workspaces a provider serves must all be configured explicitly.

## In scope

- A request that gets identity headers it should not: a forged, expired, wrong-audience, wrong-tenant or revoked credential that verifies.
- Getting into a workspace a credential was not issued for.
- Reading a stored token, a secret or another caller's credential.
- Dodging the rate limits from an untrusted address.
- Making the resolver call a URL of the caller's choosing.

## The gateway's part (not the resolver's)

The engine trusts the identity headers, so the gateway is part of the boundary.
See "What the gateway must do" in the [README](README.md):

- strip a client's own identity headers,
- set the workspace slug itself,
- overwrite the client-address header,
- keep the resolver and the engine off the public network.

A deployment that skips these is misconfigured; it is not a flaw in the resolver.
If the documentation led you there, that IS worth a report.

## Known limits

Stated in the code and the README, listed here so they are not rediscovered:

- A workspace suspended in Postgres can be served from the file seed during a Postgres outage if this process never saw the suspension, or was restarted during the outage.
- A cached answer from a webhook or introspection (`cache_seconds`, off by default) outlives a revocation until the entry ends.
- The resolver cannot tell whether a trusted gateway overwrote the client-address header or passed a client's copy through.
- User ids from two identity providers share one space; make sure they cannot collide.

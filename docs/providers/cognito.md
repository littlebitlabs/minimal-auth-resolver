# Amazon Cognito

## At Cognito

- Create a **user pool**; its issuer is
  `https://cognito-idp.<region>.amazonaws.com/<pool-id>`.
- Create an **app client**; its id is the `audience` below.
- Roles: put users into **groups** — access tokens carry them in
  `cognito:groups`.

## resolver.json

```json
{
  "oidc": [
    {
      "name": "cognito",
      "issuer": "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_a1B2c3D4e",
      "audience": "7q9lmn012abcdefghij345klm",
      "audience_claim": "client_id",
      "roles_claim": "cognito:groups",
      "role_map": {
        "minimal-editors": "editor",
        "minimal-viewers": "viewer"
      },
      "workspaces": ["acme"]
    }
  ]
}
```

## Watch out

- **Access tokens carry no `aud` claim** — measured against a real token,
  not just Cognito's docs: the app client id sits top-level in `client_id`,
  hence `audience_claim` above. (ID tokens do carry `aud`, but authorize
  the app, not your API — verify access tokens.)
- One user pool = one issuer; a second pool is a second entry.
- **Pricing trap**: new user pools default to the billed **Essentials**
  tier; the free tier is **Lite** (`--user-pool-tier LITE`, or Settings →
  User pool tier), and machine-to-machine app clients are billed per
  client. A public client with `ALLOW_USER_PASSWORD_AUTH` (off by
  default — enable it explicitly) mints test tokens for free.
- A user in **no groups** gets a token without `cognito:groups` at all;
  the resolver then refuses with `403 no_role_in_workspace` — the right
  failure, but worth knowing when a fresh user "mysteriously" gets no
  access.
- `sub` (the default `user_claim`) is an opaque UUID; access tokens also
  carry `username` top-level if you want readable user ids in
  `X-User-ID`.

## Step by step (CloudShell, no console clicking)

Paste-ready in **CloudShell** (the terminal icon in the AWS console
header, which carries your console session's credentials). This is the
exact free-tier setup the 2026-12-06 real-token check used:

![CloudShell setup run](img/cognito/01-cloudshell-setup.png)

1. Create the pool (Lite tier), a public app client, a group and a user:

   ```bash
   POOL=$(aws cognito-idp create-user-pool --pool-name minimal-check-pool \
       --user-pool-tier LITE --query UserPool.Id --output text) \
   && CLIENT=$(aws cognito-idp create-user-pool-client --user-pool-id "$POOL" \
       --client-name minimal-check-app --no-generate-secret \
       --explicit-auth-flows ALLOW_USER_PASSWORD_AUTH ALLOW_REFRESH_TOKEN_AUTH \
       --query UserPoolClient.ClientId --output text) \
   && aws cognito-idp create-group --user-pool-id "$POOL" --group-name minimal-editors >/dev/null \
   && aws cognito-idp admin-create-user --user-pool-id "$POOL" \
       --username minimal-check-user --message-action SUPPRESS >/dev/null \
   && aws cognito-idp admin-add-user-to-group --user-pool-id "$POOL" \
       --username minimal-check-user --group-name minimal-editors \
   && echo "POOL=$POOL  CLIENT=$CLIENT  REGION=$AWS_REGION"
   ```

2. Set the user's password, typed invisibly (CloudShell is bash):

   ```bash
   read -s -p 'password: ' PW && echo && aws cognito-idp admin-set-user-password \
     --user-pool-id "$POOL" --username minimal-check-user --password "$PW" --permanent && unset PW
   ```

3. Sign in through the **unauthenticated** `InitiateAuth` API — this step
   needs no AWS credentials, so it can run anywhere:

   ```bash
   read -s -p 'password: ' PW && echo && curl -sS "https://cognito-idp.$AWS_REGION.amazonaws.com/" \
     -H 'X-Amz-Target: AWSCognitoIdentityProviderService.InitiateAuth' \
     -H 'Content-Type: application/x-amz-json-1.1' \
     -d "$(jq -n --arg c "$CLIENT" --arg p "$PW" \
       '{AuthFlow:"USER_PASSWORD_AUTH",ClientId:$c,AuthParameters:{USERNAME:"minimal-check-user",PASSWORD:$p}}')" \
     | jq -r .AuthenticationResult.AccessToken > token.txt; unset PW
   ```

   `token.txt` now holds the access token the resolver verifies:
   `scripts/check-real-token.sh cognito token.txt`.

4. Tear it all down with one command (takes the client, group and user
   with it). To confirm it is gone, repeat step 3 and expect
   `ResourceNotFoundException` — the pool's JWKS URL is cached for 24
   hours and proves nothing:

   ```bash
   aws cognito-idp delete-user-pool --user-pool-id "$POOL"
   ```

## Status

- Snippet proven against a locally signed token in Cognito's documented
  claim shape (`internal/oidc/guides_test.go`).
- Checked against a real Cognito access token (2026-12-06): minted from a
  throwaway Lite-tier pool via `InitiateAuth` (USER_PASSWORD_AUTH);
  `scripts/check-real-token.sh cognito` accepted it with the mapped role
  and refused the wrong workspace and a tampered copy. The real claims
  sat exactly where this guide says — no `aud`, `client_id` and
  `cognito:groups` top-level, issuer without a trailing slash (#12).

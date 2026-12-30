# OIDC setup for the local AEGIS server

OIDC is optional. The default local server remains loopback bearer-token
authenticated. OIDC identities authenticate principals; they do not receive
AEGIS permissions automatically. Grant scoped roles through the IAM API/CLI.

## Required verifier settings

Set these variables before starting `python -m control_plane.server`:

- `AEGIS_OIDC_ISSUER`: exact HTTPS issuer identifier.
- `AEGIS_OIDC_AUDIENCE`: expected audience/client ID.
- `AEGIS_OIDC_JWKS_URI`: HTTPS JWKS endpoint for RS256 signing keys.

Optional:
- `AEGIS_OIDC_REQUIRE_MFA=true` to require signed MFA evidence.
- `AEGIS_OIDC_MFA_ACR_VALUES`: comma-separated accepted ACR values.
- `AEGIS_OIDC_CLIENT_SECRET`: confidential-client secret for the authorization
  code token exchange. Keep it in the service environment, never source control.

Partial OIDC configuration fails closed during server startup.

## Browser single sign-on

To enable browser login, configure all four additional settings:

- `AEGIS_OIDC_AUTHORIZATION_ENDPOINT`
- `AEGIS_OIDC_TOKEN_ENDPOINT`
- `AEGIS_OIDC_REDIRECT_URI`
- `AEGIS_OIDC_PUBLIC_ORIGIN`

The redirect URI must be exactly:

```text
https://YOUR_AEGIS_HOST/auth/oidc/callback
```

The public origin must be the HTTPS origin only, for example
`https://YOUR_AEGIS_HOST` (no path, query or fragment). Configure the same
redirect URI in the identity provider. Put the local API behind a trusted TLS
reverse proxy and expose only the proxy; never expose the loopback API directly.

The server creates `AEGIS_DATA_DIR/oidc-browser.sqlite` and uses it for both
atomic OIDC transaction state and server-side sessions. All API worker processes must run on the same host and share this database
on a local filesystem with SQLite WAL/locking semantics and appropriate
filesystem permissions. Do not put this SQLite database on NFS or a generic
shared network filesystem. Multi-host browser-session storage is not implemented;
a multi-host deployment needs a different shared transactional store.
State/session tokens are not stored in plaintext; the short-lived PKCE verifier
is stored in the protected transaction database until one-time callback
consumption. Secure cookies are used; browser SSO will not work over plain HTTP.

The browser flow validates issuer, audience, signature, token time bounds and
nonce. Unsafe cookie-authenticated requests must send the value of the
`aegis_csrf` cookie in the `X-AEGIS-CSRF` request header. Logout is
`POST /auth/oidc/logout` and also requires CSRF validation.

## First principal and scoped permissions

After the first OIDC login, obtain the stable principal ID from the verified
identity mapping and grant the minimum required scoped role using the IAM
administrator credential. Do not map IdP groups directly to organization
administrator. OIDC group/role claims do not override AEGIS RBAC.

## Operational requirements

- Rotate IdP client secrets and signing keys according to the IdP's lifecycle.
- Back up the OIDC database as part of the protected AEGIS data directory.
- Keep the AEGIS bootstrap bearer in a protected environment variable even when
  OIDC is enabled; it is the local recovery/admin credential.
- Test state replay, nonce mismatch, session expiry, CSRF rejection, logout and
  signing-key rotation against the real IdP and reverse proxy before exposing
  the service to users.
- Independent penetration testing and external key custody remain separate
  production release gates.

## Customer account onboarding

AEGIS browser sign-in uses the configured OpenID Connect identity provider. The
identity provider owns public registration, email verification, password reset
and account recovery. Enable its customer self-registration and verified-email
policies before presenting the AEGIS sign-in page to public users. AEGIS does
not store customer passwords or send verification/recovery email itself.

After sign-in, a user can create a personal or organization workspace in
Settings. The workspace owner can add an existing AEGIS account by its account
ID and assign `viewer`, `developer` or `operator`. Share the account ID with the
inviter; it is shown in Settings. Invitations by email and organization domain
claim are not provided by this local OIDC integration.

Every workspace is a separate project authorization boundary. Browser-created
API tokens must select project scopes and expire; rotation revokes the previous
token in the same database transaction that creates its replacement. The
plaintext token is returned once. Revocation takes effect on the next request.

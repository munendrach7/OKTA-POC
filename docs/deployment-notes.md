# Okta SPA → Next.js BFF → protected Azure Functions

## HttpOnly refresh-cookie branch

The `feature/httponly-refresh-cookie` experiment migrates **only the Entra-backed
login**. Its original public SPA registration and callback URL remain unchanged:
Next.js acts as a token-mediating backend with `openid-client`, PKCE and
`token_endpoint_auth_method=none`; no client secret is needed for this public
client. The already-configured Refresh Token grant and `offline_access` scope
must remain enabled. Configure refresh-token rotation and finite authorization
server refresh lifetimes in Okta.

* `GET /api/auth/csrf` returns a CSRF token bound to an encrypted HttpOnly cookie.
* Same-origin JSON POSTs to `/api/auth/login` start PKCE and set a ten-minute
  encrypted transaction cookie. `/api/auth/callback` validates the matching
  state, verifier, nonce and signed ID token before returning access/ID tokens.
* The callback removes authorization parameters from browser history and uses
  client-side navigation so memory tokens are not lost in a document reload.
* `/api/auth/refresh` reads the refresh cookie, validates refreshed ID-token
  signatures and subject continuity, returns only access/ID tokens, and replaces
  the refresh cookie when rotated. No refresh token is exposed to JavaScript.
* The `__Host-entra-refresh` cookie is host-only, HttpOnly, Secure and SameSite=Lax,
  with browser-session lifetime. Its authenticated-encryption payload expires
  absolutely eight hours after login; rotation does not extend that deadline.
  Okta can reject it sooner. Each encrypted cookie is bounded below 4 KB.
* Access and ID tokens are held only in the browser module's memory. They are
  never put in local/session storage, browser-readable cookies or cross-tab
  broadcasts. Old `okta-token-storage*` browser tokens are removed. A document
  reload obtains new memory tokens using the HttpOnly refresh cookie.
* Renewal is scheduled before expiry. Web Locks serialize renewal/logout across
  tabs, and a promise deduplicates same-tab refreshes. This requires modern
  HTTPS browsers with Web Locks support. The server still relies on Okta's
  rotation/reuse protections; this is not a distributed server-side session
  store or a defense against deliberately replaying a stolen cookie.
* `/api/auth/logout` revokes the refresh token before clearing the app cookies
  and memory. A value-free broadcast clears other open app tabs. This is **app
  logout**, not Okta-wide SSO logout. Existing JWTs may remain valid at APIs that
  only validate signatures until expiry; no instantaneous revocation is claimed.
* Invalid/expired grants clear the session and require sign-in. Provider/network
  failures return 503 without destroying the refresh cookie; background renewal
  retries. Authentication errors log fixed codes, not tokens or claim values.

Production requires `APP_ORIGIN` (the exact public HTTPS origin, without a
trailing slash) and `AUTH_COOKIE_KEY` (32 cryptographically random bytes encoded
as unpadded base64url). `scripts/deploy.ps1 -Stage Web` creates the key if absent,
reuses the existing Container App secret on subsequent deployments, passes it
through a secure Bicep parameter, and deletes its temporary parameter file.
The key is never part of the image, Git history or public configuration.
All replicas use the same key. Changing it invalidates existing cookies.
For local development use `APP_ORIGIN=http://localhost:5173` and a private
environment variable for the key; development cookies cannot use the Secure
host prefix over HTTP.

Auth POSTs require Origin equality, a same-origin fetch context when supplied,
JSON and a matching CSRF header. No credentialed cross-origin auth API or GET
mutation is enabled. HTML is dynamically rendered with a fresh CSP nonce on
every response. Production scripts/styles do not allow unsafe-inline/eval;
frames and browser connections allow only self and the separate Okta issuer.
Responses also use no-referrer, nosniff, frame denial and no-store.
Only `/login/callback` permits same-origin framing, preserving the unchanged
second client's SDK iframe renewal; cross-origin framing remains blocked.
These controls reduce XSS/CSRF risk, not eliminate arbitrary same-origin code
execution: XSS could still invoke refresh and read its access-token response.

The separate Okta Function client remains unchanged, including SDK-managed
JavaScript-readable token cookies, no `offline_access`, and its existing
authorization server policy. API bearer checks, scope checks, rate limits,
ID-token context forwarding and Entra managed identity are preserved.

Focused tests exercise actual OIDC token response validation with signed test
JWTs, PKCE, CSRF/origin rejection, encrypted-cookie attributes and tampering,
rotation, absolute expiry preservation, subject continuity, provider outages,
memory-only restoration and CSP nonces. An isolated Chrome test against the
production build and a synthetic HTTPS OIDC provider also verifies login,
automatic renewal, HttpOnly cookie visibility, reload restoration, parser-injected
inline-script blocking, CSRF rejection and revoking/clearing app logout.
A real user login and subsequent Okta-issued renewal require interactive
verification after deployment.

The historical browser SDK storage description later in this document applies
to the previous implementation; this section is authoritative for this branch.

## Fresh Okta-backed sign-in configuration

The Okta-backed option now has a dedicated frontend SPA registration, backend
OIDC registration and custom authorization server. The original Entra-backed
option retains its own client and authorization server.

| Setting | Fresh Okta-backed flow |
| --- | --- |
| Frontend SPA client ID / `OKTA_FUNCTION_CLIENT_ID` | `0oa1aa1zpww5fJAGa698` |
| Function Easy Auth client ID / access-token audience | `0oa1aa1zra9nSeFD8698` |
| Issuer / `OKTA_FUNCTION_ISSUER` | `https://integrator-7063632.okta.com/oauth2/aus1aa233o3CLJNj9698` |
| API scope | `pocbackendapi` |
| Access-token lifetime | 15 minutes |
| Access policy | Only the fresh SPA client, Authorization Code, assigned organization users, and `openid profile email pocbackendapi` |
| Frontend callback | The deployed web origin followed by `/login/callback` |
| Function OIDC registration callback | The Function origin followed by `/.auth/login/okta/callback` |

The frontend is a public client with no secret. It does not request refresh
tokens in this flow; expiry uses renewal through the sign-in session when
available, otherwise another sign-in is required. The backend registration's
secret is not used for bearer-only invocation. Function-hosted interactive
login would require a separate confidential-client secret deployment.
Easy Auth uses provider `okta`, issuer discovery and its configured client ID
matching the API audience. Function code separately checks the SPA `cid`
against `EXPECTED_OKTA_CLIENT_ID` and requires the API scope.

The sections below retain historical setup details and values. Use this
section and deployment state for the fresh Okta-backed configuration.

**Verified on November 25, 2026:** user-completed sign-in and the
Okta-protected Function call succeeded. Azure request telemetry recorded
`oktaProfile` HTTP 200 at `2026-11-25T07:08:15Z`. Missing/invalid bearer tokens
returned Function-originated 401. The original Entra login client/issuer and
Function Easy Auth configuration remained unchanged; web minimum replicas
is one. The deployment verification stage now checks both the frontend and
Function issuer/audience/SPA-client settings to catch future mismatches.

> These notes describe the existing token-forwarding implementation.
> The [architecture guide](okta-application-authentication-and-authorization-flow.md)
> now documents an intended trusted-user-header flow. Its code and deployment
> changes have not been made as part of that documentation update.

> These are the existing implementation and deployment notes, preserved from the
> original README. For the focused Entra-backed architecture explanation, start
> with [the architecture guide](okta-application-authentication-and-authorization-flow.md) or the
> [repository overview](../README.md). Commands below run from the repository root.

## First flow: independent ID-token context validation

The first flow follows Okta's [access-token validation guide](https://developer.okta.com/docs/guides/validate-access-tokens/main/)
and [ID-token validation guide](https://developer.okta.com/docs/guides/validate-id-tokens/main/):

* The BFF grants API access using the **access token**, checking RS256 signature,
  exact custom-server issuer/API audience, subject, SPA `cid`, configured API scope, and
  required integer `iat`/`exp` (rejecting future issuance beyond 30 seconds).
* The Next.js access-token validator and Function ID-token validator retrieve `jwks_uri` from
  issuer-checked OIDC discovery, require HTTPS on the configured issuer's origin,
  cache discovery/keys for ten minutes, and refresh keys for rotation.
* Next.js does not decode or validate the ID token or extract email from it.
  It forwards `X-Okta-Id-Token` unchanged and constructs `X-Okta-User-Id` from
  the validated access-token `uid`. The Function owns ID-token verification
  and binds the ID `sub` to that trusted user ID.
* **Entra Easy Auth plus `Function.Invoke` remains the Function API boundary.**
  After workload authorization, Function code independently checks the ID-token
  signature, issuer, SPA audience, `iat`, `exp`, subject, email,
  and `azp` when present/required for multiple audiences. It does not trust an
  email header or use the ID token as an API bearer credential.
* The SDK checks the actual nonce against the original login transaction at
  callback. Neither backend pretends to reproduce that check from an
  untrusted caller-supplied nonce. Subject binding limits token substitution;
  this is not a new login ceremony or replay-proof proof-of-possession.
  Refreshed ID tokens may legitimately omit `nonce`; the Function does not require
  its presence. A supplied nonce must still be a nonempty string. Signature,
  issuer, audience, timestamps and subject checks always remain enforced.
  Validation logs record only fixed failure codes (including expiry), never
  tokens, claim values, nonce values or user identifiers.
* The response adds only `idTokenClaims: { iss, aud, sub, iat, exp, email }`.
  Raw tokens, nonce and arbitrary private claims are never displayed or logged.
  Missing/invalid ID context returns 401 (`id_token_invalid`); discovery/key
  infrastructure failures return 503, including through the BFF.

These are local cryptographic checks, not revocation introspection. A revoked
token may remain locally valid until expiry. Introspection would require a
separately configured confidential-client credential and is not enabled.
The second, Okta-backed API remains unchanged: its access-token authentication
belongs to Function App Easy Auth, not to BFF JWT validation.

## Second login: Okta Easy Auth Function

The original Entra/managed-identity flow below is unchanged. The same Next.js
application now shows **both API calling options side by side on the home page**:
**Sign in for Entra Function / Call Entra-protected Function** and
**Sign in for Okta Function / Call Okta-protected Function**. Each has its own
session and response; call buttons remain disabled until their corresponding
session is signed in. Each API response appears directly below the controls in
its own panel, including the not-yet-called state. `/flow` provides the interactive
Entra-backed walkthrough; `/okta-function/flow` provides the matching Okta-backed
walkthrough and its own live Function call. The Okta walkthrough restores only
the separate browser session: it does not run BFF JWT validation or imply that
the Function has accepted the token. Only a successful live call verifies that.
`/okta-function` also provides a focused view of the same
reusable Okta panel. This second flow uses:

* The same SPA client `0oa1a6da1uvd2EKFd698` and `/login/callback` redirect.
* Issuer `https://integrator-7063632.okta.com/oauth2/aus1a7utfk6oAPpj7698`.
* Access-token audience `0oa1a7tejn72l6TjR698` and scope `pocbackendapi`.
* Authorization Code + PKCE, requesting `openid profile email pocbackendapi`.
  The new authorization server must allow the SPA, assigned users and these scopes.
  Its audience must be configured in Okta; no `audience` query parameter can
  override the server's audience.

The home-page button starts this separate sign-in. SDK token, transaction,
shared-transaction and original-URI storage keys, cross-tab synchronization and
leader-election channels are isolated from the existing flow. A random,
namespaced OAuth state selects the SDK at the existing callback; it does not
bypass SDK state, nonce, issuer or PKCE validation. Existing callback/logout
redirect registrations can be retained. No client secret is needed in Next.js.
This second flow does not request refresh tokens; SDK silent renewal depends
on the Okta session/browser policy, and otherwise requires signing in again.
Signing out ends the shared Okta SSO session; it does not revoke the other
flow's already-issued tokens.

`/api/okta-function/config` exposes only the second issuer, public SPA client ID
and audience. `/api/okta-function/profile` is an exact-path, fixed-destination
relay: **Next.js Proxy and the BFF handler do not validate or decode this flow's
access token**. The relay forwards the Authorization header unchanged to the
new Function's `/api/okta-profile`, including missing/invalid credentials so
the Function makes the authentication decision. It does not forward cookies,
ID tokens, user-context or client-principal headers, and will not follow redirects
or use a caller-supplied target URL.

Function App **Easy Auth**, not the BFF, owns signature, issuer, audience and
lifetime validation. Function code then authorizes the platform-injected
provider/issuer/audience/client/subject/scope claims. The relay preserves Function
401/403 statuses and its authentication challenge, returning a generic JSON
`function_auth_rejected` error without exposing the upstream body. Transport,
runtime or malformed-response failures return 502, never a local authentication
fallback. Successful responses are shape-checked and allowlisted, not used to
revalidate the access token.

The existing Entra-backed APIs retain their original BFF token validation and
pre-upstream per-user quota. For this second flow, a trustworthy identity becomes
available **only after the Function responds**. Its same five-per-minute
issuer/subject quota consequently limits successful BFF responses **after** the
upstream call; even the sixth request reaches the Function before returning 429.
Authentication failures do not consume authenticated-user quota. This is not
upstream abuse protection; gateway/platform throttling is needed to limit
unauthenticated traffic or Function load. No unverified JWT claims are used as
an authenticated-user key.

Additional web runtime settings:

The second flow is deployed in the same web app at
https://oktapoc-bns64yhr-web.whiteground-692bbe55.eastus2.azurecontainerapps.io/okta-function.
Its separate Function endpoint is
https://oktapoc-bns64yhr-okta-api.azurewebsites.net/api/okta-profile.
Live checks confirmed public web health/configuration, Function runtime discovery,
401 for missing/malformed credentials and forged principal headers, and enforced
Okta-only Easy Auth with the exact configured issuer/client ID and Entra disabled.
The deployed relay also returns **Function-originated 401** with
`code=function_auth_rejected` for missing and invalid credentials; its Proxy and
handler do not run the BFF JWT verifier. The Web deployment stage waits for its
exact image's revision to become ready before reporting success, avoiding probes
against the previous revision during rollout.
The web Container App keeps a minimum of **one replica** (maximum two), so it
does not scale to zero.
These checks do **not** establish successful authorized invocation.

| Variable | Value |
| --- | --- |
| `OKTA_FUNCTION_ISSUER` | The new issuer above |
| `OKTA_FUNCTION_AUDIENCE` | `0oa1a7tejn72l6TjR698` |
| `OKTA_FUNCTION_API_URL` | Exact new HTTPS Function `/api/okta-profile` URL |

`infra/okta-function.bicep` creates a **separate** Flex Consumption Function
with custom-OIDC provider `okta`, the new issuer and matching provider client
ID/audience, mandatory authentication, HTTPS and unauthenticated **401**.
No Entra provider is configured on this Function. The existing Function and
Entra registration are not changed. The new Function authorizes the
platform-injected principal's provider, issuer, audience, SPA `cid`, subject
and scope. It ignores user-context headers and returns only allowlisted caller
claims. Setting `EASYAUTH_ENFORCED=true` alone is not a security boundary:
platform authentication must be enforced, with no bypass paths.

Keep the custom provider name **`okta`**. Easy Auth places that name in the
principal's `auth_typ`, and Function authorization requires an exact match.
Renaming it in Azure without a coordinated code change causes otherwise
authenticated requests to fail authorization.

No client secret is provisioned for the Function: this is a bearer-token
invocation experiment, not Function-hosted interactive authorization-code login.
If Function-hosted interactive login is later added, use a rotated secret
through a Key Vault reference, never source code or browser configuration.

```powershell
.\scripts\deploy.ps1 -Stage OktaFoundation
.\scripts\deploy.ps1 -Stage OktaFunctions
.\scripts\deploy.ps1 -Stage Web
.\scripts\deploy.ps1 -Stage Verify
```

**Authorized invocation is not yet verified.** Matching the audience addresses
the documented custom-OIDC audience constraint, but is not proof that Easy Auth
will accept this externally acquired access token. Verify with a real assigned
user: second login, Function call, exact issuer/audience/client/scope in the
response, and unchanged original login. A Function authentication rejection is
surfaced explicitly as `function_auth_rejected`, not replaced with an ID token,
Easy Auth session token or an unauthenticated/application-JWT fallback.
No tokens or raw principal headers should be copied, displayed or logged.

All remaining sections describe the **original Entra-backed flow**, unless
explicitly stated otherwise.

## Live deployment and remaining Okta setup

Application: https://oktapoc-bns64yhr-web.whiteground-692bbe55.eastus2.azurecontainerapps.io

Function host: https://oktapoc-bns64yhr-api.azurewebsites.net

Deployment succeeded. **Full browser sign-in has not yet been verified.**
Update the existing Okta SPA registration and then test with an assigned user:

1. In Okta Admin Console, open **Applications → Applications** and select the
   existing SPA with client ID `0oa1a6da1uvd2EKFd698`.
2. Edit its General sign-in settings. Add this exact **Sign-in redirect URI**:
   `https://oktapoc-bns64yhr-web.whiteground-692bbe55.eastus2.azurecontainerapps.io/login/callback`.
3. Add this exact **Sign-out redirect URI**:
   `https://oktapoc-bns64yhr-web.whiteground-692bbe55.eastus2.azurecontainerapps.io`.
   Save, retaining the local `http://localhost:5173` entries.
4. Under **Security → API → Trusted Origins**, add or update the origin
   `https://oktapoc-bns64yhr-web.whiteground-692bbe55.eastus2.azurecontainerapps.io`
   with **Redirect** and **CORS** enabled. This origin has no callback path.
5. Confirm the SPA allows Authorization Code and Refresh Token grants, the
   default authorization server grants the configured API scope,
   and the test user is assigned to this application.
6. Open the application URL, click **Sign in with Okta**, complete user sign-in,
   confirm the displayed identity, click **Call protected profile**, and then
   **Sign out**. Verify the callback and logout return to the deployed app.

The deployed Entra API application client ID is
`ba42b957-aca1-46ab-b6fd-0012e59b230c`; the BFF managed identity client ID is
`6bc441ef-b958-4b29-883c-6e3a2baeb6d8`. Authorization restricts the managed
identity principal object ID `0ddffc55-8273-4529-a347-e8a3550c05a2`.
Accordingly, the deployed Function endpoint is
`https://oktapoc-bns64yhr-api.azurewebsites.net/api/profile` and token scope is
`api://ba42b957-aca1-46ab-b6fd-0012e59b230c/.default`.
The live managed-identity probe **succeeded**: a real BFF managed-identity access
token reached the Function with **200** and its response returned the exact
assigned workload object ID `0ddffc55-8273-4529-a347-e8a3550c05a2`, client ID
`6bc441ef-b958-4b29-883c-6e3a2baeb6d8`, expected tenant ID and `Function.Invoke`
role. No token, a malformed token, and a valid
Entra management token with the wrong audience each returned **401**. The
temporary probe job was deleted. Public web health **200**, BFF without a token
**401**, Function without a token **401**, and UI rendering were also verified.
Full interactive Okta login remains pending the user's URL updates and sign-in;
the user was unavailable for that interactive verification.

One Next.js App Router application contains the UI and BFF. Okta Auth JS performs
Authorization Code + PKCE in the browser using the public SPA client (no secret).
The official SDK manages access, ID and refresh tokens using its default browser
storage. `/api/profile` verifies the explicit Okta bearer token using the issuer's signing
keys (RS256, issuer, audience, expiry, subject, SPA client and configured API scope).
It exchanges **no** Okta tokens: the BFF independently obtains an Entra workload
token using its user-assigned managed identity and calls the fixed Function URL.
The Function authorizes the **BFF workload** before validating end-user context.
The browser sends its access token for API authentication and its ID token for
user context. Next.js validates the access token and forwards the ID-token
header unchanged, together with the signed access-token `uid` (not the
potentially customizable access-token `sub`). The Function validates the ID
token and binds its subject to that uid. Client-supplied user headers are ignored.
No Okta access or refresh token is forwarded in this first flow. The Function
independently verifies the ID token before returning its allowlisted claims and
email alongside managed-identity caller claims. Name and email in the browser
session panel remain SDK ID-token claims. Raw tokens and principal headers are never
rendered or logged.
The sole protocol exception is Okta's standard logout redirect `id_token_hint`;
do not log or share that redirect URL.

## Prerequisites and local setup

Node.js 22.18+ and npm; Azure Functions Core Tools v4 for Function development.
Dependencies and exact versions are recorded in each package lock.

```powershell
Set-Location web
npm ci
```

Create ignored `web\.env.local`:

```dotenv
OKTA_ISSUER=https://integrator-7063632.okta.com/oauth2/default
OKTA_CLIENT_ID=0oa1a6da1uvd2EKFd698
OKTA_AUDIENCE=api://default
AUTH_CREDENTIAL=azure-cli
FUNCTION_API_URL=https://<development-function>.azurewebsites.net/api/profile
FUNCTION_TOKEN_SCOPE=api://<function-entra-application-client-id>/.default
```

Run `npm run dev`, then open `http://localhost:5173`. Register that SPA's
sign-in redirect `http://localhost:5173/login/callback`, sign-out redirect
`http://localhost:5173`, and Trusted Origin `http://localhost:5173`
(Redirect and CORS as needed). Keep these local entries when adding production.
The authorization server must define the API scope required by the application
and an access policy granting it to this SPA alongside
`openid profile email offline_access`; allow refresh tokens.
Do not use an Okta client secret in the SPA.

`AUTH_CREDENTIAL=azure-cli` is allowed **only under NODE_ENV=development** and
requires `az login`. A developer identity is not the production managed identity:
calls to the restricted production Function will be denied. Use a separate
development Function/API registration with a deliberately authorized dev
principal and appropriate app/delegated permissions; do not loosen production.
The local Function rejects requests by default. There is no unauthenticated
local bypass or public Function health endpoint.

## Production configuration

Web runtime environment (all server-side):

| Variable | Value |
| --- | --- |
| `OKTA_ISSUER` | `https://integrator-7063632.okta.com/oauth2/default` |
| `OKTA_CLIENT_ID` | `0oa1a6da1uvd2EKFd698` |
| `OKTA_AUDIENCE` | `api://default` |
| `AUTH_CREDENTIAL` | `managed-identity` |
| `AZURE_CLIENT_ID` | User-assigned managed identity client ID |
| `FUNCTION_API_URL` | Full exact `https://<function-host>/api/profile` endpoint |
| `FUNCTION_TOKEN_SCOPE` | `api://<function-entra-application-client-id>/.default` |

`GET /api/config` returns **only** public issuer and client ID at runtime.
No `NEXT_PUBLIC_*` build arguments are needed; the same image supports different
environment configuration. `GET /api/health` is public, lightweight and does
not depend on Okta, Entra, or Function availability. Health success does not
imply authentication/upstream readiness.

For the actual deployed Container Apps HTTPS **origin**, e.g.
`https://<container-app>.<environment-domain>.azurecontainerapps.io`, configure
these exact Okta SPA values (replace with the real deployment output):

* Sign-in redirect URI: `<origin>/login/callback`
* Sign-out redirect URI: `<origin>` (root)
* Trusted Origin: `<origin>` (no path; Redirect and CORS as needed)

The callback constructs its redirect URI from the browser origin and returns
only to validated same-origin paths. Use HTTPS in production. Do not add wildcard
redirect origins. No session table, table RBAC, database secret, `APP_ORIGIN`,
`SESSION_TABLE_ENDPOINT` or `SESSION_TABLE_NAME` is required by this application.

Function runtime environment:

* `FUNCTIONS_WORKER_RUNTIME=node`, Node 22 platform runtime.
* `EASYAUTH_ENFORCED=true` **only after platform EasyAuth is enforced**.
* `EXPECTED_CALLER_OBJECT_ID`: managed identity service principal object ID.
* `EXPECTED_CALLER_CLIENT_ID`: managed identity client ID.

EasyAuth is mandatory: require authentication (401 for unauthenticated callers),
configure the tenant issuer and API audience, restrict **both**
`allowedApplications` to the BFF client ID and `allowedPrincipals.identities` to
its object ID. Define Entra application role `Function.Invoke` for Applications,
assign it to the managed identity, and set the API service principal's
`appRoleAssignmentRequired=true`. Ensure the API accepts the token version
expected by the configured EasyAuth issuer. The Function additionally validates
the injected AAD principal's oid, appid/azp, and `Function.Invoke` role.
Do not strip these claims in authentication configuration.

Function trigger `authLevel=anonymous` means EasyAuth, **not Function keys**,
performs authentication. `x-ms-client-principal` is trusted only behind this
platform boundary, where EasyAuth supplies/overwrites it. Setting the environment
flag alone cannot establish trust; never deploy with EasyAuth disabled or allow
a path that bypasses it. The Function trusts the authorized BFF to assert user
context by forwarding `X-Okta-Id-Token` and the access-token-verified uid in
`X-Okta-User-Id`. The Function independently validates that ID token using
`OKTA_ISSUER` and `OKTA_CLIENT_ID`, and extracts email from its signed claims.
Email must be a nonempty ASCII email address of at most 254 characters.
Missing/malformed ID context returns 401 after workload authorization.
Do not trust these headers on an anonymous endpoint. A compromised BFF could
replay valid ID tokens it possesses; ID context is not an end-user role.
End-user permissions must be enforced at the BFF or implemented explicitly
in the Function using the verified subject.
Other caller-supplied headers/body are not forwarded. Do not log user-context or
token-bearing headers.

Invalid/expired bearer tokens return 401 with `WWW-Authenticate`; missing scope returns 403.
Key service failures return 503. Workload token or Function failures return
502 without disclosing credentials or upstream internals.

### Reusable authentication and token caching

Next.js 16's `web/src/proxy.ts` runs before all `/api/*` routes. The exact
`/api/health`, `/api/config` and `/api/okta-function/config` paths are public.
The exact `/api/okta-function/profile` relay delegates authentication to the
Function App as described above; all other API routes are protected by the
original BFF guard by default. Pages, the sign-in callback and static assets are outside its matcher
so browser SDK sign-in can load without an Authorization header.

Proxy performs real Okta access-token verification through the shared guard:
signature, issuer, audience, expiry, subject and client ID. It does not look up
database permissions or acquire managed-identity tokens. Authentication errors
return 401, and signing-key service failures return 503 before the handler runs.
Route-specific scope checks remain in the route guard, not a global scope policy.

Protect new BFF routes with `withOktaAuth(handler, ["<required-api-scope>"])` from
`web/src/lib/protected-route.ts`. The handler receives the verified Okta subject.
Replace the placeholder with the scope required by the application's configuration.
Routes can specify their own required scopes; all listed scopes are required.
The shared verifier caches Okta's JWKS and imported signing keys, while still
checking the token signature, expiration, issuer, audience, client and scopes
on **every** request. Successful token-validation results are not cached.
Local validation does not immediately detect revocation; introspection is needed
if immediate revocation checks are required.

Protected routes deliberately validate again as defense in depth; do not trust a
caller-supplied "already authenticated" header to bypass this. Signing keys are
cached, but Proxy and route handlers may have separate execution contexts, so
their module-level caches are not guaranteed to be shared. Future database role
checks must remain close to the protected operation. See the
[Next.js Proxy documentation](https://nextjs.org/docs/app/api-reference/file-conventions/proxy)
and [authentication guidance](https://nextjs.org/docs/app/guides/authentication).

`callFunctionProfile()` reuses one credential and one relay from
`web/src/lib/function-client.ts`. The relay uses Azure Identity's
`getBearerTokenProvider` to reuse cached workload tokens, deduplicate concurrent
acquisitions and refresh near expiry using the SDK's token lifecycle handling.
Token reuse avoids repeated identity-service calls, not calls to the Function:
each authorized API request still fetches a fresh Function response.
Entra workload tokens remain server-side in memory; caches are per server process and are lost
on restart or scale-to-zero. Each Container Apps replica has its own cache.
Failures are reported without logging tokens, and failed acquisition can be retried.
No Redis, server-side Okta token database or custom refresh timer is required.

### Browser session restoration and renewal

The application uses the official `@okta/okta-auth-js` SDK. It owns token storage,
PKCE callback processing, refresh-token usage, token renewal and logout/revocation.
Both browser clients explicitly use the SDK's cookie token storage, with no
fallback to localStorage or sessionStorage. The SDK's `useSeparateCookies`
option stores access, ID and refresh tokens separately to avoid putting the
entire token set in one cookie. Each individual serialized token must still fit
the browser's cookie size limit (typically about 4 KB). The original client uses
the SDK's default token key; the second retains `okta-function-tokens`.
Cookies use `Secure`, `SameSite=Lax`, and session-cookie lifetime, with the SDK's
HTTP localhost exception for local development. PKCE transaction storage is
unchanged. `tokenManager.storage` is explicitly `cookie`, and both
`tokenManager.autoRenew` and `services.autoRenew` are explicitly `true` for
both clients. The UI calls `start()` to activate SDK background renewal before
expiry; SDK-default cross-tab coordination remains enabled. No custom token
persistence or refresh timers are supplied. Renewal uses a refresh token when
issued, otherwise the existing Okta session; it cannot bypass expired sessions,
browser restrictions, or Okta sign-in policy.

These are JavaScript-readable SDK cookies, not HttpOnly BFF sessions, encrypted
storage, or an XSS defense. Matching requests also carry the cookies; API access
still requires the explicit bearer header and does not trust cookie tokens.
Keep cookie/request headers out of logs. Browser session restore may preserve
session cookies, and token expiry is enforced independently of cookie lifetime.

The UI waits for SDK auth-state restoration. Tokens survive reloads and can be
shared across tabs on the same origin. The SDK remains running for the
application lifetime. Existing localStorage tokens are not migrated or reused:
clear old site data and sign in again after deployment. Cleared cookies, private
browsing or restrictive browser settings can require sign-in again. The separate
Okta Function client still does not request `offline_access` or a refresh token.

Before profile calls, the browser reads SDK `tokenManager.getTokens()` and checks
both tokens with `hasExpired()`. If either is absent or expired, it awaits SDK
`renew("accessToken")`, which renews the token set using the refresh-token flow
when available, then rereads and validates both tokens. It sends the access token
as Authorization bearer and the ID token in `X-Okta-Id-Token` to the BFF.
Valid token pairs are reused without forced renewal; failures are not retried.
The `/api/flow` access check continues to need only an access token.
No user-context headers are supplied by the browser.
BFF routes authenticate the bearer token, not automatically attached cookies.
The server still validates signature, expiration, issuer, audience, client and
scopes on every request, regardless of browser auth state.
The profile route does not require an access-token email claim or an Okta
configuration change. `withOktaAccessUser()` authenticates the access token and
scopes, requires its signed uid, and forwards the ID-token header without
decoding or verifying it. The Function alone validates the ID token and binds
its subject. Missing, expired, forged, wrong-audience or user-mismatched ID
tokens and missing/malformed email return Function-originated 401 with
`code=id_token_invalid`; signing-key infrastructure failures return 503.
The UI distinguishes this from access-token rejection. SDK renewal failures
require sign-in again. The ID token is forwarded only as additional user context
to the Entra-authenticated Function, which independently validates it.
Email is mutable and unsuitable as an immutable database primary key; here it is
only display/user context extracted from the Function-verified ID token.

### Interactive implementation flow and rate limiting

After sign-in, **Explore the auth flow** opens `/flow`. Its public page shell
does not contain protected user data. The interactive content is shown only
after SDK session restoration and server-side access-token/scope verification
through `/api/flow`. This is SPA bearer authentication, not a server cookie session.

The diagram shows the browser, one Azure Container Apps-hosted Next.js UI/BFF,
token verification, rate limiting, managed identity/Entra token acquisition or
cache reuse, Easy Auth/Function role checks, and the response. Nodes and numbered
steps are clickable; play/pause, previous/next, replay and implementation details
are available. Animations respect reduced-motion preferences. The walkthrough
is illustrative, not a measured server trace. **Make a live API call** separately
calls `/api/profile` and displays the actual response or an explicit error.

`/api/flow` and `/api/profile` share a quota of **5 accepted requests per verified
user per 60-second fixed window per Node.js server process**. The key is a hash
of the verified issuer and subject, never a browser-supplied identity header.
The quota starts with the first accepted request; endpoint query strings do not
create another quota. Authentication/scope/email checks precede the limiter,
and over-limit requests do not acquire workload tokens or call the Function.
The flow access check consumes one request. Profile ID-token validation also
precedes quota consumption. Route errors after admission also
consume a request.

Responses include `X-RateLimit-Limit`, `X-RateLimit-Remaining` and
`X-RateLimit-Reset` (Unix epoch seconds). Excess requests return **429** with
`Retry-After` in seconds. Public health/config and sign-in/static pages are not
limited by this application limiter. State is bounded to 10,000 active user
keys with expiry cleanup; capacity exhaustion returns 503 rather than bypassing
the limit.

This is intentionally an **in-memory demo limiter**: replicas have independent
quotas, and restart/scale-to-zero clears them. It is not distributed enforcement
or unauthenticated abuse/DDoS protection. Next.js recommends a reverse proxy for
deployment-level rate limiting; shared production quotas require a gateway or
shared store. The limiter is in the route-handler layer, not in Proxy, whose
execution context must not be assumed to share module globals with handlers.
See [Next.js self-hosting](https://nextjs.org/docs/app/guides/self-hosting#reverse-proxy)
and [Proxy guidance](https://nextjs.org/docs/app/api-reference/file-conventions/proxy).

The callback delegates to SDK `handleLoginRedirect()`. The only custom redirect
behavior restricts the destination to a same-origin path. SDK initialization,
callback and renewal failures are surfaced without logging tokens.

The Okta SPA must enable **Refresh Token**, request `offline_access`, and use an
authorization-server rule permitting refresh grants. Keep rotation enabled and
a suitable grace period for tab/network races. Revoked/expired refresh tokens or
sign-in policy restrictions require interactive sign-in; SDK renewal cannot
override them. SDK `signOut()` handles token clearing, revocation and the
standard Okta end-session redirect. Revocation/network failures are surfaced;
already-issued access tokens can remain valid until expiry. Never log logout
URLs (they contain the standard ID-token hint).

Browser token storage is JavaScript-readable and susceptible to XSS. Never
log/render tokens, inject untrusted HTML or share the origin with untrusted
applications. This is browser-managed authentication, not a server-managed
HttpOnly session. See the [official Auth JS SDK](https://github.com/okta/okta-auth-js)
and [Okta SPA redirect guide](https://developer.okta.com/docs/guides/sign-into-spa-redirect/react/main/).

## Validation and deployment packaging

```powershell
Set-Location web
npm ci
npm test
npm run lint
npm run build
Set-Location ..\functions
npm ci
npm run build
npm test
```

Tests generate ephemeral RSA keys locally, covering forged/expired/wrong tokens,
ID-token rejection as API bearer credentials, ID-token email extraction and
user binding, both-token renewal, spoofed user
header rejection, scopes, malformed headers, key outages, redirect safety,
workload authorization with minimal user context, Function caller/role restrictions,
missing/malformed user context, and bearer requests that
delegate token acquisition to the SDK without custom renewal or retries.
Rate-limit tests cover the exact five-request threshold, sixth-request rejection,
window-boundary reset, shared route quota, user/issuer separation, and explicit
failure when quota tracking is unavailable.

Docker context is **`web\`**, Dockerfile **`web\Dockerfile`**. Example from root:
`az acr build --registry <acr-name> --image okta-bff:<tag> --file web\Dockerfile web`.
The Node 22 multi-stage image runs Next standalone as non-root on port **3000**.
Set Container Apps target port 3000 and use `/api/health` probes. There are no
build-time secrets or network font downloads.

For the Linux Flex Consumption (FC1) Node 22 Function zip, build first, then install
production dependencies with `npm ci --omit=dev` in a **staging copy**. Zip root
must directly contain `host.json`, `package.json`, `package-lock.json`,
`dist\src\caller.js`, `dist\src\functions\profile.js`, and production
`node_modules\`. Do not zip the enclosing `functions\` directory.
Flex uses OneDeploy (`az functionapp deployment source config-zip` detects Flex).
The infrastructure uses 512 MB instances, scale-to-zero, and maximum 40 instances.
Its storage connection string is generated by infrastructure and stored in
application configuration; there are no Okta or Entra client secrets.
The Azure Storage account is still required for the **Azure Functions runtime
and deployment package storage**, not for browser authentication. Okta tokens
remain in SDK-managed browser storage; the application/session table and its
table-data RBAC assignment have been removed. Removing the entire storage account
would break the Function runtime/deployment.
Exclude `test\`, `dist\test\`, local settings, and secret files. The package
`main` entry discovers `dist/src/functions/*.js`; no generated `function.json`
is needed for the Node v4 programming model. Restore dev dependencies if
building again. Deployment infrastructure and scripts live separately under
`infra\` and `scripts\`.

Browser token storage is susceptible to same-origin script compromise: keep
dependencies patched, avoid unsafe HTML and third-party scripts, and use HTTPS.
This proof of concept does not propagate delegated user identity to the Function.

## Reproducing infrastructure and deployment

From the project root, with Azure CLI authenticated to the approved subscription:

```powershell
.\scripts\deploy.ps1 -Stage Foundation
.\scripts\deploy.ps1 -Stage Applications
.\scripts\deploy.ps1 -Stage Verify
.\scripts\deploy.ps1 -Stage IdentityProbe
```

To reuse the existing application image instead of rebuilding it:

```powershell
.\scripts\deploy.ps1 -Stage Applications -ExistingImageTag nextjs:poc-v1
```

The subscription ID defaults to the current approved Azure CLI subscription;
the resource group defaults to `rg-oktapoc`. Confirm the selected subscription
before running deployment. `infra\main.bicep` defines the foundation and
`infra\web.bicep` defines the web deployment. Generated deployment state and
build artifacts stay local in ignored `.azure\` and `.artifacts\`; do not commit
state, credentials, or packaged dependencies.

`IdentityProbe` temporarily creates a Container Apps job using the BFF managed
identity. It obtains a real Entra access token and checks the Function:
authorized workload **200**, no token **401**, invalid token **401**, and
wrong-audience token **401**, plus exact workload object ID/client ID/tenant ID
and `Function.Invoke` caller claims in the successful response.
A successful probe deletes its temporary job;
a failed probe retains the named job for investigation. Avoid printing or
copying tokens during troubleshooting.

Default production access is only the BFF managed identity with the assigned
`Function.Invoke` application role and both EasyAuth identity restrictions.
There is no manual EasyAuth administrator login redirect and no delegated
end-user authentication to the Function.

Container Apps and Flex Consumption default to scale-to-zero. Windows
Consumption Y1 was unavailable because its subscription quota was zero;
the Function uses Linux Flex Consumption instead. A rough low-usage monthly
estimate is **US$5–15**, mainly registry, storage, and logging. This is not a
quote or cap and excludes high usage; region, retention, traffic, and compute
activity can materially change the bill.

# Okta authentication and authorization for Azure Functions

This flow lets an Okta-authenticated user call an Azure Function API.
The Next.js application handles sign-in and forwards the user's access token.
**Function App Easy Auth authenticates the token**, and **Function code
checks the caller's API permission** before processing the request.

This is the deployed Okta-backed option. It is separate from the
Entra/managed-identity architecture described in the other guide.

## Architecture

![Okta user sign-in, Next.js access-token relay, Easy Auth authentication guard and Function authorization](diagrams/okta-easy-auth-api.svg)

One Azure Container App hosts the Next.js frontend and API routes. The React
UI executes in the browser. The server-side route relays the request to a
fixed HTTPS Function endpoint, keeping the browser API call on the same origin.

The Easy Auth guard is part of the Function App platform. It runs before
the Function handler, which receives the platform-authenticated principal.

## End-to-end request flow

### 1. The user signs in with Okta

The frontend starts Authorization Code + PKCE against the dedicated Okta
custom authorization server. The browser sign-in flow retains a verifier
and sends its `S256` challenge with the authorization request.

After sign-in, Okta returns an authorization code to `/login/callback`.
The browser exchanges that code with the original verifier, checks the login
transaction's state and nonce, and establishes the session.

The frontend requests `openid profile email pocbackendapi`. The authorization
server issues an access token with the API audience and permitted scope.
Access tokens in this setup have a **15-minute lifetime**.

### 2. Next.js forwards the API request

The browser calls the application's own route:

```http
GET /api/okta-function/profile
Authorization: Bearer <OKTA_ACCESS_TOKEN>
```

Next.js forwards the Authorization header unchanged to:

```http
GET https://<FUNCTION_HOST>/api/okta-profile
Authorization: Bearer <OKTA_ACCESS_TOKEN>
```

This route delegates token authentication to the Function App. It uses a
fixed destination, rejects redirects and returns the Function's authentication
or authorization failure rather than substituting another credential.

### 3. Easy Auth authenticates the access token

Easy Auth uses the custom OIDC provider named **`okta`**, configured with the
authorization server's discovery document. Its authentication layer validates
the signed token against the configured issuer, audience and lifetime.
Invalid or missing credentials are rejected before the Function handler runs.

This follows the signature and claim-validation principles in
[Okta's access-token validation guide](https://developer.okta.com/docs/guides/validate-access-tokens/main/).
For this implementation, the platform owns JWT authentication; Function code
consumes the principal that the platform supplies.

**Azure's custom OIDC audience constraint matters:** the access token's
`aud` must match the provider's configured **Client ID**. Microsoft documents
that this provider does not expose a separate allowed-audiences setting.
See [Configure an OpenID Connect provider](https://learn.microsoft.com/en-us/azure/app-service/configure-authentication-provider-openid-connect).

The frontend's SPA client ID is a different value. It identifies the app
requesting the token; it is checked as the access token's `cid`.

### 4. Function code authorizes the caller

After authentication, Easy Auth supplies the encoded principal in
`X-MS-CLIENT-PRINCIPAL`. The Function checks:

| Claim or setting | Required value |
| --- | --- |
| Provider (`auth_typ`) | `okta` |
| Issuer (`iss`) | The configured custom authorization-server issuer |
| Audience (`aud`) | The configured Function API audience |
| Frontend client (`cid`) | The dedicated SPA client ID |
| Subject (`sub`, including the platform-mapped form) | A nonempty authenticated subject |
| API scope (`scp` / mapped scope claims) | `pocbackendapi` |

An authenticated token without the permitted client or required scope is
rejected with **403**. Configuring scopes for provider login does not enforce
API permissions by itself; the Function's scope check performs that authorization.

The user identity comes from the platform-authenticated token principal.
The current endpoint uses it for this request; it does not create or query a
local user account. Before using it as a persistent account key, define the
mapping explicitly: an Okta access-token subject can be customized.

The principal header is trusted because Easy Auth is enforced and the
platform supplies it, not because the header can be decoded. See
[Access user claims in app code](https://learn.microsoft.com/en-us/azure/app-service/configure-authentication-user-identities#access-user-claims-in-app-code).

### 5. The response returns to the frontend

The Function returns its response to Next.js. Next.js checks the response
shape and returns it to the browser. Function 401/403 statuses are preserved
with a generic `function_auth_rejected` error; transport or malformed-response
failures produce 502.

## Request sequence

![Okta sign-in and PKCE, unchanged Next.js token relay, Easy Auth authentication and Function authorization sequence](diagrams/okta-easy-auth-sequence.svg)

[Editable sequence diagram (.drawio)](diagrams/okta-easy-auth-sequence.drawio)

### Text-based sequence

```mermaid
sequenceDiagram
    participant Browser as Browser / Next.js UI
    participant Okta as Okta authorization server
    participant Next as Next.js API route
    participant Guard as Function App Easy Auth
    participant Function as Function handler

    Browser->>Okta: Authorization request with PKCE challenge
    Note over Okta: User completes sign-in
    Okta-->>Browser: Authorization code + state
    Browser->>Okta: Exchange code with original verifier
    Okta-->>Browser: Tokens
    Note over Browser: Complete state / nonce checks and establish session
    Browser->>Next: API request with Okta access-token bearer
    Next->>Guard: Forward the bearer unchanged to the fixed Function URL
    Note over Guard: Authenticate signature, issuer, audience and lifetime
    Guard->>Function: Request with platform-authenticated principal
    Note over Function: Check provider, issuer, audience, SPA cid and API scope
    Function-->>Next: Response
    Next-->>Browser: Response
```

## Verified configuration

| Setting | Deployed value |
| --- | --- |
| Frontend SPA client ID | `0oa1aa1zpww5fJAGa698` |
| Backend OIDC client ID / API audience | `0oa1aa1zra9nSeFD8698` |
| Custom authorization-server ID | `aus1aa233o3CLJNj9698` |
| Issuer | `https://integrator-7063632.okta.com/oauth2/aus1aa233o3CLJNj9698` |
| Provider name | `okta` |
| API scope | `pocbackendapi` |
| Frontend origin | `https://oktapoc-bns64yhr-web.whiteground-692bbe55.eastus2.azurecontainerapps.io` |
| Function origin | `https://oktapoc-bns64yhr-okta-api.azurewebsites.net` |
| Frontend callback | Frontend origin + `/login/callback` |
| Backend OIDC registration callback | Function origin + `/.auth/login/okta/callback` |

User-completed sign-in and the API call succeeded. Azure telemetry recorded
`oktaProfile` **HTTP 200** at `2026-11-25T07:08:15Z`. Live tests also confirmed
401 for missing/invalid credentials. Client and scope rejection is covered by
focused Function tests; those tests are distinct from a live user call.

The frontend is a public client with no secret. This flow does not request
refresh tokens: renewal depends on the browser's available sign-in session,
otherwise another sign-in is required. Backend-hosted interactive login is
separate from the bearer-token API flow configured here.

## References and diagram source

- [Authorization servers — Okta](https://developer.okta.com/docs/concepts/auth-servers/) — custom servers protect your APIs; org-server tokens are for Okta APIs.
- [Validate Access Tokens — Okta](https://developer.okta.com/docs/guides/validate-access-tokens/main/)
- [Configure custom OIDC authentication — Microsoft](https://learn.microsoft.com/en-us/azure/app-service/configure-authentication-provider-openid-connect)
- [Editable architecture diagram (.drawio)](diagrams/okta-easy-auth-api.drawio)
- [Editable sequence diagram (.drawio)](diagrams/okta-easy-auth-sequence.drawio)

## Configuration steps

Use the following order when setting this up for another application. Replace
the deployed IDs above with that application's own values.

### 1. Create the backend OIDC registration in Okta

1. Open **Applications → Create App Integration**.
2. Select **OIDC → Web Application** and give it a backend-specific name.
3. Register `https://<FUNCTION_HOST>/.auth/login/okta/callback`.
4. Record the backend client ID. Use it as the custom authorization server's
   API audience and Easy Auth's provider client ID.

This registration supplies the audience/client value needed by custom OIDC
Easy Auth. Its generated secret is not used in the current bearer-only
invocation flow. If Function-hosted interactive login is implemented later,
configure its confidential-client secret securely on the backend.

### 2. Create the frontend SPA registration

1. Create an **OIDC → Single-Page Application** with public-client authentication.
2. Enable **Authorization Code + PKCE**.
3. Register `https://<FRONTEND_HOST>/login/callback` for sign-in and the
   frontend origin for sign-out. Use exact URLs without wildcards.
4. Allow the intended organization users. The current setup uses immediate
   access through Federation Broker Mode, with user access governed by the
   application's sign-on policy. Explicit user/group assignments can be used
   instead when required by the organization.
5. Record the SPA client ID separately from the backend ID.

### 3. Create the custom authorization server, scope and access policy

1. In **Security → API → Authorization Servers**, create a dedicated server.
2. Set its **Audience** to the backend OIDC client ID from step 1.
3. Add the API scope **`pocbackendapi`**.
4. Create an access policy assigned **only to the frontend SPA client**.
5. Add a rule permitting **Authorization Code**, the intended app users and
   `openid profile email pocbackendapi`. Set access-token lifetime to **15 minutes**.
6. Record the issuer and confirm that its
   `/.well-known/openid-configuration` is reachable.

An Okta custom authorization server requires the appropriate API Access
Management entitlement in production.

### 4. Configure the frontend's trusted origin

Under **Security → API → Trusted Origins**, add the frontend's exact HTTPS
origin with the CORS and Redirect permissions needed by sign-in and logout.
The origin contains no callback path.

### 5. Configure Function App Easy Auth

1. Open the Function App's **Authentication** settings.
2. Add a custom **OpenID Connect** provider named exactly **`okta`**.
3. Select discovery-document metadata and use
   `<OKTA_ISSUER>/.well-known/openid-configuration`.
4. Set **Client ID** to the backend OIDC client ID/API audience, not the SPA ID.
5. Require authentication and HTTPS; return **HTTP 401** for unauthenticated API requests.
6. Set provider login scopes to `openid profile email pocbackendapi`.
   In this Okta-only Function, the Entra provider is disabled.

The provider name must agree with Function authorization's `auth_typ` check.
Renaming it without coordinating the code changes can cause 403 responses.

### 6. Set the Function's authorization policy

Configure these Function application settings:

```text
EASYAUTH_ENFORCED=true
OKTA_ISSUER=<CUSTOM_AUTHORIZATION_SERVER_ISSUER>
OKTA_AUDIENCE=<BACKEND_OIDC_CLIENT_ID>
EXPECTED_OKTA_CLIENT_ID=<FRONTEND_SPA_CLIENT_ID>
```

The HTTP trigger uses `authLevel=anonymous` because platform Easy Auth handles
authentication; this is not a bypass of platform authentication. The handler
must check the trusted principal and API scope before executing the operation.
The enforcement flag alone is not an authentication boundary.

### 7. Configure the Next.js frontend

Set the dedicated Okta-backed settings, leaving the other flow's settings intact:

```text
OKTA_FUNCTION_ISSUER=<CUSTOM_AUTHORIZATION_SERVER_ISSUER>
OKTA_FUNCTION_CLIENT_ID=<FRONTEND_SPA_CLIENT_ID>
OKTA_FUNCTION_AUDIENCE=<BACKEND_OIDC_CLIENT_ID>
OKTA_FUNCTION_API_URL=https://<FUNCTION_HOST>/api/okta-profile
```

Configure the browser sign-in to request `openid profile email pocbackendapi`
with PKCE and the registered callback URL. The Next.js route forwards the
Authorization header to the fixed Function destination.

### 8. Deploy and verify the complete flow

1. Deploy Function code and Easy Auth settings, then the frontend.
2. Confirm that the issuer and API audience match across Okta, Easy Auth,
   Function settings and frontend configuration.
3. Confirm that `EXPECTED_OKTA_CLIENT_ID` matches the **SPA client ID**.
4. Verify 401 for missing/invalid credentials and 403 for an authenticated
   caller lacking the permitted client or required API scope.
5. Sign in with an intended user and make an API call. Confirm a **200**
   response and the corresponding successful Azure request telemetry.
6. Confirm the existing application flows still work and keep the configured
   minimum Container App replica count at **one**.

A successful browser sign-in alone does not verify API token acceptance.
The API call and backend authorization checks must succeed as well.

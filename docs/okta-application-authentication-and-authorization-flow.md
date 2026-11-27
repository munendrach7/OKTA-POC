# Application Authentication and Authorization flow

Okta authenticates the user. The Next.js server validates the user's access
token and establishes their identity. It calls the Azure Function using managed
identity and passes the user context in server-generated `X-User-*` headers.
The Function authorizes the application before accepting that context.

This is the intended header-based architecture. Application code and the live
deployment have not been changed by this documentation update; the existing
code still forwards an ID token for Function-side validation.

## Architecture

![One Next.js container app establishes user identity and sends trusted identity headers to an Entra-protected Function](diagrams/entra-backed-api.svg)

One Azure Container App hosts the Next.js framework, UI pages and server-side
API routes. The browser runs the interactive React UI. All backend requests
pass through Next.js; the Function is a separate backend service.

## End-to-end request flow

![Okta sign-in, Next.js access-token validation, managed identity and trusted user headers](diagrams/entra-backed-api-sequence.svg)

### 1. The user signs in with Okta

The user completes Authorization Code + PKCE sign-in. The frontend checks
the login transaction's state and nonce and manages token renewal.
The access token authorizes calls to the Next.js API. The ID token supports
client login.

### 2. Next.js validates the access token and establishes the user

The browser sends its access token to Next.js:

```http
GET /api/profile
Authorization: Bearer <OKTA_ACCESS_TOKEN>
```

Next.js follows
[Okta's access-token validation guidance](https://developer.okta.com/docs/guides/validate-access-tokens/main/):

1. Retrieve trusted issuer metadata and cached JWKS; select the public key
   using `kid` and verify the **RS256 signature**.
2. Check the configured issuer (`iss`), API audience (`aud`) and frontend
   client (`cid`).
3. Check issued-at (`iat`), expiry (`exp`) and the required API permission.
4. Require the signed Okta user ID (`uid`) and use it with the trusted issuer
   to establish the request's user identity.

The `uid` is used rather than a potentially customizable access-token `sub`.
Next.js constructs user-context headers from these verified values and
discards any identity headers supplied by the browser.

### 3. Next.js calls the Function using managed identity

Next.js uses its user-assigned managed identity to obtain an Entra token for:

```text
api://<FUNCTION_API_CLIENT_ID>/.default
```

It sends the request to the fixed HTTPS Function endpoint. The header names
below define the proposed application contract:

```http
Authorization: Bearer <ENTRA_ACCESS_TOKEN>
X-User-Id: <UID_FROM_VALIDATED_OKTA_ACCESS_TOKEN>
X-User-Issuer: <TRUSTED_OKTA_ISSUER>
```

The bearer token authenticates Next.js as the calling application. The
`X-User-*` headers carry the user identity that Next.js has already established.

### 4. Easy Auth authenticates the application

Easy Auth validates the Entra token's signature, tenant issuer, Function
audience and lifetime before the Function handler runs. Caller restrictions
limit access to the expected Next.js application and principal.
This authentication guard is part of the Function App platform and sits
on the request path before application code receives the request.

Function code authorizes the platform-provided principal using the expected
client/object IDs and **`Function.Invoke`** application role. This role is
assigned to the managed identity, not the end user.

### 5. The Function accepts trusted user context

Only after application authorization succeeds does the Function read
`X-User-Id` and `X-User-Issuer`. It validates their presence, format and permitted
issuer, then resolves the user using that issuer/user-ID pair or a mapped
internal user ID.

This is a **trusted-server model**: the Function relies on Next.js for user
authentication. The headers are application assertions, not independently
signed user credentials. Easy Auth proves the calling application's identity;
it does not prove the user named in a custom header.

If email is later needed, Next.js must obtain it from verified claims,
authenticated user-information retrieval or an internal account mapping.
Email is a profile attribute, not a stable identity key. It must not be
copied from browser input.

### 6. Return the response

The Function processes the request and returns its response through Next.js
to the browser. Business permissions for specific records or operations are
enforced separately from authentication.

## Trust requirements

- Use HTTPS and mandatory Easy Auth without bypass routes.
- Restrict Function access to the expected application/principal and require
  `Function.Invoke`.
- Have Next.js construct identity headers from verified user information,
  overwriting or discarding incoming browser identity headers.
- Reject missing or malformed user context; do not fall back to an anonymous
  user.
- Treat compromise of the authorized Next.js server as compromise of its
  user assertions. Managed identity does not make those assertions independently
  verifiable.

Public signing keys are cached, but access-token validation runs for each
request. Local verification does not provide immediate revocation checks.
If the Function must independently authenticate the user, it should instead
validate a user access token intended for that API.

## References and diagram sources

- [Validate Access Tokens | Okta Developer](https://developer.okta.com/docs/guides/validate-access-tokens/main/)
- [Validate ID tokens | Okta Developer](https://developer.okta.com/docs/guides/validate-id-tokens/main/) — client sign-in context, not Function validation in this design.
- [Architecture diagram (.drawio)](diagrams/entra-backed-api.drawio)
- [Request sequence (.drawio)](diagrams/entra-backed-api-sequence.drawio)

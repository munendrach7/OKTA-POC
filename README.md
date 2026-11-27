# Next.js app to an Entra-protected API

This project demonstrates a request path that separates **the signed-in user**
from **the application calling the backend**.

Okta signs the user in. The Next.js server validates the Okta access token
and establishes the user's identity from verified claims. It calls the Azure
Function using an Entra managed-identity token and server-generated
`X-User-Id` and `X-User-Issuer` headers. After authorizing Next.js, the Function
uses those trusted headers to resolve the user.

This documents the intended header-based flow. The existing application code
still forwards an ID token to the Function; implementing and deploying the
header-based flow is a separate change.

**One Next.js application in one Azure Container App:** the Next.js framework
hosts both **UI pages/assets** and **server-side API routes** in that same
container app. The interactive React UI runs in the user's browser after
the pages are loaded. These are not separate UI and API deployments.

The pattern is generic: each of the three applications can use the same
pipeline with its own issuer, client, audience and managed-identity settings.
The diagrams describe one application's request, not a shared deployment
or a cross-application token exchange.

## HttpOnly refresh-cookie experiment

On `feature/httponly-refresh-cookie`, the **Entra-backed login only** uses
Next.js to mediate Authorization Code + PKCE and token refresh. Access and ID
tokens exist only in browser memory; the refresh token is held in an encrypted,
host-only `Secure; HttpOnly; SameSite=Lax` session cookie. Reloading restores
memory tokens through the server refresh endpoint. APIs still require bearer
headers; the managed-identity Function path is unchanged.

Auth POSTs require the configured Origin, same-origin fetch metadata when
present, and a CSRF header bound to an encrypted HttpOnly cookie. Login checks
state, PKCE, nonce and ID-token signatures. A per-response nonce-based CSP,
no-referrer policy, no-store responses and frame restrictions reduce injection
and leakage risks. These controls are not an XSS-proof guarantee: injected
same-origin JavaScript could still request access tokens or act as the user.

The separate Okta Function login retains its existing SDK-managed,
JavaScript-readable cookie storage and no refresh-token grant. Its issuer is
the only external browser connection/frame origin permitted by CSP.

See [deployment notes](docs/deployment-notes.md#httponly-refresh-cookie-branch)
for configuration, expiry, logout and verification limits.

## Architecture

![Next.js architecture: browser React UI, Next.js server API routes, managed identity and Entra-protected Function](docs/diagrams/entra-backed-api.svg)

[Open the editable draw.io diagram](docs/diagrams/entra-backed-api.drawio).
The diagram embeds the official Azure and Microsoft Entra icons and the
Okta logo; its SVG preview does not depend on external image URLs.
The shared Azure Container Apps icon applies to the whole hosting boundary,
which contains the **Next.js framework**, **UI hosting** and **API routes**.
The user's browser is drawn outside that boundary.

## Follow one request

![Authentication sequence from the Next.js browser UI through Next.js server API routes to the Function](docs/diagrams/entra-backed-api-sequence.svg)

[Edit the sequence in draw.io](docs/diagrams/entra-backed-api-sequence.drawio).
The main path is sign-in, server-side token validation, managed-identity
access to the Function, and user resolution from trusted server-generated
headers.

## What each token proves

| Token | Validated by | What it is for |
| --- | --- | --- |
| Okta access token | Next.js server | Permission to call the frontend's server-side API. Its audience is the API, and it must include the configured API scope. |
| Okta ID token | Frontend sign-in flow | Client login information. |
| Entra access token | Function App Easy Auth | The Azure application's identity and permission to call the Function API. It represents the managed identity, not the user. |

**Resolving the user:** the Function first authorizes the calling application.
It then reads the user ID and issuer asserted by Next.js in `X-User-*` headers.
Next.js derives them from the verified access token's `uid` and trusted issuer,
not from browser-supplied identity headers. Email is not used as a stable user
key. After processing, the Function returns a response through Next.js to the UI.

**Validating the tokens:** Next.js verifies the access-token signature using
cached Okta public keys, then checks issuer, API audience, lifetime, SPA client,
the configured API scope and the signed user ID. It constructs the identity
headers after validation. Easy Auth authenticates the application-to-Function
call; the Function trusts user context only from the authorized application.

**Trust boundary:** HTTPS, mandatory Easy Auth, expected application/principal
restrictions and `Function.Invoke` protect the call. Next.js overwrites incoming
identity headers, and the Function rejects missing or malformed user context.
The headers themselves are not signed user credentials; this model trusts
Next.js to establish the user correctly.

## Read the details

- [Shareable Terraform sample: Entra Easy Auth, managed-identity permission, and DevOps setup steps](infra/terraform-easy-auth/README.md)
- [Deployed Okta Easy Auth flow and configuration steps](docs/okta-easy-auth-authentication.md)
- [Okta Application Authentication and Authorization flow](docs/okta-application-authentication-and-authorization-flow.md)
- [Request sequence](docs/entra-backed-api-sequence.md)
- [Editable draw.io sequence](docs/diagrams/entra-backed-api-sequence.drawio)
- [Editable draw.io diagram](docs/diagrams/entra-backed-api.drawio)
- [Icon sources and usage notes](docs/diagrams/assets/README.md)

## Token validation references

- [Validate Access Tokens | Okta Developer](https://developer.okta.com/docs/guides/validate-access-tokens/main/)
- [Validate ID tokens | Okta Developer](https://developer.okta.com/docs/guides/validate-id-tokens/main/)

Nonce matching belongs to the original browser sign-in transaction.

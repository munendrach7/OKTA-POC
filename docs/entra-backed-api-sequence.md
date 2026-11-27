# Application request sequence

![Next.js validates user access and sends trusted user headers to the Function](diagrams/entra-backed-api-sequence.svg)

[Editable sequence diagram](diagrams/entra-backed-api-sequence.drawio)

This describes the intended header-based flow, not a deployed code change.

1. **Sign in:** the user authenticates with Okta through Authorization Code
   + PKCE.
2. **Establish user identity:** Next.js validates the access-token signature,
   issuer, API audience, client, lifetime and required API permission. It
   derives the user ID from signed `uid` and the trusted issuer.
3. **Call the Function:** Next.js obtains an Entra managed-identity token and
   sends its own `X-User-Id` and `X-User-Issuer` headers to the Function.
4. **Authorize and resolve:** Easy Auth authenticates the application;
   Function code checks the expected caller and `Function.Invoke` before
   accepting user context from the trusted Next.js server.
5. **Respond:** the Function returns its response through Next.js to the UI.

UI hosting and API routes are part of one Next.js deployment on Azure
Container Apps. Browser code executes separately on the user's device.

The Function trusts Next.js to establish
the user and rejects missing or malformed user headers. Browser-supplied
identity headers are overwritten or discarded by Next.js.

For the validation steps and trust requirements, see the
[architecture guide](okta-application-authentication-and-authorization-flow.md)
and [Okta's access-token validation guidance](https://developer.okta.com/docs/guides/validate-access-tokens/main/).

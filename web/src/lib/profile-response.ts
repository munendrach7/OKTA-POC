export interface CallerClaims {
  identityType: "managedIdentity";
  objectId: string;
  clientId: string;
  tenantId: string | null;
  roles: string[];
}

export interface ProfileResponse {
  service: string;
  message: string;
  caller: CallerClaims;
  user: UserContext;
  idTokenClaims: IdTokenClaims;
}

export interface IdTokenClaims {
  iss: string;
  aud: string | string[];
  sub: string;
  iat: number;
  exp: number;
  email: string;
}

export interface UserContext {
  email: string;
}

export interface OktaFunctionProfile {
  service: string;
  message: string;
  caller: {
    identityType: "okta";
    subject: string;
    issuer: string;
    audience: string;
    clientId: string;
    scopes: string[];
  };
}

export function parseOktaFunctionProfile(body: unknown): OktaFunctionProfile {
  if (typeof body !== "object" || body === null ||
      !("service" in body) || typeof body.service !== "string" ||
      !("message" in body) || typeof body.message !== "string" ||
      !("caller" in body) || typeof body.caller !== "object" || body.caller === null) {
    throw new Error("Invalid Okta Function response");
  }
  const caller = body.caller;
  if (!("identityType" in caller) || caller.identityType !== "okta" ||
      !("subject" in caller) || typeof caller.subject !== "string" || !caller.subject ||
      !("issuer" in caller) || typeof caller.issuer !== "string" || !caller.issuer ||
      !("audience" in caller) || typeof caller.audience !== "string" || !caller.audience ||
      !("clientId" in caller) || typeof caller.clientId !== "string" || !caller.clientId ||
      !("scopes" in caller) || !Array.isArray(caller.scopes) ||
      !caller.scopes.every((scope: unknown) => typeof scope === "string")) {
    throw new Error("Invalid Okta Function caller claims");
  }
  return {
    service: body.service,
    message: body.message,
    caller: {
      identityType: caller.identityType, subject: caller.subject, issuer: caller.issuer,
      audience: caller.audience, clientId: caller.clientId, scopes: caller.scopes,
    },
  };
}

export function isUserEmail(value: unknown): value is string {
  return typeof value === "string" && value.length <= 254 && /^[\x21-\x7E]+$/.test(value) &&
    /^[^@]+@[^@]+\.[^@]+$/.test(value);
}

export function parseProfileResponse(body: unknown): ProfileResponse {
  if (typeof body !== "object" || body === null || !("service" in body) ||
      typeof body.service !== "string" || !("message" in body) ||
      typeof body.message !== "string" || !("caller" in body)) {
    throw new Error("Invalid Function response");
  }
  const caller = body.caller;
  if (!("user" in body) || typeof body.user !== "object" || body.user === null ||
      !("email" in body.user) || !isUserEmail(body.user.email)) {
    throw new Error("Invalid Function user context");
  }
  if (typeof caller !== "object" || caller === null ||
      !("identityType" in caller) || caller.identityType !== "managedIdentity" ||
      !("objectId" in caller) || typeof caller.objectId !== "string" || !caller.objectId ||
      !("clientId" in caller) || typeof caller.clientId !== "string" || !caller.clientId ||
      !("tenantId" in caller) || (caller.tenantId !== null && typeof caller.tenantId !== "string") ||
      !("roles" in caller) || !Array.isArray(caller.roles) ||
      !caller.roles.every((role: unknown) => typeof role === "string")) {
    throw new Error("Invalid Function caller claims");
  }
  if (!("idTokenClaims" in body) || typeof body.idTokenClaims !== "object" || body.idTokenClaims === null) {
    throw new Error("Missing Function-verified ID token claims");
  }
  const id = body.idTokenClaims;
  if (!("iss" in id) || typeof id.iss !== "string" || !id.iss ||
      !("aud" in id) || !(typeof id.aud === "string" && id.aud ||
        Array.isArray(id.aud) && id.aud.length > 0 && id.aud.every((value: unknown) => typeof value === "string" && !!value)) ||
      !("sub" in id) || typeof id.sub !== "string" || !id.sub ||
      !("iat" in id) || typeof id.iat !== "number" || !Number.isInteger(id.iat) ||
      !("exp" in id) || typeof id.exp !== "number" || !Number.isInteger(id.exp) || id.iat < 0 || id.iat >= id.exp ||
      !("email" in id) || !isUserEmail(id.email) || id.email !== body.user.email) {
    throw new Error("Invalid Function-verified ID token claims");
  }
  return {
    service: body.service,
    message: body.message,
    user: { email: body.user.email },
    idTokenClaims: { iss: id.iss, aud: id.aud, sub: id.sub, iat: id.iat, exp: id.exp, email: id.email },
    caller: {
      identityType: caller.identityType,
      objectId: caller.objectId,
      clientId: caller.clientId,
      tenantId: caller.tenantId,
      roles: caller.roles,
    },
  };
}

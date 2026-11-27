export interface CallerPolicy {
  objectId?: string;
  clientId?: string;
  easyAuthEnforced: boolean;
  requiredRole?: string;
}

interface Claim {
  typ: string;
  val: string;
}

export interface WorkloadCaller {
  identityType: "managedIdentity";
  objectId: string;
  clientId: string;
  tenantId: string | null;
  roles: string[];
}

export interface BffUser {
  email: string;
}

export function getBffUser(email: string | null): BffUser | null {
  if (!email || email.length > 254 || !/^[\x21-\x7E]+$/.test(email) ||
      !/^[^@]+@[^@]+\.[^@]+$/.test(email)) return null;
  return { email };
}

function isClaim(value: unknown): value is Claim {
  return typeof value === "object" && value !== null &&
    "typ" in value && typeof value.typ === "string" &&
    "val" in value && typeof value.val === "string";
}

function principalClaims(encoded: string | null, provider: string): Claim[] | null {
  if (!encoded || encoded.length > 32_768 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return null;
  try {
    const principal: unknown = JSON.parse(Buffer.from(encoded, "base64").toString("utf8"));
    if (typeof principal !== "object" || principal === null ||
        !("auth_typ" in principal) || principal.auth_typ !== provider ||
        !("claims" in principal) || !Array.isArray(principal.claims)) return null;
    const raw: unknown[] = principal.claims;
    return raw.every(isClaim) ? raw : null;
  } catch {
    return null;
  }
}

export function getAuthorizedCaller(encoded: string | null, policy: CallerPolicy): WorkloadCaller | null {
  // This header is authoritative only behind platform-enforced EasyAuth.
  if (!policy.easyAuthEnforced || (!policy.objectId && !policy.clientId)) return null;
  const claims = principalClaims(encoded, "aad");
  if (!claims) return null;
  const matches = (types: string[], expected: string) =>
    claims.some((claim) => types.includes(claim.typ) && claim.val.toLowerCase() === expected.toLowerCase());
  const authorized = (!policy.requiredRole || claims.some((claim) =>
    ["roles", "role", "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"].includes(claim.typ) &&
    claim.val === policy.requiredRole)) &&
    (!policy.objectId || matches(["oid", "http://schemas.microsoft.com/identity/claims/objectidentifier"], policy.objectId)) &&
    (!policy.clientId || matches(["appid", "azp", "http://schemas.microsoft.com/identity/claims/applicationid"], policy.clientId));
  if (!authorized) return null;
  const value = (types: string[]) => claims.find((claim) => types.includes(claim.typ))?.val;
  const objectId = value(["oid", "http://schemas.microsoft.com/identity/claims/objectidentifier"]);
  const clientId = value(["appid", "azp", "http://schemas.microsoft.com/identity/claims/applicationid"]);
  if (!objectId || !clientId) return null;
  return {
    identityType: "managedIdentity",
    objectId,
    clientId,
    tenantId: value(["tid", "http://schemas.microsoft.com/identity/claims/tenantid"]) ?? null,
    roles: [...new Set(claims.filter((claim) =>
      ["roles", "role", "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"].includes(claim.typ))
      .map((claim) => claim.val))],
  };
}

export interface OktaCallerPolicy {
  easyAuthEnforced: boolean;
  issuer?: string;
  audience?: string;
  clientId?: string;
}

export function getAuthorizedOktaCaller(encoded: string | null, policy: OktaCallerPolicy) {
  if (!policy.easyAuthEnforced || !policy.issuer || !policy.audience || !policy.clientId) return null;
  const claims = principalClaims(encoded, "okta");
  if (!claims) return null;
  const singleValue = (types: string[]) => {
    const values = [...new Set(claims.filter((claim) => types.includes(claim.typ)).map((claim) => claim.val))];
    return values.length === 1 ? values[0] : undefined;
  };
  const issuer = singleValue(["iss"]);
  const audience = singleValue(["aud"]);
  const clientId = singleValue(["cid"]);
  const subject = singleValue(["sub", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"]);
  if (!subject || issuer !== policy.issuer || audience !== policy.audience || clientId !== policy.clientId) return null;
  const scopes = new Set<string>();
  for (const claim of claims.filter((claim) =>
    ["scp", "scope", "http://schemas.microsoft.com/identity/claims/scope"].includes(claim.typ))) {
    let values: unknown;
    try {
      values = claim.val.startsWith("[") ? JSON.parse(claim.val) : claim.val.split(/\s+/).filter(Boolean);
    } catch {
      return null;
    }
    if (!Array.isArray(values) || !values.every((scope: unknown) => typeof scope === "string" && scope.length > 0)) return null;
    for (const scope of values) scopes.add(scope);
  }
  if (!scopes.has("pocbackendapi")) return null;
  return {
    identityType: "okta" as const, subject, issuer, audience, clientId, scopes: [...scopes],
  };
}

export function authorizeCaller(encoded: string | null, policy: CallerPolicy): boolean {
  return getAuthorizedCaller(encoded, policy) !== null;
}

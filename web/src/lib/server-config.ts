export function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing configuration: ${name}`);
  return value;
}

export function publicConfig() {
  return { issuer: configuredIssuer("OKTA_ISSUER"), clientId: required("OKTA_CLIENT_ID") };
}

function configuredIssuer(name: string) {
  const issuer = required(name).replace(/\/$/, "");
  const parsed = new URL(issuer);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("Invalid Okta issuer configuration");
  }
  return issuer;
}

export function oktaFunctionConfig() {
  return {
    issuer: configuredIssuer("OKTA_FUNCTION_ISSUER"),
    clientId: required("OKTA_FUNCTION_CLIENT_ID"),
    audience: required("OKTA_FUNCTION_AUDIENCE"),
  };
}

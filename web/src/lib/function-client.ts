import { AzureCliCredential, ManagedIdentityCredential } from "@azure/identity";
import { createProfileRelay, type FunctionUserContext } from "./relay.ts";
import { required } from "./server-config.ts";

let profileRelay: ReturnType<typeof createProfileRelay> | undefined;

export function callFunctionProfile(user: FunctionUserContext) {
  if (!profileRelay) {
    const mode = process.env.AUTH_CREDENTIAL;
    const credential = mode === "azure-cli" && process.env.NODE_ENV === "development"
      ? new AzureCliCredential()
      : mode === "managed-identity"
        ? new ManagedIdentityCredential({ clientId: required("AZURE_CLIENT_ID") })
        : undefined;
    if (!credential) throw new Error("Credential mode unavailable");
    profileRelay = createProfileRelay({
      url: required("FUNCTION_API_URL"),
      scope: required("FUNCTION_TOKEN_SCOPE"),
    }, credential);
  }
  return profileRelay(user);
}

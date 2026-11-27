# DevOps handoff: Function Easy Auth with Microsoft Entra

Share this folder with DevOps. `main.tf` configures **an existing Function
App** for bearer-only, application-to-application authentication:

`Next.js managed identity -> Entra access token -> Function Easy Auth -> Function.Invoke check`

Okta still signs the user into Next.js. This sample is for the **Entra-backed
API**, not the separate Okta custom-OIDC Function. It does not implement the
planned trusted-user-header flow, change application code, or configure Okta.

## What Terraform manages

1. A single-tenant Function API app registration requesting v2 access tokens.
2. Application ID URI `api://<API_CLIENT_ID>`.
3. Application permission `Function.Invoke` (application role, not delegated scope).
4. The API enterprise application with assignment required.
5. A grant of that permission to the existing Next.js user-assigned identity.
6. Function `authsettingsV2`: authentication mandatory, HTTPS mandatory, 401
   instead of login redirects, tenant-specific issuer, allowed API audiences,
   and restrictions to the exact caller client ID **and** principal object ID.

The app-role assignment is the workload's application-permission grant.
There is no separate user-consent flow for this managed identity. Do not
create an Azure RBAC role assignment for `Function.Invoke`: this is an
**Entra app role**, not an Azure subscription/resource role.

No client secret, interactive login callback, `User.Read`, or delegated
`user_impersonation` scope is needed for this bearer-only flow.

## 1. Prerequisites and permissions

- Terraform >= 1.6 and Azure CLI for the local instructions below.
- An existing Function App and user-assigned managed identity in the same
  public-Azure subscription and Entra tenant. Attach that identity to the
  existing Next.js Container App through its infrastructure pipeline.
- Deploy the Function handler that enforces `Function.Invoke` and the
  expected caller IDs. Easy Auth authenticates/restricts callers; **it does
  not replace the Function code's role check**.
- Configure Function HTTP triggers as `authLevel: "anonymous"` when Easy Auth
  is the authentication boundary; this does not make the endpoint public
  while platform authentication is mandatory.

### Terraform deployment identity (not the runtime managed identity)

| Access layer | Required access |
| --- | --- |
| Azure Resource Manager | Read the caller identity and read/write the Function authentication configuration. Contributor on the relevant resource groups is a straightforward option; scope a custom role more narrowly if required. Identity attachment and app-setting changes through the hosting pipeline require their own write access. |
| Entra via Microsoft Graph, automated service principal | Admin-consented **application** permissions `Application.ReadWrite.OwnedBy`, `Application.Read.All`, and `AppRoleAssignment.ReadWrite.All`. The sample makes the Terraform principal an owner of both the new app registration and enterprise application. |
| Entra via local interactive user | An activated Application Administrator role is a documented option for these provider resources. Tenant policy can impose additional restrictions. |

An Azure Owner/Contributor role alone does **not** grant Entra/Graph rights.
A suitably authorized Entra administrator must bootstrap the pipeline's
Graph permissions and grant admin consent before running Terraform. Do not
give those deployment permissions to the Next.js runtime managed identity;
it only needs the custom API's `Function.Invoke` grant.

For CI, prefer workload identity federation and the providers' documented
OIDC authentication. Configure the Azure service connection/provider
credentials outside the `.tf` files. Protect remote state with access controls
and locking, and retain `.terraform.lock.hcl` in the deployment repository.
This sample uses local state unless your pipeline configures a backend.

## 2. Decide ownership before applying

**Do not run this against the deployed POC without an ownership/migration
plan.** The existing `infra/main.bicep` and `scripts/deploy.ps1 -Stage Foundation`
already manage the Entra app/role and Function authentication.

- For a new environment, first provision the Function/hosting infrastructure,
  then use this sample to create its new API registration and configure auth.
- For an existing environment, import its API registration, identifier URI,
  enterprise application, app-role assignment, and auth configuration into
  this state instead of creating duplicates. Match existing role IDs and
  settings before accepting the plan. Provider documentation below describes
  each import ID; application/client ID and application object ID differ.
- Remove these resources from other deployment owners before transferring
  ownership. Do not let Bicep and Terraform overwrite each other's settings.

This sample owns the **whole Function authentication configuration** and is
intended for an Entra-only API. Review/import any existing settings first;
other providers, excluded paths, and interactive-login settings must be
explicitly preserved in the Terraform body if needed. Do not target the
Okta-protected Function or a production slot with this sample.

It does not manage the Function's app settings, storage, plan, code, or
Container App environment. Integration settings are outputs so the existing
hosting pipeline can merge them without overwriting unrelated values.

## 3. Fill inputs, plan, and apply

Run from this folder in PowerShell:

```powershell
Copy-Item .\terraform.tfvars.example .\terraform.tfvars
# Edit terraform.tfvars with your environment's actual values.
az login --tenant "<TENANT_ID>"
az account set --subscription "<SUBSCRIPTION_ID>"

terraform init
terraform fmt -check
terraform validate

# Existing Function auth must be imported before managing it:
terraform import azapi_resource.easy_auth "/subscriptions/<SUBSCRIPTION_ID>/resourceGroups/<FUNCTION_RG>/providers/Microsoft.Web/sites/<FUNCTION_NAME>/config/authsettingsV2"

terraform plan -out=easy-auth.tfplan
# Review changes and obtain deployment approval before applying.
terraform apply easy-auth.tfplan
terraform output -json
```

For an existing API registration, import the Entra resources **before the
plan as well**. The import above adopts only the Function auth configuration.
Review the plan for unintended deletions, changed audiences, or locked-out
callers. Changing API registrations requires coordinating the Next.js scope
update with the Function auth change; use a maintenance window if needed.
The sample blocks destruction of `authsettingsV2` with `prevent_destroy`;
do not remove that safeguard or use `terraform destroy` as a rollback.

## 4. Wire the existing application deployment

Use `terraform output -json function_app_settings` and merge all returned
keys into the Function's existing app settings through its pipeline:

| Function setting | Value |
| --- | --- |
| `EASYAUTH_ENFORCED` | `true` |
| `EXPECTED_CALLER_CLIENT_ID` | Caller managed identity's client ID |
| `EXPECTED_CALLER_OBJECT_ID` | Caller managed identity's principal/object ID |
| `WEBSITE_AUTH_AAD_ALLOWED_TENANTS` | Your Entra tenant ID |

Keep existing storage/runtime, Application Insights, `OKTA_ISSUER`, and
`OKTA_CLIENT_ID` settings. The current Entra-backed handler still validates
the separate Okta ID-token context after workload authorization.

Use `terraform output -json nextjs_environment_variables` and merge those
values into the Next.js Container App environment:

| Next.js setting | Value |
| --- | --- |
| `AZURE_CLIENT_ID` | Caller managed identity's client ID, not the API client ID |
| `AUTH_CREDENTIAL` | `managed-identity` |
| `FUNCTION_API_URL` | `https://<FUNCTION_NAME>.azurewebsites.net/api/profile` |
| `FUNCTION_TOKEN_SCOPE` | `api://<API_CLIENT_ID>/.default` |

The identity must actually be attached to that Container App. Preserve the
existing Okta settings and redeploy/restart via the hosting pipeline.
The Function does not need its own managed identity to validate incoming
tokens. A managed identity for outgoing Function dependencies is separate.

## 5. Verify before sign-off

- Inspect Function **Authentication**: Entra enabled, expected client/issuer,
  authentication required, 401 on unauthenticated requests, expected audiences,
  and exact caller application/principal restrictions.
- Inspect Entra: API exposes `Function.Invoke`; the caller identity has its
  app-role assignment to the API enterprise application; assignment is required.
- A direct request without credentials must return **401**, not 200 or 302:

  ```powershell
  curl.exe -s -o NUL -w "%{http_code}" "https://<FUNCTION_NAME>.azurewebsites.net/api/profile"
  ```

- From the actual Next.js workload, request the configured `/.default` scope
  using its managed identity. Verify token claims through approved local
  tooling only: tenant, API audience, caller `azp`/`appid`, caller `oid`, and
  `roles` containing `Function.Invoke`. Never log/paste access tokens into
  external JWT inspection sites.
- Complete the current application's Okta sign-in and call the Entra-backed
  API through Next.js; expect **200** with its required user context. A raw
  managed-identity token alone may authenticate successfully but the current
  handler can still reject missing Okta user context.
- A valid token from an unlisted workload must be denied (**403**). Missing
  `Function.Invoke` must not reach successful business processing; assignment
  required can prevent issuance, and Function code must reject a roleless
  principal if one reaches the handler.
- Re-run `terraform plan` after integration and confirm no unexpected drift.

Entra grants and managed-identity token caches can take time to propagate.
Acquire a fresh token after propagation rather than weakening the restrictions.
For rollback, restore the previously approved authentication, role, and caller
scope configuration together through the owning pipeline.

## References

- [Microsoft: Configure Entra authentication and caller restrictions](https://learn.microsoft.com/en-us/azure/app-service/configure-authentication-provider-aad)
- [Microsoft: Assign a managed identity an application role](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-assign-app-role-managed-identity)
- [Terraform: App registration and required permissions](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/application)
- [Terraform: Application identifier URI and import](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/application_identifier_uri)
- [Terraform: Enterprise application and required permissions](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/service_principal)
- [Terraform: App-role assignment, consent, and import](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs/resources/app_role_assignment)
- [Terraform: AzAPI resource and import](https://registry.terraform.io/providers/Azure/azapi/latest/docs/resources/resource)

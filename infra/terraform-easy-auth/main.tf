terraform {
  required_version = ">= 1.6, < 2.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.0"
    }
    azapi = {
      source  = "Azure/azapi"
      version = "~> 2.0"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id                 = var.subscription_id
  tenant_id                       = var.tenant_id
  resource_provider_registrations = "none"
}

provider "azuread" {
  tenant_id = var.tenant_id
}

provider "azapi" {
  subscription_id = var.subscription_id
  tenant_id       = var.tenant_id
}

variable "subscription_id" {
  type        = string
  description = "Azure subscription containing the existing Function and managed identity."
}

variable "tenant_id" {
  type        = string
  description = "Entra tenant shared by the API registration and caller managed identity (public Azure)."
}

variable "function_resource_group_name" {
  type        = string
  description = "Resource group of the existing Entra-protected Function App."
}

variable "function_app_name" {
  type        = string
  description = "Existing Function App name, not the separate Okta-protected Function."
}

variable "caller_identity_resource_group_name" {
  type        = string
  description = "Resource group of the existing user-assigned identity attached to Next.js."
}

variable "caller_identity_name" {
  type        = string
  description = "Existing user-assigned managed identity name."
}

variable "api_display_name" {
  type        = string
  description = "Display name for the Function API's new Entra app registration."
  default     = "nextjs-function-api"
}

locals {
  function_resource_id = "/subscriptions/${var.subscription_id}/resourceGroups/${var.function_resource_group_name}/providers/Microsoft.Web/sites/${var.function_app_name}"
  function_url         = "https://${var.function_app_name}.azurewebsites.net"
  # Keep the permission ID consistent with infra/app-roles.json.
  invoke_role_id = "2a3055cc-7b3d-41fa-8610-a5c22da17571"
}

data "azuread_client_config" "terraform" {}

data "azurerm_user_assigned_identity" "caller" {
  name                = var.caller_identity_name
  resource_group_name = var.caller_identity_resource_group_name
}

resource "azuread_application" "api" {
  display_name            = var.api_display_name
  sign_in_audience        = "AzureADMyOrg"
  owners                  = [data.azuread_client_config.terraform.object_id]
  prevent_duplicate_names = true

  api {
    requested_access_token_version = 2
  }

  app_role {
    allowed_member_types = ["Application"]
    description          = "Invoke the protected Function API from the BFF workload."
    display_name         = "Invoke Function API"
    enabled              = true
    id                   = local.invoke_role_id
    value                = "Function.Invoke"
  }

  # The separate resource sets api://<client-id> after Entra generates the ID.
  lifecycle {
    ignore_changes = [identifier_uris]
  }
}

resource "azuread_application_identifier_uri" "api" {
  application_id = azuread_application.api.id
  identifier_uri = "api://${azuread_application.api.client_id}"
}

resource "azuread_service_principal" "api" {
  client_id                    = azuread_application.api.client_id
  owners                       = [data.azuread_client_config.terraform.object_id]
  app_role_assignment_required = true
}

resource "azuread_app_role_assignment" "invoke" {
  app_role_id         = local.invoke_role_id
  principal_object_id = data.azurerm_user_assigned_identity.caller.principal_id
  resource_object_id  = azuread_service_principal.api.object_id
}

resource "azapi_resource" "easy_auth" {
  type      = "Microsoft.Web/sites/config@2024-04-01"
  name      = "authsettingsV2"
  parent_id = local.function_resource_id

  body = {
    properties = {
      platform = {
        enabled        = true
        runtimeVersion = "~1"
      }
      globalValidation = {
        requireAuthentication       = true
        unauthenticatedClientAction = "Return401"
      }
      httpSettings = {
        requireHttps = true
      }
      login = {
        tokenStore = {
          enabled = false
        }
      }
      identityProviders = {
        azureActiveDirectory = {
          enabled = true
          registration = {
            clientId     = azuread_application.api.client_id
            openIdIssuer = "https://login.microsoftonline.com/${var.tenant_id}/v2.0"
          }
          validation = {
            allowedAudiences = [
              azuread_application.api.client_id,
              azuread_application_identifier_uri.api.identifier_uri,
            ]
            defaultAuthorizationPolicy = {
              allowedApplications = [data.azurerm_user_assigned_identity.caller.client_id]
              allowedPrincipals = {
                identities = [data.azurerm_user_assigned_identity.caller.principal_id]
              }
            }
          }
        }
      }
    }
  }

  depends_on = [azuread_app_role_assignment.invoke]

  lifecycle {
    prevent_destroy = true
  }
}

output "api_client_id" {
  value       = azuread_application.api.client_id
  description = "API application/client ID; not its application object ID."
}

output "api_service_principal_object_id" {
  value       = azuread_service_principal.api.object_id
  description = "API enterprise application's object ID, used as the role-assignment resource."
}

output "function_url" {
  value = local.function_url
}

output "function_app_settings" {
  description = "Merge these into the existing Function settings using its deployment pipeline."
  value = {
    EASYAUTH_ENFORCED                = "true"
    EXPECTED_CALLER_CLIENT_ID        = data.azurerm_user_assigned_identity.caller.client_id
    EXPECTED_CALLER_OBJECT_ID        = data.azurerm_user_assigned_identity.caller.principal_id
    WEBSITE_AUTH_AAD_ALLOWED_TENANTS = var.tenant_id
  }
}

output "nextjs_environment_variables" {
  description = "Merge these into the existing Next.js container environment; preserve Okta settings."
  value = {
    AZURE_CLIENT_ID      = data.azurerm_user_assigned_identity.caller.client_id
    AUTH_CREDENTIAL      = "managed-identity"
    FUNCTION_API_URL     = "${local.function_url}/api/profile"
    FUNCTION_TOKEN_SCOPE = "${azuread_application_identifier_uri.api.identifier_uri}/.default"
  }
}

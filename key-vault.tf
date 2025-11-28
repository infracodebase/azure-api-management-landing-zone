# Azure Key Vault for certificate and secrets management
#
# SECURITY IMPLEMENTATION:
# - Private endpoints for secure access (Azure Key Vault Security Baseline)
# - RBAC-based access control with minimal permissions (ISR04: Secure resource management)
# - Soft delete and purge protection (Azure CSPM Control)
# - Network access restrictions (ISR06: Secure network access management)

# User-assigned managed identity for Key Vault
resource "azurerm_user_assigned_identity" "kv" {
  name                = "${local.kv_name}-identity"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# Azure Key Vault
# SECURITY: Azure Key Vault Security Baseline - Enable firewall and RBAC
# Implements ISR06 network restrictions and ISR04 secure resource management
resource "azurerm_key_vault" "main" {
  name                        = local.kv_name
  location                    = azurerm_resource_group.main.location
  resource_group_name         = azurerm_resource_group.main.name
  enabled_for_disk_encryption = true
  tenant_id                   = data.azurerm_client_config.current.tenant_id
  soft_delete_retention_days  = 7    # Azure CSPM Control: Key Vault soft delete
  purge_protection_enabled    = true # Additional protection against accidental deletion
  sku_name                    = "standard"
  tags                        = local.common_tags

  # Network access restrictions - Azure Key Vault Security Baseline
  public_network_access_enabled = false # Force private endpoint usage only
  enable_rbac_authorization     = true  # Use RBAC instead of access policies

  network_acls {
    bypass         = "AzureServices"
    default_action = "Deny"
    virtual_network_subnet_ids = [
      azurerm_subnet.apim.id,
      azurerm_subnet.function.id,
      azurerm_subnet.appgw.id
    ]
  }

  # Contact information for certificate management
  contact {
    email = var.apim_publisher_email
    name  = var.apim_publisher_name
    phone = "+1234567890"
  }
}

# Private endpoint for Key Vault
resource "azurerm_private_endpoint" "kv" {
  name                = "${local.kv_name}-pe"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  subnet_id           = azurerm_subnet.private_endpoint.id
  tags                = local.common_tags

  private_service_connection {
    name                           = "${local.kv_name}-psc"
    private_connection_resource_id = azurerm_key_vault.main.id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "kv-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.kv.id]
  }
}

# Private DNS zone for Key Vault
resource "azurerm_private_dns_zone" "kv" {
  name                = "privatelink.vaultcore.azure.net"
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# Link private DNS zone to virtual network
resource "azurerm_private_dns_zone_virtual_network_link" "kv" {
  name                  = "kv-dns-link"
  resource_group_name   = azurerm_resource_group.main.name
  private_dns_zone_name = azurerm_private_dns_zone.kv.name
  virtual_network_id    = azurerm_virtual_network.main.id
  registration_enabled  = false
  tags                  = local.common_tags
}

# Role assignment for current user (Key Vault Administrator)
resource "azurerm_role_assignment" "kv_admin_current_user" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Administrator"
  principal_id         = data.azurerm_client_config.current.object_id
}

# Role assignment for API Management managed identity
resource "azurerm_role_assignment" "kv_apim_secrets_user" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.apim.principal_id
}

# Role assignment for API Management managed identity - certificates
resource "azurerm_role_assignment" "kv_apim_cert_user" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Certificate User"
  principal_id         = azurerm_user_assigned_identity.apim.principal_id
}

# Role assignment for Application Gateway managed identity
resource "azurerm_role_assignment" "kv_appgw_secrets_user" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.appgw.principal_id
}

# Role assignment for Application Gateway managed identity - certificates
resource "azurerm_role_assignment" "kv_appgw_cert_user" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Certificate User"
  principal_id         = azurerm_user_assigned_identity.appgw.principal_id
}

# Role assignment for Function App managed identity
resource "azurerm_role_assignment" "kv_function_secrets_user" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.function.principal_id
}

# Sample self-signed certificate for testing (replace with real certificate in production)
resource "azurerm_key_vault_certificate" "ssl_cert" {
  name         = var.ssl_certificate_name
  key_vault_id = azurerm_key_vault.main.id
  tags         = local.common_tags

  certificate_policy {
    issuer_parameters {
      name = "Self"
    }

    key_properties {
      exportable = true
      key_size   = 2048
      key_type   = "RSA"
      reuse_key  = true
    }

    lifetime_action {
      action {
        action_type = "AutoRenew"
      }

      trigger {
        days_before_expiry = 30
      }
    }

    secret_properties {
      content_type = "application/x-pkcs12"
    }

    x509_certificate_properties {
      extended_key_usage = ["1.3.6.1.5.5.7.3.1"]

      key_usage = [
        "cRLSign",
        "dataEncipherment",
        "digitalSignature",
        "keyAgreement",
        "keyCertSign",
        "keyEncipherment",
      ]

      subject_alternative_names {
        dns_names = [
          var.custom_domain != "" ? var.custom_domain : azurerm_public_ip.appgw.fqdn,
          azurerm_public_ip.appgw.fqdn
        ]
      }

      subject            = "CN=${var.custom_domain != "" ? var.custom_domain : azurerm_public_ip.appgw.fqdn}"
      validity_in_months = 12
    }
  }

  depends_on = [
    azurerm_role_assignment.kv_admin_current_user,
    azurerm_private_endpoint.kv
  ]
}

# Key Vault secret for API Management subscription key
# SECURITY: Azure Key Vault Security Baseline - Store credentials securely
# Implements ISR08 preventing information leakage and content type specification
resource "azurerm_key_vault_secret" "apim_subscription_key" {
  name            = "apim-subscription-key"
  value           = "sample-subscription-key-replace-with-real"
  key_vault_id    = azurerm_key_vault.main.id
  content_type    = "text/plain"                  # Required by tfsec AVD-AZU-0015
  expiration_date = timeadd(timestamp(), "8760h") # Required by tfsec AVD-AZU-0017 (1 year)
  tags            = local.common_tags

  depends_on = [
    azurerm_role_assignment.kv_admin_current_user,
    azurerm_private_endpoint.kv
  ]
}

# Diagnostic setting for Key Vault
resource "azurerm_monitor_diagnostic_setting" "kv" {
  name                       = "kv-diagnostics"
  target_resource_id         = azurerm_key_vault.main.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log {
    category = "AuditEvent"
  }

  enabled_log {
    category = "AzurePolicyEvaluationDetails"
  }

  metric {
    category = "AllMetrics"
    enabled  = true
  }
}
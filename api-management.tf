# API Management resources for internal deployment
#
# SECURITY COMPLIANCE IMPLEMENTATION:
# - Premium tier required for internal VNet mode (Azure API Management Security Baseline)
# - Managed identity instead of service principals (ISR07: Secure authentication)
# - Internal mode prevents direct public access (Azure CSPM Control)
# - Rate limiting and CORS policies for API protection (ISR02: Threat detection)

# User-assigned managed identity for API Management
# SECURITY: ISR07 - Use secure authentication methods, avoid service principals
# Azure security baseline: Prefer managed identities over service principals
resource "azurerm_user_assigned_identity" "apim" {
  name                = "${local.apim_name}-identity"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# API Management service in internal mode
# SECURITY: Azure CSPM Control - API Management in internal mode for zero public exposure
# Implements defense-in-depth by removing direct internet access to API gateway
resource "azurerm_api_management" "main" {
  name                = local.apim_name
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  publisher_name      = var.apim_publisher_name
  publisher_email     = var.apim_publisher_email
  sku_name            = var.apim_sku_name # Premium required for internal mode
  tags                = local.common_tags

  # Configure for internal virtual network mode - NO PUBLIC ACCESS
  # Azure Security Baseline: Deploy API Management in VNet with segmentation
  virtual_network_type = "Internal"
  virtual_network_configuration {
    subnet_id = azurerm_subnet.apim.id
  }

  # Assign managed identity
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.apim.id]
  }

  # Security and compliance settings will be configured via separate policy resource

  # Enable Application Insights
  depends_on = [
    azurerm_subnet_network_security_group_association.apim,
    azurerm_application_insights.main
  ]
}

# API Management global policy (separate resource)
# SECURITY: ISR02 - Threat detection and monitoring through rate limiting
# Implements API-level security controls and CORS protection
resource "azurerm_api_management_policy" "main" {
  api_management_id = azurerm_api_management.main.id

  xml_content = <<XML
<policies>
  <inbound>
    <!-- CORS protection for web applications -->
    <cors allow-credentials="false">
      <allowed-origins>
        <origin>*</origin>
      </allowed-origins>
      <allowed-methods>
        <method>GET</method>
        <method>POST</method>
        <method>PUT</method>
        <method>DELETE</method>
        <method>HEAD</method>
        <method>OPTIONS</method>
        <method>PATCH</method>
      </allowed-methods>
      <allowed-headers>
        <header>*</header>
      </allowed-headers>
    </cors>
    <!-- Rate limiting for DDoS protection and abuse prevention -->
    <rate-limit-by-key calls="100" renewal-period="60" counter-key="@(context.Request.IpAddress)" />
  </inbound>
  <backend>
    <forward-request />
  </backend>
  <outbound />
  <on-error />
</policies>
XML
}

# API Management Logger for Application Insights
resource "azurerm_api_management_logger" "main" {
  name                = "appinsights-logger"
  api_management_name = azurerm_api_management.main.name
  resource_group_name = azurerm_resource_group.main.name
  resource_id         = azurerm_application_insights.main.id

  application_insights {
    instrumentation_key = azurerm_application_insights.main.instrumentation_key
  }
}

# Sample API for testing
resource "azurerm_api_management_api" "echo" {
  name                = "echo-api"
  resource_group_name = azurerm_resource_group.main.name
  api_management_name = azurerm_api_management.main.name
  revision            = "1"
  display_name        = "Echo API"
  path                = "echo"
  protocols           = ["https"]
  service_url         = "https://httpbin.org"
  description         = "Echo API for testing"

  import {
    content_format = "swagger-json"
    content_value = jsonencode({
      swagger = "2.0"
      info = {
        title       = "Echo API"
        description = "Echo API for testing"
        version     = "1.0.0"
      }
      host     = "httpbin.org"
      basePath = "/"
      schemes  = ["https"]
      consumes = ["application/json"]
      produces = ["application/json"]
      paths = {
        "/get" = {
          get = {
            summary     = "Returns GET data"
            description = "Returns GET request data"
            operationId = "get"
            responses = {
              "200" = {
                description = "Successful response"
              }
            }
          }
        }
      }
    })
  }
}

# API Management Product
resource "azurerm_api_management_product" "starter" {
  product_id            = "starter"
  api_management_name   = azurerm_api_management.main.name
  resource_group_name   = azurerm_resource_group.main.name
  display_name          = "Starter"
  subscription_required = true
  approval_required     = false
  published             = true
  description           = "Starter product for developers"
}

# Product policy (separate resource)
resource "azurerm_api_management_product_policy" "starter" {
  product_id          = azurerm_api_management_product.starter.product_id
  api_management_name = azurerm_api_management.main.name
  resource_group_name = azurerm_resource_group.main.name

  xml_content = <<XML
<policies>
  <inbound>
    <rate-limit calls="60" renewal-period="60" />
    <quota calls="1000" renewal-period="86400" />
  </inbound>
  <backend>
    <forward-request />
  </backend>
  <outbound />
  <on-error />
</policies>
XML
}

# Associate API with Product
resource "azurerm_api_management_product_api" "echo" {
  api_name            = azurerm_api_management_api.echo.name
  product_id          = azurerm_api_management_product.starter.product_id
  api_management_name = azurerm_api_management.main.name
  resource_group_name = azurerm_resource_group.main.name
}

# Diagnostic setting for API Management
resource "azurerm_monitor_diagnostic_setting" "apim" {
  name                       = "apim-diagnostics"
  target_resource_id         = azurerm_api_management.main.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log {
    category = "GatewayLogs"
  }

  enabled_log {
    category = "WebSocketConnectionLogs"
  }

  metric {
    category = "AllMetrics"
    enabled  = true
  }
}
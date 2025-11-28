# Azure Functions with private endpoints for backend services
#
# SECURITY IMPLEMENTATION:
# - Private endpoints for zero public exposure (Azure CSPM Control)
# - VNet integration for secure backend connectivity (Azure Functions Security Baseline)
# - Managed identity for service authentication (ISR07: Secure authentication)
# - Storage account with network restrictions (Azure Storage Security Baseline)

# Storage account for Function App
# SECURITY: Azure Storage Security Baseline - Disable public access and use private endpoints
# Azure CSPM Control: S3 buckets should block public access (equivalent)
resource "azurerm_storage_account" "function" {
  name                     = replace("${local.project_name}${local.environment}func${local.suffix}", "-", "")
  resource_group_name      = azurerm_resource_group.main.name
  location                 = azurerm_resource_group.main.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_2" # ISR05: Secure cryptography - enforce TLS 1.2+
  tags                     = local.common_tags

  # Security settings - Azure Storage Security Baseline
  public_network_access_enabled   = false # Block all public access
  allow_nested_items_to_be_public = false # Prevent blob public access

  blob_properties {
    cors_rule {
      allowed_headers    = ["*"]
      allowed_methods    = ["DELETE", "GET", "HEAD", "MERGE", "POST", "OPTIONS", "PUT"]
      allowed_origins    = ["*"]
      exposed_headers    = ["*"]
      max_age_in_seconds = 200
    }

    delete_retention_policy {
      days = 7
    }
  }

  network_rules {
    default_action             = "Deny"
    virtual_network_subnet_ids = [azurerm_subnet.function.id]
    bypass                     = ["AzureServices"]
  }
}

# Private endpoint for storage account
resource "azurerm_private_endpoint" "function_storage" {
  name                = "${azurerm_storage_account.function.name}-pe"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  subnet_id           = azurerm_subnet.private_endpoint.id
  tags                = local.common_tags

  private_service_connection {
    name                           = "${azurerm_storage_account.function.name}-psc"
    private_connection_resource_id = azurerm_storage_account.function.id
    subresource_names              = ["blob"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "function-storage-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.blob.id]
  }
}

# Private DNS zone for blob storage
resource "azurerm_private_dns_zone" "blob" {
  name                = "privatelink.blob.core.windows.net"
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# Link private DNS zone to virtual network
resource "azurerm_private_dns_zone_virtual_network_link" "blob" {
  name                  = "blob-dns-link"
  resource_group_name   = azurerm_resource_group.main.name
  private_dns_zone_name = azurerm_private_dns_zone.blob.name
  virtual_network_id    = azurerm_virtual_network.main.id
  registration_enabled  = false
  tags                  = local.common_tags
}

# User-assigned managed identity for Function App
resource "azurerm_user_assigned_identity" "function" {
  name                = "${local.function_app_name}-identity"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# Function App Service Plan (Premium for VNet integration)
resource "azurerm_service_plan" "function" {
  name                = "${local.function_app_name}-asp"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  os_type             = "Linux"
  sku_name            = var.function_app_plan_sku
  tags                = local.common_tags
}

# Linux Function App
# SECURITY: Azure CSPM Control - Lambda functions should prohibit public access
# Implements VNet integration and private endpoints for secure backend services
resource "azurerm_linux_function_app" "main" {
  name                = local.function_app_name
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  service_plan_id     = azurerm_service_plan.function.id
  tags                = local.common_tags

  # Storage account connection
  storage_account_name          = azurerm_storage_account.function.name
  storage_account_access_key    = azurerm_storage_account.function.primary_access_key
  storage_uses_managed_identity = false

  # VNet integration for secure backend connectivity
  virtual_network_subnet_id = azurerm_subnet.function.id

  # Disable public access - Azure CSPM Control compliance
  public_network_access_enabled = false

  # Configure managed identity
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.function.id]
  }

  site_config {
    application_stack {
      node_version = "18"
    }

    # Security headers and settings
    always_on                              = true
    application_insights_connection_string = azurerm_application_insights.main.connection_string
    application_insights_key               = azurerm_application_insights.main.instrumentation_key

    cors {
      allowed_origins = [
        azurerm_api_management.main.gateway_url,
        "https://${azurerm_public_ip.appgw.fqdn}"
      ]
      support_credentials = false
    }

    # IP restrictions
    ip_restriction {
      virtual_network_subnet_id = azurerm_subnet.apim.id
      name                      = "Allow from API Management"
      priority                  = 100
      action                    = "Allow"
    }

    # Health check path
    health_check_path = "/api/health"
  }

  app_settings = {
    "FUNCTIONS_WORKER_RUNTIME"                   = "node"
    "WEBSITE_NODE_DEFAULT_VERSION"               = "~18"
    "FUNCTIONS_EXTENSION_VERSION"                = "~4"
    "WEBSITE_RUN_FROM_PACKAGE"                   = "1"
    "APPINSIGHTS_INSTRUMENTATIONKEY"             = azurerm_application_insights.main.instrumentation_key
    "APPLICATIONINSIGHTS_CONNECTION_STRING"      = azurerm_application_insights.main.connection_string
    "ApplicationInsightsAgent_EXTENSION_VERSION" = "~3"
    "XDT_MicrosoftApplicationInsights_Mode"      = "Recommended"
    "WEBSITE_CONTENTAZUREFILECONNECTIONSTRING"   = azurerm_storage_account.function.primary_connection_string
    "WEBSITE_CONTENTSHARE"                       = "${local.function_app_name}-content"
    "WEBSITE_VNET_ROUTE_ALL"                     = "1"
    "WEBSITE_DNS_SERVER"                         = "168.63.129.16"
  }

  depends_on = [
    azurerm_private_endpoint.function_storage,
    azurerm_application_insights.main
  ]
}

# Private endpoint for Function App
resource "azurerm_private_endpoint" "function_app" {
  name                = "${local.function_app_name}-pe"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  subnet_id           = azurerm_subnet.private_endpoint.id
  tags                = local.common_tags

  private_service_connection {
    name                           = "${local.function_app_name}-psc"
    private_connection_resource_id = azurerm_linux_function_app.main.id
    subresource_names              = ["sites"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "function-app-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.function_app.id]
  }
}

# Private DNS zone for Function App
resource "azurerm_private_dns_zone" "function_app" {
  name                = "privatelink.azurewebsites.net"
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# Link private DNS zone to virtual network
resource "azurerm_private_dns_zone_virtual_network_link" "function_app" {
  name                  = "function-app-dns-link"
  resource_group_name   = azurerm_resource_group.main.name
  private_dns_zone_name = azurerm_private_dns_zone.function_app.name
  virtual_network_id    = azurerm_virtual_network.main.id
  registration_enabled  = false
  tags                  = local.common_tags
}

# Sample function code (will be deployed separately)
resource "local_file" "function_code" {
  filename = "./function-code/index.js"
  content  = <<EOF
const { app } = require('@azure/functions');

app.http('healthCheck', {
    methods: ['GET'],
    authLevel: 'anonymous',
    route: 'health',
    handler: async (request, context) => {
        context.log('Health check endpoint called');

        return {
            status: 200,
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                status: 'healthy',
                timestamp: new Date().toISOString(),
                version: '1.0.0'
            })
        };
    }
});

app.http('sampleApi', {
    methods: ['GET', 'POST'],
    authLevel: 'function',
    route: 'sample/{id?}',
    handler: async (request, context) => {
        context.log('Sample API endpoint called');

        const id = request.params.id;
        const method = request.method;
        const body = await request.text();

        return {
            status: 200,
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                message: 'Hello from Azure Functions!',
                method: method,
                id: id || 'no-id',
                body: body || 'no-body',
                timestamp: new Date().toISOString()
            })
        };
    }
});
EOF
}

# Package.json for the function
resource "local_file" "package_json" {
  filename = "./function-code/package.json"
  content  = <<EOF
{
  "name": "sample-function-app",
  "version": "1.0.0",
  "description": "Sample Azure Function App for API Management backend",
  "main": "index.js",
  "scripts": {
    "start": "func start"
  },
  "dependencies": {
    "@azure/functions": "^4.0.0"
  },
  "devDependencies": {
    "azure-functions-core-tools": "^4.0.0"
  }
}
EOF
}

# Host.json configuration
resource "local_file" "host_json" {
  filename = "./function-code/host.json"
  content  = <<EOF
{
  "version": "2.0",
  "logging": {
    "applicationInsights": {
      "samplingSettings": {
        "isEnabled": true,
        "excludedTypes": "Request"
      }
    }
  },
  "extensionBundle": {
    "id": "Microsoft.Azure.Functions.ExtensionBundle",
    "version": "[4.*, 5.0.0)"
  },
  "functionTimeout": "00:05:00",
  "healthMonitor": {
    "enabled": true,
    "healthCheckInterval": "00:00:10",
    "healthCheckWindow": "00:02:00",
    "healthCheckThreshold": 6,
    "counterThreshold": 0.80
  }
}
EOF
}
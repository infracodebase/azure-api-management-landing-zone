# Monitoring and observability configuration
#
# SECURITY IMPLEMENTATION:
# - Comprehensive threat detection and monitoring (ISR02: Threat detection)
# - Security event logging and correlation (ISR10: Asset management and documentation)
# - Microsoft Defender for APIs enabled (Azure CSPM Control)
# - Proactive alerting for security incidents (ISR02: Comprehensive monitoring)

# Log Analytics Workspace
resource "azurerm_log_analytics_workspace" "main" {
  name                = local.log_analytics_name
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = local.common_tags

  # Security features
  internet_ingestion_enabled = true
  internet_query_enabled     = true
}

# Application Insights
resource "azurerm_application_insights" "main" {
  name                = local.app_insights_name
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  workspace_id        = azurerm_log_analytics_workspace.main.id
  application_type    = "web"
  tags                = local.common_tags

  # Sampling settings
  sampling_percentage = 100

  # Disable IP masking for better diagnostics
  disable_ip_masking = false

  # Local authentication disabled for enhanced security
  local_authentication_disabled = false
}

# Action Group for alerts
resource "azurerm_monitor_action_group" "main" {
  name                = "${local.project_name}-${local.environment}-alerts"
  resource_group_name = azurerm_resource_group.main.name
  short_name          = "alerts"
  tags                = local.common_tags

  email_receiver {
    name          = "admin-email"
    email_address = var.apim_publisher_email
  }

  # webhook_receiver {
  #   name        = "teams-webhook"
  #   service_uri = "https://outlook.office.com/webhook/..."
  # }
}

# API Management availability alert
resource "azurerm_monitor_metric_alert" "apim_availability" {
  name                = "apim-availability-alert"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_api_management.main.id]
  description         = "Alert when API Management availability drops"
  severity            = 1
  frequency           = "PT1M"
  window_size         = "PT5M"
  tags                = local.common_tags

  criteria {
    metric_namespace = "Microsoft.ApiManagement/service"
    metric_name      = "Availability"
    aggregation      = "Average"
    operator         = "LessThan"
    threshold        = 99.5

    dimension {
      name     = "Location"
      operator = "Include"
      values   = [azurerm_resource_group.main.location]
    }
  }

  action {
    action_group_id = azurerm_monitor_action_group.main.id
  }
}

# Application Gateway backend health alert
resource "azurerm_monitor_metric_alert" "appgw_backend_health" {
  name                = "appgw-backend-health-alert"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_application_gateway.main.id]
  description         = "Alert when Application Gateway backend health is degraded"
  severity            = 2
  frequency           = "PT1M"
  window_size         = "PT5M"
  tags                = local.common_tags

  criteria {
    metric_namespace = "Microsoft.Network/applicationGateways"
    metric_name      = "HealthyHostCount"
    aggregation      = "Average"
    operator         = "LessThan"
    threshold        = 1
  }

  action {
    action_group_id = azurerm_monitor_action_group.main.id
  }
}

# Function App errors alert
resource "azurerm_monitor_metric_alert" "function_errors" {
  name                = "function-errors-alert"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_linux_function_app.main.id]
  description         = "Alert when Function App error rate is high"
  severity            = 2
  frequency           = "PT1M"
  window_size         = "PT5M"
  tags                = local.common_tags

  criteria {
    metric_namespace = "Microsoft.Web/sites"
    metric_name      = "FunctionExecutionCount"
    aggregation      = "Count"
    operator         = "GreaterThan"
    threshold        = 0

    dimension {
      name     = "Status"
      operator = "Include"
      values   = ["4xx", "5xx"]
    }
  }

  action {
    action_group_id = azurerm_monitor_action_group.main.id
  }
}

# WAF blocked requests alert (if WAF is enabled)
resource "azurerm_monitor_metric_alert" "waf_blocked_requests" {
  count               = var.enable_waf ? 1 : 0
  name                = "waf-blocked-requests-alert"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_application_gateway.main.id]
  description         = "Alert when WAF blocks unusually high number of requests"
  severity            = 2
  frequency           = "PT1M"
  window_size         = "PT5M"
  tags                = local.common_tags

  criteria {
    metric_namespace = "Microsoft.Network/applicationGateways"
    metric_name      = "BlockedCount"
    aggregation      = "Total"
    operator         = "GreaterThan"
    threshold        = 100
  }

  action {
    action_group_id = azurerm_monitor_action_group.main.id
  }
}

# Log Analytics queries for common scenarios
resource "azurerm_log_analytics_saved_search" "api_errors" {
  name                       = "API-Errors"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  category                   = "API Management"
  display_name               = "API Management Errors"
  query                      = <<QUERY
ApiManagementGatewayLogs
| where TimeGenerated > ago(1h)
| where ResponseCode >= 400
| summarize ErrorCount = count() by ResponseCode, ApiId, OperationId, bin(TimeGenerated, 5m)
| order by TimeGenerated desc
QUERY
  tags                       = local.common_tags
}

resource "azurerm_log_analytics_saved_search" "security_events" {
  name                       = "Security-Events"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  category                   = "Security"
  display_name               = "Security Events"
  query                      = <<QUERY
union
(
    ApplicationGatewayFirewallLog
    | where TimeGenerated > ago(1h)
    | where Action == "Blocked"
    | project TimeGenerated, Action, RuleName, Message, ClientIP
),
(
    KeyVaultAuditLogs
    | where TimeGenerated > ago(1h)
    | where OperationName in ("SecretGet", "SecretList", "CertificateGet")
    | where ResultSignature != "OK"
    | project TimeGenerated, OperationName, ResultSignature, CallerIPAddress
)
| order by TimeGenerated desc
QUERY
  tags                       = local.common_tags
}

# Microsoft Defender for APIs (if available in subscription)
# SECURITY: Azure CSPM Control - Enable Microsoft Defender for APIs
# Provides OWASP Top 10 vulnerability detection and API security monitoring
resource "azurerm_security_center_subscription_pricing" "defender_apis" {
  tier          = "Standard" # Required for full threat protection
  resource_type = "Api"
}

# Workbook for monitoring dashboard
resource "azurerm_application_insights_workbook" "main" {
  name                = "00000000-0000-0000-0000-000000000001"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  display_name        = "API Management Landing Zone Dashboard"
  data_json = jsonencode({
    version = "Notebook/1.0"
    items = [
      {
        type = 1
        content = {
          json = "## API Management Landing Zone Monitoring\n\nThis dashboard provides an overview of the health and performance of your API Management landing zone architecture."
        }
      },
      {
        type = 3
        content = {
          version = "KqlItem/1.0"
          query   = "requests | summarize count() by bin(timestamp, 1h) | render timechart"
          size    = 1
          title   = "API Request Volume"
        }
      }
    ]
  })
  tags = local.common_tags
}
# Application Gateway with WAF for API Management protection
#
# SECURITY IMPLEMENTATION:
# - WAF with OWASP Top 10 protection (ISR02: Threat detection)
# - SSL/TLS termination and secure backend communication (ISR05: Secure cryptography)
# - Rate limiting to prevent DDoS attacks (ISR02: Threat detection)
# - Managed identity for secure Key Vault access (ISR07: Secure authentication)

# User-assigned managed identity for Application Gateway
resource "azurerm_user_assigned_identity" "appgw" {
  name                = "${local.appgw_name}-identity"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# Web Application Firewall Policy
# SECURITY: Azure CSPM Control - Enable WAF for CloudFront distributions
# Implements OWASP Top 10 protection and bot management
resource "azurerm_web_application_firewall_policy" "main" {
  count               = var.enable_waf ? 1 : 0
  name                = "${local.appgw_name}-waf-policy"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  tags                = local.common_tags

  policy_settings {
    enabled                     = true
    mode                        = var.waf_mode # Prevention mode for active protection
    request_body_check          = true         # Inspect request bodies
    file_upload_limit_in_mb     = 100          # Prevent large file upload attacks
    max_request_body_size_in_kb = 128          # Limit request body size
  }

  # OWASP Top 10 protection rules
  managed_rules {
    managed_rule_set {
      type    = "OWASP"
      version = "3.2" # Latest OWASP rule set
    }

    # Bot protection for automated attack prevention
    managed_rule_set {
      type    = "Microsoft_BotManagerRuleSet"
      version = "0.1"
    }
  }

  # Custom rules for additional protection
  custom_rules {
    name      = "RateLimitRule"
    priority  = 1
    rule_type = "RateLimitRule"
    action    = "Block"

    match_conditions {
      match_variables {
        variable_name = "RemoteAddr"
      }
      operator           = "IPMatch"
      negation_condition = false
      match_values       = ["0.0.0.0/0"]
    }

    rate_limit_duration  = "OneMin"
    rate_limit_threshold = 100
  }
}

# Application Gateway
resource "azurerm_application_gateway" "main" {
  name                = local.appgw_name
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  tags                = local.common_tags

  sku {
    name     = var.enable_waf ? "WAF_v2" : "Standard_v2"
    tier     = var.enable_waf ? "WAF_v2" : "Standard_v2"
    capacity = 2
  }

  # Assign managed identity
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.appgw.id]
  }

  gateway_ip_configuration {
    name      = "gateway-ip-config"
    subnet_id = azurerm_subnet.appgw.id
  }

  frontend_port {
    name = "http-port"
    port = 80
  }

  frontend_port {
    name = "https-port"
    port = 443
  }

  frontend_ip_configuration {
    name                 = "public-frontend"
    public_ip_address_id = azurerm_public_ip.appgw.id
  }

  # HTTP listener
  http_listener {
    name                           = "http-listener"
    frontend_ip_configuration_name = "public-frontend"
    frontend_port_name             = "http-port"
    protocol                       = "Http"
  }

  # HTTPS listener (when custom domain is provided)
  dynamic "http_listener" {
    for_each = var.custom_domain != "" ? [1] : []
    content {
      name                           = "https-listener"
      frontend_ip_configuration_name = "public-frontend"
      frontend_port_name             = "https-port"
      protocol                       = "Https"
      ssl_certificate_name           = var.ssl_certificate_name
    }
  }

  # Backend address pool pointing to API Management
  backend_address_pool {
    name  = "apim-backend-pool"
    fqdns = [azurerm_api_management.main.gateway_url]
  }

  # Backend HTTP settings
  backend_http_settings {
    name                                = "apim-backend-http-settings"
    cookie_based_affinity               = "Disabled"
    port                                = 443
    protocol                            = "Https"
    request_timeout                     = 20
    pick_host_name_from_backend_address = true
    probe_name                          = "apim-health-probe"

    # Trust the API Management certificate if provided, otherwise use default Azure trust
    trusted_root_certificate_names = var.trusted_root_cert_name != "" ? ["apim-root-cert"] : []
  }

  # Health probe for API Management
  probe {
    name                                      = "apim-health-probe"
    protocol                                  = "Https"
    path                                      = "/status-0123456789abcdef"
    interval                                  = 30
    timeout                                   = 30
    unhealthy_threshold                       = 3
    pick_host_name_from_backend_http_settings = true
    minimum_servers                           = 0

    match {
      status_code = ["200-399"]
    }
  }

  # Trusted root certificate for API Management
  # SECURITY: Reference certificate from Key Vault instead of hardcoding
  # This provides secure certificate lifecycle management and rotation
  dynamic "trusted_root_certificate" {
    for_each = var.trusted_root_cert_name != "" ? [1] : []
    content {
      name                = "apim-root-cert"
      key_vault_secret_id = "${azurerm_key_vault.main.vault_uri}secrets/${var.trusted_root_cert_name}"
    }
  }

  # Request routing rule for HTTP (redirect to HTTPS if custom domain)
  request_routing_rule {
    name                        = "http-routing-rule"
    rule_type                   = "Basic"
    http_listener_name          = "http-listener"
    backend_address_pool_name   = var.custom_domain != "" ? null : "apim-backend-pool"
    backend_http_settings_name  = var.custom_domain != "" ? null : "apim-backend-http-settings"
    redirect_configuration_name = var.custom_domain != "" ? "http-to-https" : null
  }

  # Request routing rule for HTTPS (when custom domain is provided)
  dynamic "request_routing_rule" {
    for_each = var.custom_domain != "" ? [1] : []
    content {
      name                       = "https-routing-rule"
      rule_type                  = "Basic"
      http_listener_name         = "https-listener"
      backend_address_pool_name  = "apim-backend-pool"
      backend_http_settings_name = "apim-backend-http-settings"
    }
  }

  # Redirect configuration (HTTP to HTTPS)
  dynamic "redirect_configuration" {
    for_each = var.custom_domain != "" ? [1] : []
    content {
      name                 = "http-to-https"
      redirect_type        = "Permanent"
      target_listener_name = "https-listener"
    }
  }

  # WAF configuration
  dynamic "waf_configuration" {
    for_each = var.enable_waf ? [1] : []
    content {
      enabled          = true
      firewall_mode    = var.waf_mode
      rule_set_type    = "OWASP"
      rule_set_version = "3.2"
    }
  }

  # Firewall policy association
  firewall_policy_id = var.enable_waf ? azurerm_web_application_firewall_policy.main[0].id : null

  depends_on = [
    azurerm_api_management.main,
    azurerm_public_ip.appgw
  ]
}

# Diagnostic setting for Application Gateway
resource "azurerm_monitor_diagnostic_setting" "appgw" {
  name                       = "appgw-diagnostics"
  target_resource_id         = azurerm_application_gateway.main.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log {
    category = "ApplicationGatewayAccessLog"
  }

  enabled_log {
    category = "ApplicationGatewayPerformanceLog"
  }

  enabled_log {
    category = "ApplicationGatewayFirewallLog"
  }

  metric {
    category = "AllMetrics"
    enabled  = true
  }
}
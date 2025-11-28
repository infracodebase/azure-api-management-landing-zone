# Variables for Azure API Management Landing Zone

variable "location" {
  description = "The Azure region where resources will be deployed"
  type        = string
  default     = "East US 2"
}

variable "environment" {
  description = "Environment name (e.g., dev, staging, prod)"
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "Environment must be one of: dev, staging, prod."
  }
}

variable "project_name" {
  description = "Name of the project for resource naming"
  type        = string
  default     = "apim-gateway"
}

variable "vnet_address_space" {
  description = "Address space for the virtual network"
  type        = list(string)
  default     = ["10.0.0.0/16"]
}

variable "appgw_subnet_address_prefix" {
  description = "Address prefix for Application Gateway subnet"
  type        = string
  default     = "10.0.1.0/24"
}

variable "apim_subnet_address_prefix" {
  description = "Address prefix for API Management subnet"
  type        = string
  default     = "10.0.2.0/24"
}

variable "function_subnet_address_prefix" {
  description = "Address prefix for Azure Functions subnet"
  type        = string
  default     = "10.0.3.0/24"
}

variable "private_endpoint_subnet_address_prefix" {
  description = "Address prefix for private endpoints subnet"
  type        = string
  default     = "10.0.4.0/24"
}

variable "apim_publisher_name" {
  description = "Publisher name for API Management"
  type        = string
  default     = "API Management Admin"
}

variable "apim_publisher_email" {
  description = "Publisher email for API Management"
  type        = string
  default     = "admin@contoso.com"
}

variable "apim_sku_name" {
  description = "SKU name for API Management (Premium required for internal mode)"
  type        = string
  default     = "Premium_1"

  validation {
    condition     = startswith(var.apim_sku_name, "Premium_")
    error_message = "API Management SKU must be Premium tier for internal mode deployment."
  }
}

variable "enable_waf" {
  description = "Enable Web Application Firewall on Application Gateway"
  type        = bool
  default     = true
}

variable "waf_mode" {
  description = "WAF mode (Detection or Prevention)"
  type        = string
  default     = "Prevention"

  validation {
    condition     = contains(["Detection", "Prevention"], var.waf_mode)
    error_message = "WAF mode must be either Detection or Prevention."
  }
}

variable "function_app_plan_sku" {
  description = "SKU for the Function App service plan"
  type        = string
  default     = "EP1"
}

variable "allowed_ip_ranges" {
  description = "List of IP ranges allowed to access the Application Gateway"
  type        = list(string)
  default     = ["0.0.0.0/0"] # Restrict this in production
}

variable "ssl_certificate_name" {
  description = "Name for the SSL certificate in Key Vault"
  type        = string
  default     = "gateway-ssl-cert"
}

variable "custom_domain" {
  description = "Custom domain for the Application Gateway (optional)"
  type        = string
  default     = ""
}

variable "trusted_root_cert_name" {
  description = "Name of the trusted root certificate stored in Key Vault (optional). If not provided, certificate validation will be skipped."
  type        = string
  default     = ""
}
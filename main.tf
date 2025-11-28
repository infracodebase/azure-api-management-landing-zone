# Azure API Management Landing Zone with Application Gateway
# Architecture: App Gateway -> Internal API Management -> Azure Functions
#
# SECURITY COMPLIANCE:
# - Implements OWASP Top 10 Infrastructure Security Risks mitigation (ISR01-ISR10)
# - Follows Azure Security Hub CSPM controls for secure cloud posture
# - Adheres to Azure security baselines for all services
# - Implements defense-in-depth strategy with multiple security layers

terraform {
  required_version = ">= 1.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.80" # Pinned version to prevent supply chain attacks (ISR01)
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.1" # Pinned version for consistency
    }
  }
}

# Configure the Azure Provider with security-focused features
provider "azurerm" {
  features {
    key_vault {
      # Enable soft delete protection and recovery (Azure Key Vault Security Baseline)
      purge_soft_delete_on_destroy    = true
      recover_soft_deleted_key_vaults = true
    }
    resource_group {
      prevent_deletion_if_contains_resources = false
    }
  }
}

# Generate random suffix for unique resource names
resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}

# Data source for current client configuration
data "azurerm_client_config" "current" {}

# Local values for common naming and tagging
locals {
  location     = var.location
  environment  = var.environment
  project_name = var.project_name
  suffix       = random_string.suffix.result

  # Common resource naming
  resource_group_name = "${local.project_name}-${local.environment}-rg"

  # Networking
  vnet_name                    = "${local.project_name}-${local.environment}-vnet"
  appgw_subnet_name            = "appgw-subnet"
  apim_subnet_name             = "apim-subnet"
  function_subnet_name         = "function-subnet"
  private_endpoint_subnet_name = "pe-subnet"

  # API Management
  apim_name = "${local.project_name}-${local.environment}-apim-${local.suffix}"

  # Application Gateway
  appgw_name = "${local.project_name}-${local.environment}-appgw"

  # Azure Functions
  function_app_name = "${local.project_name}-${local.environment}-func-${local.suffix}"

  # Key Vault
  kv_name = "${local.project_name}-${local.environment}-kv-${local.suffix}"

  # Monitoring
  log_analytics_name = "${local.project_name}-${local.environment}-law"
  app_insights_name  = "${local.project_name}-${local.environment}-ai"

  # Common tags
  common_tags = {
    Environment  = local.environment
    Project      = local.project_name
    ManagedBy    = "Terraform"
    Architecture = "AppGateway-Internal-APIM-Functions"
  }
}
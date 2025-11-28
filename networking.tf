# Networking resources for Azure API Management Landing Zone
#
# SECURITY IMPLEMENTATION:
# - Network segmentation with dedicated subnets (ISR06: Secure network access management)
# - NSG rules following least privilege principle (OWASP ISR04: Secure resource management)
# - Private endpoints for all backend communications (Azure security baseline)
# - Service endpoints for secure Azure service access

# Resource Group
resource "azurerm_resource_group" "main" {
  name     = local.resource_group_name
  location = local.location
  tags     = local.common_tags
}

# Virtual Network
resource "azurerm_virtual_network" "main" {
  name                = local.vnet_name
  address_space       = var.vnet_address_space
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags
}

# Application Gateway Subnet
resource "azurerm_subnet" "appgw" {
  name                 = local.appgw_subnet_name
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = [var.appgw_subnet_address_prefix]

  # Application Gateway subnet cannot have any service endpoints or delegations
}

# API Management Subnet
resource "azurerm_subnet" "apim" {
  name                 = local.apim_subnet_name
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = [var.apim_subnet_address_prefix]

  service_endpoints = [
    "Microsoft.Storage",
    "Microsoft.KeyVault"
  ]
}

# Azure Functions Subnet
resource "azurerm_subnet" "function" {
  name                 = local.function_subnet_name
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = [var.function_subnet_address_prefix]

  service_endpoints = [
    "Microsoft.Storage",
    "Microsoft.KeyVault"
  ]

  delegation {
    name = "function-delegation"
    service_delegation {
      name    = "Microsoft.Web/serverFarms"
      actions = ["Microsoft.Network/virtualNetworks/subnets/action"]
    }
  }
}

# Private Endpoint Subnet
resource "azurerm_subnet" "private_endpoint" {
  name                 = local.private_endpoint_subnet_name
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = [var.private_endpoint_subnet_address_prefix]

  service_endpoints = [
    "Microsoft.Storage",
    "Microsoft.KeyVault"
  ]
}

# Network Security Group for API Management subnet
# SECURITY: Implements ISR06 (secure network access) and Azure CSPM controls
# - Restricts inbound access to specific source subnets only
# - Follows principle of least privilege for network rules
# - Blocks default deny-all for enhanced security posture
resource "azurerm_network_security_group" "apim" {
  name                = "${local.apim_name}-nsg"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags

  # Inbound rules for API Management - restrictive access from App Gateway only
  # Azure CSMP Control: Avoid default security groups allowing traffic
  security_rule {
    name                       = "AllowClientCommunicationToAPIManagement"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "80"
    source_address_prefix      = var.appgw_subnet_address_prefix # Only from App Gateway subnet
    destination_address_prefix = var.apim_subnet_address_prefix
  }

  security_rule {
    name                       = "AllowClientCommunicationToAPIManagementSSL"
    priority                   = 101
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = var.appgw_subnet_address_prefix
    destination_address_prefix = var.apim_subnet_address_prefix
  }

  security_rule {
    name                       = "AllowManagementEndpointForAzurePortal"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "3443"
    source_address_prefix      = "ApiManagement"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "AllowDependencyOnRedisCache"
    priority                   = 120
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "6381-6383"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = "VirtualNetwork"
  }

  # Outbound rules
  security_rule {
    name                       = "AllowDependencyOnAzureStorage"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "*"
    destination_address_prefix = "Storage"
  }

  security_rule {
    name                       = "AllowDependencyOnAzureSQL"
    priority                   = 110
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "1433"
    source_address_prefix      = "*"
    destination_address_prefix = "SQL"
  }

  security_rule {
    name                       = "AllowDependencyOnAzureKeyVault"
    priority                   = 120
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "*"
    destination_address_prefix = "AzureKeyVault"
  }
}

# Associate NSG with API Management subnet
resource "azurerm_subnet_network_security_group_association" "apim" {
  subnet_id                 = azurerm_subnet.apim.id
  network_security_group_id = azurerm_network_security_group.apim.id
}

# Public IP for Application Gateway
resource "azurerm_public_ip" "appgw" {
  name                = "${local.appgw_name}-pip"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  allocation_method   = "Static"
  sku                 = "Standard"
  domain_name_label   = "${local.project_name}-${local.environment}-${local.suffix}"
  tags                = local.common_tags
}
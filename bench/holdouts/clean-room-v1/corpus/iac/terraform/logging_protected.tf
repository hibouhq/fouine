resource "aws_cloudtrail" "safe" {
  enable_logging = true
}

resource "azurerm_kubernetes_cluster" "safe" {
  role_based_access_control_enabled = true
}

resource "google_container_cluster" "safe" {
  enable_legacy_abac = false
}

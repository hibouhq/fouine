resource "aws_cloudtrail" "bad" {
  enable_logging = false
}

resource "azurerm_kubernetes_cluster" "bad" {
  role_based_access_control_enabled = false
}

resource "google_container_cluster" "bad" {
  enable_legacy_abac = true
}

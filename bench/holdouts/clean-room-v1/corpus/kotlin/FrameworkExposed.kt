fun ktFrameworkExposed() {
    anyHost()
    val hv = HostnameVerifier { _, _ -> true }
    allowUniversalAccessFromFileURLs = true
}

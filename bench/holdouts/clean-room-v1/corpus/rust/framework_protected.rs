pub fn rust_framework_protected() {
    let _c = CorsLayer::new();
    let _s = std::ffi::CStr::from_bytes_with_nul(b"ok\0");
}

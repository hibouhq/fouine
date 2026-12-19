pub fn rust_framework_exposed(ptr: *const i8, raw: *const u8, len: usize) {
    let _c = CorsLayer::very_permissive();
    let _s = unsafe { std::ffi::CStr::from_ptr(ptr) };
    let _b = unsafe { std::slice::from_raw_parts(raw, len) };
}

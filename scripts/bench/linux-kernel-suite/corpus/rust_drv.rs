pub unsafe fn tp_rust_transmute(addr: u64) -> *const u8 {
    unsafe { core::mem::transmute::<u64, *const u8>(addr) }
}


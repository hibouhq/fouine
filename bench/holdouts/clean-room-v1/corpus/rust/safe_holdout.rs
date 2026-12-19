use std::sync::Mutex;

pub fn rust_holdout_safe(buf: &mut Vec<u8>, m: &Mutex<usize>) {
    buf.resize(4, 0);
    if let Ok(_g) = m.lock() {}
}

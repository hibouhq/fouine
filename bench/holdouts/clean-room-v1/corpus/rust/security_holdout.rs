use std::sync::Mutex;

pub fn rust_holdout_bad(buf: &mut Vec<u8>, m: &Mutex<usize>) {
    unsafe {
        buf.set_len(4);
    }
    let _g = m.lock().unwrap();
}

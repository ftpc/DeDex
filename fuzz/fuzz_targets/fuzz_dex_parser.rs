#![no_main]
use libfuzzer_sys::fuzz_target;
use dedex_dex::{extract_embedded_dex_slices, DexFile};

fuzz_target!(|data: &[u8]| {
    let _ = extract_embedded_dex_slices(data);
    if let Ok(dex) = DexFile::parse(data) {
        for i in 0..dex.class_count().min(32) {
            let _ = dex.class_outline(i);
        }
    }
});

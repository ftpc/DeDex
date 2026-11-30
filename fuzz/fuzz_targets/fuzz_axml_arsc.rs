#![no_main]
use libfuzzer_sys::fuzz_target;
use dedex_container::{decode_aab_manifest_proto, decode_axml, ResourceTable};

fuzz_target!(|data: &[u8]| {
    let _ = decode_axml(data);
    let _ = decode_aab_manifest_proto(data);
    let _ = ResourceTable::parse(data);
});

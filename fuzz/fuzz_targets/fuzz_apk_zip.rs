#![no_main]
use libfuzzer_sys::fuzz_target;
use dedex_container::LenientZip;
use dedex_core::BudgetConfig;

fuzz_target!(|data: &[u8]| {
    let budget = BudgetConfig::default();
    if let Ok(zip) = LenientZip::parse(data) {
        for entry in zip.entries().iter().take(16) {
            let _ = zip.read_entry(entry, &budget);
        }
    }
});

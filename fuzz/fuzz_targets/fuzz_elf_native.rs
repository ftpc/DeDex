#![no_main]
use libfuzzer_sys::fuzz_target;
use dedex_core::BudgetConfig;
use dedex_native::{decompile_native_symbol, ElfFile};

fuzz_target!(|data: &[u8]| {
    let budget = BudgetConfig::default();
    if let Ok(elf) = ElfFile::parse(data) {
        for sym in elf.dynamic_symbols.iter().take(8) {
            let _ = decompile_native_symbol(&elf, sym, None, &budget);
        }
    }
});

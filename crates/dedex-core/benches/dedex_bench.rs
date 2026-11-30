//! A/A noise-controlled micro-benchmarks for `dedex-core`.

use criterion::{criterion_group, criterion_main, Criterion};
use dedex_core::{detect_file_kind, AndroidApiStubs};
use std::hint::black_box;

fn bench_core(c: &mut Criterion) {
    c.bench_function("detect_file_kind_dex", |b| {
        b.iter(|| detect_file_kind(black_box(b"dex\n039\0"), None))
    });
    c.bench_function("api_stubs_is_subtype", |b| {
        let stubs = AndroidApiStubs;
        b.iter(|| {
            stubs.is_subtype_of(
                black_box("Landroid/app/Activity;"),
                black_box("Landroid/content/Context;"),
            )
        })
    });
}

criterion_group!(benches, bench_core);
criterion_main!(benches);

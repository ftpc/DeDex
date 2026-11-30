//! Kotlin `suspend` coroutine & `invoke-custom` lambda recovery helpers.

use dedex_dex::{ClassOutline, DexFile, EncodedMethod};
use serde::{Deserialize, Serialize};

/// Detected Kotlin / Java high-level sugar pattern on a method or class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SugarPattern {
    KotlinSuspendStateMachine,
    KotlinDataClass,
    SyntheticLambdaClass,
}

/// Inspects a class outline for Kotlin `suspend` state machines, data classes, and synthetic lambdas.
pub fn detect_class_sugar(dex: &DexFile<'_>, outline: &ClassOutline) -> Vec<SugarPattern> {
    let mut patterns = Vec::new();

    if outline.interfaces.iter().any(|i| {
        i.contains("Lkotlin/coroutines/jvm/internal/ContinuationImpl;")
            || i.contains("Lkotlin/jvm/functions/Function")
    }) || outline
        .superclass
        .as_deref()
        .is_some_and(|s| s.contains("ContinuationImpl") || s.contains("SuspendLambda"))
    {
        patterns.push(SugarPattern::KotlinSuspendStateMachine);
    }

    if outline.descriptor.contains("$$ExternalSyntheticLambda")
        || outline.descriptor.contains("$sam$")
    {
        patterns.push(SugarPattern::SyntheticLambdaClass);
    }

    let has_component1 = outline
        .virtual_methods
        .iter()
        .any(|m| method_name(dex, m).as_deref() == Some("component1"));
    let has_copy = outline
        .virtual_methods
        .iter()
        .any(|m| method_name(dex, m).as_deref() == Some("copy"));
    if has_component1 && has_copy {
        patterns.push(SugarPattern::KotlinDataClass);
    }

    patterns
}

fn method_name(dex: &DexFile<'_>, m: &EncodedMethod) -> Option<String> {
    dex.method_ref(m.method_idx).ok().map(|r| r.name)
}

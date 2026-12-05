//! Embedded Android API Stub Trie for zero-config offline type resolution.
//!
//! Traditional decompilers degrade to `Object` casts when `android.jar` is absent.
//! DeDex embeds a sorted, binary-searchable class/method stub table directly in the
//! binary so type inference and inheritance checks work offline in O(log N) time.

/// Metadata for an embedded Android SDK / Java stdlib class stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiClassStub {
    /// Internal Dalvik descriptor, e.g. `"Landroid/app/Activity;"`.
    pub descriptor: &'static str,
    /// Superclass descriptor, if any.
    pub superclass: Option<&'static str>,
    /// True if the type is an interface.
    pub is_interface: bool,
    /// Minimum Android API level where this class was introduced (1 = base).
    pub min_api: u16,
}

/// Metadata for a well-known Android/Java method signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiMethodStub {
    /// Owning class descriptor.
    pub owner: &'static str,
    /// Method name.
    pub name: &'static str,
    /// Return type descriptor.
    pub return_type: &'static str,
}

/// Sorted table of core Android & Java stdlib classes (kept sorted by `descriptor`).
const CORE_CLASS_STUBS: &[ApiClassStub] = &[
    ApiClassStub {
        descriptor: "Landroid/app/Activity;",
        superclass: Some("Landroid/view/ContextThemeWrapper;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/app/Application;",
        superclass: Some("Landroid/content/ContextWrapper;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/app/Service;",
        superclass: Some("Landroid/content/ContextWrapper;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/content/BroadcastReceiver;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/content/ContentProvider;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/content/Context;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/content/ContextWrapper;",
        superclass: Some("Landroid/content/Context;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/content/Intent;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/os/BaseBundle;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 21,
    },
    ApiClassStub {
        descriptor: "Landroid/os/Binder;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/os/Bundle;",
        superclass: Some("Landroid/os/BaseBundle;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/os/Handler;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/util/Log;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/view/ContextThemeWrapper;",
        superclass: Some("Landroid/content/ContextWrapper;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/view/View;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/view/ViewGroup;",
        superclass: Some("Landroid/view/View;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/webkit/WebView;",
        superclass: Some("Landroid/widget/AbsoluteLayout;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Landroid/widget/AbsoluteLayout;",
        superclass: Some("Landroid/view/ViewGroup;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Ldalvik/system/BaseDexClassLoader;",
        superclass: Some("Ljava/lang/ClassLoader;"),
        is_interface: false,
        min_api: 14,
    },
    ApiClassStub {
        descriptor: "Ldalvik/system/DexClassLoader;",
        superclass: Some("Ldalvik/system/BaseDexClassLoader;"),
        is_interface: false,
        min_api: 3,
    },
    ApiClassStub {
        descriptor: "Ljava/lang/AbstractStringBuilder;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Ljava/lang/CharSequence;",
        superclass: None,
        is_interface: true,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Ljava/lang/ClassLoader;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Ljava/lang/Object;",
        superclass: None,
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Ljava/lang/Runnable;",
        superclass: None,
        is_interface: true,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Ljava/lang/String;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Ljava/lang/StringBuilder;",
        superclass: Some("Ljava/lang/AbstractStringBuilder;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Ljava/lang/Throwable;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
    ApiClassStub {
        descriptor: "Ljavax/crypto/Cipher;",
        superclass: Some("Ljava/lang/Object;"),
        is_interface: false,
        min_api: 1,
    },
];

/// Zero-config embedded Android API stub index.
#[derive(Debug, Default, Clone, Copy)]
pub struct AndroidApiStubs;

impl AndroidApiStubs {
    /// Looks up a class stub by its Dalvik descriptor in O(log N) time.
    pub fn lookup_class(&self, descriptor: &str) -> Option<&'static ApiClassStub> {
        CORE_CLASS_STUBS
            .binary_search_by_key(&descriptor, |stub| stub.descriptor)
            .ok()
            .map(|idx| &CORE_CLASS_STUBS[idx])
    }

    /// Walks the embedded superclass chain to check if `sub` inherits from `sup`.
    pub fn is_subtype_of(&self, sub: &str, sup: &str) -> bool {
        if sub == sup || sup == "Ljava/lang/Object;" {
            return true;
        }
        let mut current = sub;
        for _ in 0..16 {
            let Some(stub) = self.lookup_class(current) else {
                return false;
            };
            let Some(parent) = stub.superclass else {
                return false;
            };
            if parent == sup {
                return true;
            }
            current = parent;
        }
        false
    }

    /// Returns the number of embedded core class stubs.
    pub const fn len(&self) -> usize {
        CORE_CLASS_STUBS.len()
    }

    /// Returns `true` if the stub table is empty.
    pub const fn is_empty(&self) -> bool {
        CORE_CLASS_STUBS.is_empty()
    }
}

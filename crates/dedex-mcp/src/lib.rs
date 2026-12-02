//! Stdio JSON-RPC 2.0 MCP Server exposing evidence-backed Android RE tools.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::path::Path;

use dedex_agent::analyze_billing_and_entitlements;
use dedex_container::{decode_axml, inspect_signatures, LenientZip};
use dedex_core::{BudgetConfig, ByteSource};
use dedex_dalvik_ir::{decode_instructions, decompile_class};
use dedex_dex::DexFile;
use dedex_hybrid::inspect_hybrid_apk;
use dedex_jni::resolve_jni_xrefs;
use dedex_native::{decompile_native_symbol_with_mode, ElfFile, NativeLiftMode};
use dedex_verify::{verify_and_heal_method, DalvikMicroEmulator, EmuValue};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

/// Returns the list of MCP tools exposed by DeDex.
pub fn tool_definitions() -> Value {
    let path_schema = json!({
        "type": "object",
        "properties": { "path": { "type": "string", "description": "Path to APK/DEX/SO file" } },
        "required": ["path"]
    });
    let class_schema = json!({
        "type": "object",
        "properties": {
            "path": { "type": "string" },
            "class": { "type": "string", "description": "Class descriptor substring filter" },
            "method": { "type": "string", "description": "Optional method name filter" }
        },
        "required": ["path"]
    });
    json!({
        "tools": [
            { "name": "dedex_inspect_package", "description": "Inspect APK/AAB manifest, permissions, v1-v4 signatures, and hybrid frameworks", "inputSchema": path_schema },
            { "name": "dedex_search_classes", "description": "Search classes across all DEX slices in an APK/DEX", "inputSchema": {
                "type": "object",
                "properties": { "path": { "type": "string" }, "query": { "type": "string" } },
                "required": ["path"]
            }},
            { "name": "dedex_decompile_class", "description": "Decompile a class with the 5-Tier Never-Fail Cascade", "inputSchema": class_schema },
            { "name": "dedex_decompile_method", "description": "Decompile a single method with tier & evidence metadata", "inputSchema": class_schema },
            { "name": "dedex_jni_xrefs", "description": "Map Java native methods to .so exports & RegisterNatives", "inputSchema": path_schema },
            { "name": "dedex_decompile_native", "description": "Lift a native .so function to NIR -> HIR C pseudocode", "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "symbol": { "type": "string" },
                    "mode": { "type": "string", "enum": ["fast", "deep", "auto"] }
                },
                "required": ["path"]
            }},
            { "name": "dedex_emulate_decrypt", "description": "Safely micro-emulate a method in the zero-capability Dalvik sandbox", "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "class": { "type": "string" },
                    "method": { "type": "string" },
                    "seed": { "type": "integer" }
                },
                "required": ["path"]
            }},
            { "name": "dedex_verify_method", "description": "Run 3-stage self-healing & differential verification on a method", "inputSchema": class_schema },
            { "name": "dedex_analyze_billing", "description": "Analyze APK/DEX subscription, billing, license verification & entitlement mechanisms with controlled sandbox testing", "inputSchema": path_schema }
        ]
    })
}

/// Runs the blocking stdio MCP server loop.
pub fn run_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<JsonRpcRequest>(trimmed) else {
            continue;
        };
        let Some(id) = req.id.clone() else {
            continue; // notification
        };

        let resp = handle_request(id, &req.method, &req.params);
        let serialized = serde_json::to_string(&resp).unwrap_or_default();
        writeln!(stdout, "{serialized}")?;
        stdout.flush()?;
    }
    Ok(())
}

/// Dispatches a single MCP JSON-RPC request.
pub fn handle_request(id: Value, method: &str, params: &Value) -> Value {
    let resp = match method {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "dedex-mcp", "version": env!("CARGO_PKG_VERSION") }
            })),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(tool_definitions()),
            error: None,
        },
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            match dispatch_tool(name, args) {
                Ok(payload) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&payload).unwrap_or_default() }]
                    })),
                    error: None,
                },
                Err(msg) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: None,
                    error: Some(json!({ "code": -32000, "message": msg })),
                },
            }
        }
        _ => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(
                json!({ "code": -32601, "message": format!("Method not found: {method}") }),
            ),
        },
    };
    serde_json::to_value(resp).unwrap_or(Value::Null)
}

fn dispatch_tool(name: &str, args: &Value) -> Result<Value, String> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument: path".to_string())?;
    let source = ByteSource::from_file(Path::new(path)).map_err(|e| e.to_string())?;
    let bytes = source.as_bytes();
    let budget = BudgetConfig::default();

    match name {
        "dedex_inspect_package" => {
            let zip = LenientZip::parse(bytes).map_err(|e| e.to_string())?;
            let sigs = inspect_signatures(bytes, &zip).ok();
            let manifest = zip
                .find_entry("AndroidManifest.xml")
                .and_then(|e| zip.read_entry(e, &budget).ok())
                .and_then(|raw| decode_axml(&raw).ok());
            let hybrid = inspect_hybrid_apk(&zip, &budget);
            Ok(json!({ "manifest": manifest, "signatures": sigs, "hybrid": hybrid }))
        }
        "dedex_search_classes" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let zip = LenientZip::parse(bytes).map_err(|e| e.to_string())?;
            let mut matches = Vec::new();
            for entry in zip.dex_entries() {
                if let Ok(raw) = zip.read_entry(entry, &budget) {
                    if let Ok(dex) = DexFile::parse(&raw) {
                        for i in 0..dex.class_count() {
                            if let Ok(c) = dex.class_outline(i) {
                                if c.descriptor.contains(query) {
                                    matches.push(c.descriptor);
                                }
                            }
                        }
                    }
                }
            }
            Ok(json!({ "matches": matches }))
        }
        "dedex_decompile_class" | "dedex_decompile_method" | "dedex_verify_method" => {
            let class_filter = args.get("class").and_then(Value::as_str).unwrap_or("");
            let method_filter = args.get("method").and_then(Value::as_str);
            let zip = LenientZip::parse(bytes).map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for entry in zip.dex_entries() {
                if let Ok(raw) = zip.read_entry(entry, &budget) {
                    if let Ok(dex) = DexFile::parse(&raw) {
                        for i in 0..dex.class_count() {
                            if let Ok(outline) = dex.class_outline(i) {
                                if outline.descriptor.contains(class_filter) {
                                    let mut cls = decompile_class(&dex, &outline, &budget);
                                    if let Some(mf) = method_filter {
                                        cls.methods.retain(|m| m.data.name.contains(mf));
                                    }
                                    if name == "dedex_verify_method" {
                                        cls.methods = cls
                                            .methods
                                            .into_iter()
                                            .map(|m| verify_and_heal_method(m, None))
                                            .collect();
                                    }
                                    if !cls.methods.is_empty() || method_filter.is_none() {
                                        out.push(cls);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(json!({ "classes": out }))
        }
        "dedex_jni_xrefs" => {
            let zip = LenientZip::parse(bytes).map_err(|e| e.to_string())?;
            let dex_bufs: Vec<Vec<u8>> = zip
                .dex_entries()
                .into_iter()
                .filter_map(|e| zip.read_entry(e, &budget).ok())
                .collect();
            let lib_bufs: Vec<(String, Vec<u8>)> = zip
                .native_lib_entries()
                .into_iter()
                .filter_map(|e| zip.read_entry(e, &budget).ok().map(|b| (e.name.clone(), b)))
                .collect();
            let dex_parsed: Vec<DexFile<'_>> = dex_bufs
                .iter()
                .filter_map(|b| DexFile::parse(b).ok())
                .collect();
            let dex_refs: Vec<&DexFile<'_>> = dex_parsed.iter().collect();
            let lib_parsed: Vec<(String, ElfFile<'_>)> = lib_bufs
                .iter()
                .filter_map(|(n, b)| ElfFile::parse(b).ok().map(|e| (n.clone(), e)))
                .collect();
            let lib_refs: Vec<(&str, &ElfFile<'_>)> =
                lib_parsed.iter().map(|(n, e)| (n.as_str(), e)).collect();
            Ok(json!({ "xrefs": resolve_jni_xrefs(&dex_refs, &lib_refs) }))
        }
        "dedex_decompile_native" => {
            let fn_name = args.get("symbol").and_then(Value::as_str).unwrap_or("");
            let mode = match args.get("mode").and_then(Value::as_str) {
                Some("fast") => NativeLiftMode::Fast,
                Some("deep") => NativeLiftMode::Deep,
                _ => NativeLiftMode::AutoCascade,
            };
            let elf = ElfFile::parse(bytes).map_err(|e| e.to_string())?;
            let results: Vec<_> = elf
                .dynamic_symbols
                .iter()
                .filter(|s| s.is_defined && s.is_function && s.name.contains(fn_name))
                .map(|s| decompile_native_symbol_with_mode(&elf, s, None, &budget, mode))
                .collect();
            Ok(json!({ "functions": results }))
        }
        "dedex_emulate_decrypt" => {
            let class_filter = args.get("class").and_then(Value::as_str).unwrap_or("");
            let method_filter = args.get("method").and_then(Value::as_str).unwrap_or("");
            let seed = args.get("seed").and_then(Value::as_i64).unwrap_or(0);
            let zip = LenientZip::parse(bytes).map_err(|e| e.to_string())?;
            let emu = DalvikMicroEmulator::default();
            for entry in zip.dex_entries() {
                if let Ok(raw) = zip.read_entry(entry, &budget) {
                    if let Ok(dex) = DexFile::parse(&raw) {
                        for i in 0..dex.class_count() {
                            if let Ok(outline) = dex.class_outline(i) {
                                if !outline.descriptor.contains(class_filter) {
                                    continue;
                                }
                                for m in outline
                                    .direct_methods
                                    .iter()
                                    .chain(outline.virtual_methods.iter())
                                {
                                    let mname = dex
                                        .method_ref(m.method_idx)
                                        .map(|mr| mr.name)
                                        .unwrap_or_default();
                                    if mname.contains(method_filter) && m.code_off != 0 {
                                        if let Ok(ci) = dex.code_item(m.code_off) {
                                            let insns = decode_instructions(
                                                &ci.insns,
                                                budget.max_instructions,
                                            );
                                            let outcome = emu
                                                .execute(&insns, &[(0, EmuValue::Int(seed))])
                                                .map_err(|e| e.to_string())?;
                                            return Ok(json!({
                                                "class": outline.descriptor,
                                                "method": mname,
                                                "outcome": outcome
                                            }));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err("no matching method with code_item found".to_string())
        }
        "dedex_analyze_billing" => {
            let zip = LenientZip::parse(bytes).map_err(|e| e.to_string())?;
            let manifest = zip
                .find_entry("AndroidManifest.xml")
                .and_then(|e| zip.read_entry(e, &budget).ok())
                .and_then(|raw| decode_axml(&raw).ok());
            let dex_bufs: Vec<Vec<u8>> = zip
                .dex_entries()
                .into_iter()
                .filter_map(|e| zip.read_entry(e, &budget).ok())
                .collect();
            let parsed_dex: Vec<DexFile<'_>> = dex_bufs
                .iter()
                .filter_map(|b| DexFile::parse(b).ok())
                .collect();
            let dex_refs: Vec<&DexFile<'_>> = parsed_dex.iter().collect();
            let report = analyze_billing_and_entitlements(manifest.as_ref(), &dex_refs, &budget);
            Ok(json!(report))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_initialize_and_tools_list() {
        let init = handle_request(json!(1), "initialize", &Value::Null);
        assert!(init.get("result").is_some());
        let list = handle_request(json!(2), "tools/list", &Value::Null);
        let tools = list["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 9);
    }
}

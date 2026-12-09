//! Load the DWARF an ELF carries in its own sections before a decompile,
//! as Ghidra applies it on import.
//!
//! The probe reads the ELF header and section headers of the stored
//! snapshot and looks up `.debug_info` by name; nothing else is read for a
//! binary without debug info. A binary with it is imported once through the
//! ordinary debug-info import (`load_debug_info`, source `debug_info`,
//! identity `same_file`): what is applied is observed metadata of the
//! binary's own bytes, never inferred. The snapshot is the store's verified
//! copy, so no path outside the store is opened.
//!
//! An import of the binary's own DWARF (automatic or `types-load`) writes a
//! marker ([`MARKER_KEY`] of `type.config`) in the same revision. Removing
//! the imported entries (`types-remove --debug-file`) leaves the marker, so
//! a later decompile does not import them again; an explicit `types-load`
//! does.

use std::{fs::File, path::Path};

use object::{Object, ObjectSection, SectionKind};
use serde_json::{Value, json};

use super::{debug, store as type_store};
use crate::{
    annotations::{self, AnnotationSet, Source, tools::Writer},
    onecall::Session,
    store,
};

/// Author recorded on an automatic import.
pub const AUTHOR: &str = "zword debug-info auto-load";
/// The `type.config` key an automatic import writes.
pub const MARKER_KEY: &str = "auto_debug_info";
/// What the probe and the import observe.
const SOURCE: &str =
    "observed: the DWARF sections of the binary itself (identity same_file); nothing is inferred";

/// Does the file at `path` carry DWARF of its own: an ELF with a
/// `.debug_info` section holding bytes? Reads the headers only.
pub fn has_embedded_dwarf(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let cache = object::read::ReadCache::new(file);
    let Ok(object) = object::File::parse(&cache) else {
        return false;
    };
    if object.format() != object::BinaryFormat::Elf {
        return false;
    }
    object
        .section_by_name(".debug_info")
        .is_some_and(|section| {
            section.size() > 0 && section.kind() != SectionKind::UninitializedData
        })
}

/// The block an opted-out decompile reports.
pub fn disabled(reason: &str) -> Value {
    json!({"state": "disabled", "reason": reason})
}

/// The DWARF debug-file record imported for this binary that matched it
/// (its own sections, or a separate file of the same build ID), and
/// whether only forced imports are recorded.
fn imported(set: &AnnotationSet) -> (Option<Value>, bool) {
    let mut forced = false;
    for (sha256, entry) in set.kind(type_store::DEBUG_FILE) {
        let value = &entry.value;
        if value["format"] != "dwarf" {
            continue;
        }
        let result = value["match"]["result"].as_str().unwrap_or("");
        if result == "same_file" || result == "match" {
            return (
                Some(json!({
                    "sha256": sha256,
                    "path_basename": value["path"],
                    "match": result,
                    "partial": value["partial"],
                })),
                false,
            );
        }
        forced = true;
    }
    (None, forced)
}

/// Find and load the DWARF of the session's ELF before a decompile. `None`
/// when the binary carries none (or is not an ELF): the reply then has no
/// block, as before. Never fails the caller: a failure is state `failed`.
pub fn auto_load(session: &Session<'_>) -> Option<Value> {
    let snapshot = store::open_snapshot(session.root, session.binary_id).ok()?;
    if !has_embedded_dwarf(&snapshot) {
        return None;
    }
    Some(load(session).unwrap_or_else(|error| {
        json!({
            "state": "failed",
            "format": "dwarf",
            "reason": format!("{error:#}"),
        })
    }))
}

fn load(session: &Session<'_>) -> anyhow::Result<Value> {
    let mut block = json!({
        "format": "dwarf",
        "path": "(the binary itself)",
        "source": SOURCE,
    });
    let set = annotations::load(session.root, session.binary_id)?;
    match imported(&set) {
        (Some(row), _) => {
            block["state"] = json!("loaded");
            block["already_loaded"] = json!(true);
            block["debug_file"] = row;
            return Ok(block);
        }
        (None, true) => {
            block["state"] = json!("skipped");
            block["reason"] = json!(
                "a debug file of another identity is already imported (forced); it is not replaced automatically. types-load imports the binary's own DWARF."
            );
            return Ok(block);
        }
        (None, false) => {}
    }
    if set.get(type_store::CONFIG, MARKER_KEY).is_some() {
        block["state"] = json!("removed");
        block["reason"] = json!(
            "the binary's DWARF was loaded automatically and its entries were removed since; it is not loaded again. types-load (load_debug_info) imports it again."
        );
        return Ok(block);
    }
    drop(set);
    let writer = Writer {
        by: Source::Agent,
        author: Some(AUTHOR.to_owned()),
        expected_revision: None,
    };
    let answer = debug::load_debug_info(session, &debug::Load::default(), &writer)?;
    let status = answer["status"].as_str().unwrap_or("failed");
    block["state"] = json!(match status {
        "applied" | "partial" | "unchanged" => "loaded",
        "not_found" => "not_found",
        "unsupported" => "unsupported",
        _ => "failed",
    });
    block["import"] = json!({
        "status": status,
        "revision": answer["revision"],
        "imported": answer["imported"],
        "sha256": answer["debug_file"]["sha256"],
        "match": answer["debug_file"]["match"],
        "partial": answer["debug_file"]["partial"],
        "problem_count": answer["debug_file"]["problem_count"],
        "provenance": type_store::DEBUG_INFO,
    });
    if block["state"] != "loaded" {
        block["reason"] = answer["message"]
            .as_str()
            .or(answer["reason"].as_str())
            .map_or(Value::Null, |text| json!(text));
    }
    Ok(block)
}

/// The block as a reply shows it: whole for detail full; for brief, the
/// state, the file and the reason, with the import's status and counts.
pub fn shown(block: Value, brief: bool) -> Value {
    if !brief {
        return block;
    }
    let Value::Object(map) = &block else {
        return block;
    };
    let mut out = serde_json::Map::new();
    for key in ["state", "format", "path", "already_loaded", "reason"] {
        if let Some(value) = map.get(key) {
            out.insert(key.to_owned(), value.clone());
        }
    }
    if let Some(import) = map.get("import") {
        out.insert("import_status".to_owned(), import["status"].clone());
        out.insert("imported".to_owned(), import["imported"].clone());
    }
    Value::Object(out)
}

//! Import and export against a store, on the native fixtures.
//!
//! The IDA files here are hand-written from IDA's documented syntax, not
//! produced by IDA.

use std::{collections::BTreeMap, path::Path};

use serde_json::{Value, json};

use super::{cli, model::Format, *};
use crate::{
    annotations::{self, Edit, WriteOptions},
    onecall::Session,
    strings::{fixtures, import_fixture},
};

/// The ELF fixture: base 0x400000, `main` at 0x400100, `helper` at
/// 0x400110, `.rodata` at 0x600200, `.data` at 0x700280.
fn elf_store(name: &str) -> (fixtures::Scratch, String) {
    let scratch = fixtures::Scratch::new(name);
    let binary_id = import_fixture(&scratch.0, &fixtures::elf64());
    (scratch, binary_id)
}

/// The ELF fixture imported through a local path, so the store's path cache
/// records the file name the input had.
fn named_elf_store(name: &str, file_name: &str) -> (fixtures::Scratch, String) {
    let scratch = fixtures::Scratch::new(name);
    let path = scratch.0.join(file_name);
    std::fs::write(&path, fixtures::elf64()).unwrap();
    let target = crate::onecall::import_path(&scratch.0, &path, 1 << 20).unwrap();
    (scratch, target.binary_id)
}

/// The PE fixture (base 0x140000000) imported through a local path, which
/// also writes its PE resource link record.
fn named_pe_store(name: &str, file_name: &str) -> (fixtures::Scratch, String) {
    let scratch = fixtures::Scratch::new(name);
    let path = scratch.0.join(file_name);
    std::fs::write(&path, fixtures::pe64()).unwrap();
    let target = crate::onecall::import_path(&scratch.0, &path, 1 << 20).unwrap();
    (scratch, target.binary_id)
}

fn with_session<T>(root: &Path, binary_id: &str, run: impl FnOnce(&Session<'_>) -> T) -> T {
    let open = || {
        let snapshot = store::open_snapshot(root, binary_id)?;
        let image = crate::lookup::open_image(&snapshot, |path| {
            crate::native_view::ImageSource::resolve_in_store(root, path)
        })?;
        Ok((snapshot, image))
    };
    let session = Session::new(root, binary_id, &open);
    run(&session)
}

fn import_text(root: &Path, binary_id: &str, text: &str, options: &ImportOptions) -> Value {
    with_session(root, binary_id, |session| {
        import(
            session,
            &Input::Text {
                name: "fixture",
                bytes: text.as_bytes(),
            },
            options,
        )
        .unwrap()
    })
}

/// The set without import records, as `(kind, key) -> value`.
fn entries(root: &Path, binary_id: &str) -> BTreeMap<(String, String), Value> {
    annotations::load(root, binary_id)
        .unwrap()
        .iter()
        .filter(|(kind, _, _)| *kind != ORIGIN)
        .map(|(kind, key, entry)| ((kind.to_owned(), key.to_owned()), entry.value.clone()))
        .collect()
}

const IDC: &str = r#"// Hand-written IDC in IDA's documented syntax (not produced by IDA).
// Imagebase    : 400000
#include <idc.idc>
static main(void) {
	set_name	(0X400100,	"start_parser");
	set_name	(0X400110,	"helper");
	set_name	(0X400120,	"sub_400120");
	set_name	(0X600200,	"g_greeting");
	set_name	(0X600210,	"bad name with spaces");
	set_cmt	(0X400100,	"loads the \"greeting\"",	0);
	set_cmt	(0X400100,	"called once",	1);
	set_func_cmt	(0X400100,	"Entry of the parser.",	0);
	add_func	(0X400120,	0X400129);
	SetType	(0X400100,	"int __cdecl start_parser(void);");
	SetType	(0X600200,	"char g_greeting[14];");
	op_hex	(0X400100,	1);
}
"#;

#[test]
fn an_idc_import_is_one_revision_of_import_annotations() {
    let (scratch, binary_id) = elf_store("interop-idc");
    let root = &scratch.0;
    let dry = import_text(
        root,
        &binary_id,
        IDC,
        &ImportOptions {
            dry_run: true,
            ..Default::default()
        },
    );
    assert_eq!(dry["status"], "dry_run", "{dry:#}");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    assert_eq!(dry["format"]["id"], "idc");
    assert_eq!(dry["format"]["detected"], true);
    let applied = import_text(root, &binary_id, IDC, &ImportOptions::default());
    assert_eq!(applied["status"], "applied", "{applied:#}");
    assert_eq!(applied["revision"], 1);
    assert_eq!(applied["would_write"], Value::Null);
    assert_eq!(applied["written"], dry["would_write"]);
    let skipped = &applied["skipped"];
    assert_eq!(skipped["generated"], 1, "{applied:#}");
    assert_eq!(skipped["invalid"], 1);
    assert_eq!(
        skipped["same_as_observed"], 1,
        "helper is the symbol table's name"
    );
    let set = annotations::load(root, &binary_id).unwrap();
    let author = applied["author"].as_str().unwrap().to_owned();
    assert!(author.starts_with("import:idc:"));
    let name = set.get(FUNCTION_NAME, "0x400100").unwrap();
    assert_eq!(name.value, "start_parser");
    assert_eq!(name.author.as_deref(), Some(author.as_str()));
    assert_eq!(
        set.get(GLOBAL_NAME, "0x600200").unwrap().value,
        "g_greeting"
    );
    assert_eq!(
        set.get(ADDRESS_COMMENT, "0x400100").unwrap().value,
        "loads the \"greeting\"\ncalled once"
    );
    assert_eq!(
        set.get(FUNCTION_COMMENT, "0x400100").unwrap().value,
        "Entry of the parser."
    );
    assert_eq!(
        set.get(PROTOTYPE, "0x400100").unwrap().value["c"],
        "int __cdecl start_parser(void);"
    );
    assert_eq!(
        set.get(DATA_TYPE, "0x600200").unwrap().value["c"],
        "char g_greeting[14];"
    );
    assert_eq!(
        set.get(FUNCTION, "0x400120").unwrap().value,
        json!({"end": "0x400129", "from": "idc"})
    );
    let origin = set.kind(ORIGIN).next().unwrap().1;
    assert_eq!(origin.value["format"], "idc");
    assert_eq!(origin.value["sha256"].as_str().unwrap().len(), 64);
    // The same file again changes nothing.
    let again = import_text(root, &binary_id, IDC, &ImportOptions::default());
    assert_eq!(again["status"], "unchanged", "{again:#}");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 1);
}

#[test]
fn addresses_are_moved_to_the_image_base_and_the_move_is_reported() {
    let (scratch, binary_id) = elf_store("interop-rebase");
    let root = &scratch.0;
    // A Ghidra export of the same file loaded at 0x100000 (as Ghidra loads
    // position-independent ELF files).
    let xml = format!(
        r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="fixture" IMAGE_BASE="100000">
  <MEMORY_MAP><MEMORY_SECTION NAME=".text" START_ADDR="100100" LENGTH="0x40" PERMISSIONS="rx"/></MEMORY_MAP>
  <COMMENTS><COMMENT ADDRESS="100107" TYPE="end-of-line">the greeting</COMMENT></COMMENTS>
  <PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{binary_id}"/></PROPERTIES>
  <SYMBOL_TABLE><SYMBOL ADDRESS="100100" NAME="parse_all" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
  <FUNCTIONS><FUNCTION ENTRY_POINT="100100" NAME="parse_all" LIBRARY_FUNCTION="n"><ADDRESS_RANGE START="100100" END="100107"/></FUNCTION></FUNCTIONS>
</PROGRAM>"#
    );
    let applied = import_text(root, &binary_id, &xml, &ImportOptions::default());
    assert_eq!(applied["status"], "applied", "{applied:#}");
    assert_eq!(applied["addresses"]["delta"], "0x300000");
    assert_eq!(applied["addresses"]["rebased"], true);
    assert_eq!(applied["verification"]["recorded_sha256"], "match");
    assert_eq!(applied["verification"]["sections"]["matched"], 1);
    assert_eq!(applied["functions"]["matched_zword"], 1);
    let set = annotations::load(root, &binary_id).unwrap();
    assert_eq!(
        set.get(FUNCTION_NAME, "0x400100").unwrap().value,
        "parse_all"
    );
    assert_eq!(
        set.get(ADDRESS_COMMENT, "0x400107").unwrap().value,
        "the greeting"
    );
    // The caller's base wins over the file's.
    let moved = import_text(
        root,
        &binary_id,
        &xml,
        &ImportOptions {
            dry_run: true,
            image_base: Some(0x400000),
            allow_other_binary: true,
            ..Default::default()
        },
    );
    assert_eq!(moved["addresses"]["base"], "argument");
    assert_eq!(moved["addresses"]["delta"], "0x0");
}

#[test]
fn a_file_of_another_binary_is_refused_unless_allowed() {
    let (scratch, binary_id) = elf_store("interop-wrong");
    let root = &scratch.0;
    let other = "ab".repeat(32);
    let text = format!("# zword-binary-id: {other}\n0000000000400100 T parse_all\n");
    let refused = import_text(root, &binary_id, &text, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["reason"], "wrong_binary");
    assert_eq!(refused["verification"]["recorded_sha256"], "mismatch");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    let allowed = import_text(
        root,
        &binary_id,
        &text,
        &ImportOptions {
            allow_other_binary: true,
            ..Default::default()
        },
    );
    assert_eq!(allowed["status"], "applied", "{allowed:#}");
    // Addresses that fall outside the image: another binary or another base.
    let far = "0000000080000000 T a\n0000000080000010 T b\n0000000080000020 D c\n";
    let refused = import_text(root, &binary_id, far, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["verification"]["addresses_outside_image"], 3);
}

#[test]
fn a_ghidra_export_of_another_program_is_refused_by_its_program_name() {
    let (scratch, binary_id) = named_elf_store("interop-program-name", "vmcrack.exe");
    let root = &scratch.0;
    // No hash, no sections, and no name at an address the image's tables
    // know: the program name is the only statement of which binary the
    // file describes.
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="serial_check" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let refused = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["reason"], "wrong_binary");
    assert_eq!(refused["verification"]["verdict"], "wrong_binary");
    assert_eq!(refused["verification"]["recorded_sha256"], "absent");
    assert_eq!(
        refused["verification"]["program_name"]["stated"],
        "keygenme.exe"
    );
    assert_eq!(
        refused["verification"]["program_name"]["input"],
        "vmcrack.exe"
    );
    assert_eq!(refused["verification"]["program_name"]["match"], false);
    assert_eq!(refused["verification"]["program_name"]["checked"], true);
    assert_eq!(refused["verification"]["program_name"]["complete"], true);
    let reason = refused["verification"]["reasons"][0].as_str().unwrap();
    assert!(
        reason.contains("keygenme.exe") && reason.contains("vmcrack.exe"),
        "{refused:#}"
    );
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains("keygenme.exe"), "{message}");
    assert!(message.contains("vmcrack.exe"), "{message}");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    // The escape hatch imports the file as it does any wrong_binary.
    let allowed = import_text(
        root,
        &binary_id,
        xml,
        &ImportOptions {
            allow_other_binary: true,
            ..Default::default()
        },
    );
    assert_eq!(allowed["status"], "applied", "{allowed:#}");
    let set = annotations::load(root, &binary_id).unwrap();
    let imported = set
        .get(FUNCTION_NAME, "0x400120")
        .or_else(|| set.get(GLOBAL_NAME, "0x400120"))
        .unwrap();
    assert_eq!(imported.value, "serial_check");
}

#[test]
fn a_matching_program_name_stays_unverified_and_a_matching_hash_stays_same_binary() {
    let (scratch, binary_id) = named_elf_store("interop-program-match", "preview.exe");
    let root = &scratch.0;
    let xml = |name: &str, properties: &str| {
        format!(
            r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="{name}" IMAGE_BASE="400000">
  {properties}
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#
        )
    };
    // The program name agrees: no stronger verdict than today's.
    let matching = import_text(
        root,
        &binary_id,
        &xml("preview.exe", ""),
        &ImportOptions::default(),
    );
    assert_eq!(matching["status"], "applied", "{matching:#}");
    assert_eq!(
        matching["verification"]["verdict"], "unverified",
        "{matching:#}"
    );
    assert_eq!(
        matching["verification"]["program_name"]["stated"],
        "preview.exe"
    );
    assert_eq!(
        matching["verification"]["program_name"]["input"],
        "preview.exe"
    );
    assert_eq!(matching["verification"]["program_name"]["match"], true);
    // A matching hash is positive evidence: same_binary, whatever the
    // stated program name says.
    let (hashed_scratch, hashed_id) = named_elf_store("interop-program-hash", "preview.exe");
    let properties = format!(
        r#"<PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{hashed_id}"/></PROPERTIES>"#
    );
    let hashed = import_text(
        &hashed_scratch.0,
        &hashed_id,
        &xml("keygenme.exe", &properties),
        &ImportOptions::default(),
    );
    assert_eq!(hashed["status"], "applied", "{hashed:#}");
    assert_eq!(hashed["verification"]["recorded_sha256"], "match");
    assert_eq!(
        hashed["verification"]["verdict"], "same_binary",
        "{hashed:#}"
    );
    // The hash already decided the file: the name is reported, not checked.
    assert_eq!(
        hashed["verification"]["program_name"]["stated"],
        "keygenme.exe"
    );
    assert_eq!(hashed["verification"]["program_name"]["match"], Value::Null);
    assert_eq!(hashed["verification"]["program_name"]["checked"], false);
    assert_eq!(
        hashed["verification"]["program_name"]["complete"],
        Value::Null
    );
}

#[test]
fn one_disagreeing_observed_name_does_not_block_the_program_name_check() {
    let (scratch, binary_id) = named_elf_store("interop-program-compared", "vmcrack.exe");
    let root = &scratch.0;
    // 0x400100 is `main` in the image's tables; one compared name is not
    // enough to decide the file either way, so the mismatching program
    // name decides it.
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400100" NAME="serial_check" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let refused = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["reason"], "wrong_binary");
    assert_eq!(refused["verification"]["observed_names"]["compared"], 1);
    assert_eq!(refused["verification"]["observed_names"]["agree"], 0);
    assert_eq!(
        refused["verification"]["program_name"]["input"],
        "vmcrack.exe"
    );
    assert_eq!(refused["verification"]["program_name"]["match"], false);
}

#[test]
fn any_recorded_name_of_the_same_bytes_matches_the_program_name() {
    let (scratch, binary_id) = named_elf_store("interop-program-copy", "vmcrack.exe");
    let root = &scratch.0;
    // The same bytes imported again under another local name are the same
    // binary: either recorded name is evidence of it.
    std::fs::write(root.join("copy.bin"), fixtures::elf64()).unwrap();
    let target = crate::onecall::import_path(root, &root.join("copy.bin"), 1 << 20).unwrap();
    assert_eq!(target.binary_id, binary_id);
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="vmcrack.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let reply = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["verification"]["verdict"], "unverified", "{reply:#}");
    assert_eq!(reply["verification"]["program_name"]["match"], true);
    // The reply names the recorded name the file's name matched, not the
    // newest copy.
    assert_eq!(
        reply["verification"]["program_name"]["input"],
        "vmcrack.exe"
    );
}

#[test]
fn enough_agreeing_names_keep_same_binary_whatever_the_program_name() {
    let (scratch, binary_id) = named_elf_store("interop-program-agree", "vmcrack.exe");
    let root = &scratch.0;
    // Eight names at an address the image calls `main` decide same_binary;
    // one name elsewhere gives the import something to write.
    let mut symbols = String::new();
    for _ in 0..8 {
        symbols.push_str(r#"<SYMBOL ADDRESS="400100" NAME="main" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>"#);
    }
    symbols.push_str(r#"<SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>"#);
    let xml = format!(
        r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE>{symbols}</SYMBOL_TABLE>
</PROGRAM>"#
    );
    let reply = import_text(root, &binary_id, &xml, &ImportOptions::default());
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["verification"]["observed_names"]["compared"], 8);
    assert_eq!(reply["verification"]["observed_names"]["agree"], 8);
    assert_eq!(reply["verification"]["verdict"], "same_binary", "{reply:#}");
    assert_eq!(reply["verification"]["program_name"]["checked"], false);
    assert_eq!(reply["verification"]["program_name"]["match"], Value::Null);
}

#[test]
fn an_export_without_a_program_name_keeps_its_verdict() {
    let (scratch, binary_id) = named_elf_store("interop-program-absent", "vmcrack.exe");
    let root = &scratch.0;
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let reply = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["verification"]["verdict"], "unverified", "{reply:#}");
    assert_eq!(reply["verification"]["program_name"]["stated"], Value::Null);
    assert_eq!(reply["verification"]["program_name"]["input"], Value::Null);
    assert_eq!(reply["verification"]["program_name"]["match"], Value::Null);
    assert_eq!(reply["verification"]["program_name"]["checked"], false);
    assert_eq!(reply["verification"]["program_name"]["note"], Value::Null);
}

#[test]
fn a_program_name_is_not_checked_when_the_input_name_is_unknown() {
    // The fixture was imported by content, not through a path: the store
    // records no input file name, so there is nothing to compare with.
    let (scratch, binary_id) = elf_store("interop-program-unknown");
    let root = &scratch.0;
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let reply = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["verification"]["verdict"], "unverified", "{reply:#}");
    assert_eq!(
        reply["verification"]["program_name"]["stated"],
        "keygenme.exe"
    );
    assert_eq!(reply["verification"]["program_name"]["input"], Value::Null);
    assert_eq!(reply["verification"]["program_name"]["match"], Value::Null);
    // The check ran and every record was read: no recorded name exists.
    assert_eq!(reply["verification"]["program_name"]["checked"], true);
    assert_eq!(reply["verification"]["program_name"]["complete"], true);
}

#[test]
fn the_pe_resource_record_names_the_input_when_the_path_cache_is_gone() {
    let (scratch, binary_id) = named_pe_store("interop-program-pe", "vmcrack.exe");
    let root = &scratch.0;
    // The image's first import from a path kept its name in the PE
    // resource link record; drop the path cache so only that record can
    // answer.
    std::fs::remove_dir_all(root.join("path-cache")).unwrap();
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="140000000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="140002000" NAME="serial_check" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let refused = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["reason"], "wrong_binary");
    assert_eq!(
        refused["verification"]["program_name"]["input"],
        "vmcrack.exe"
    );
    assert_eq!(refused["verification"]["program_name"]["match"], false);
}

#[test]
fn names_are_compared_with_the_images_own_names() {
    let observed = vec![("_main", None), ("?f@@YAXXZ", Some("void f(void)"))];
    assert!(names_agree("main", &observed));
    assert!(names_agree("ns::main", &observed));
    assert!(names_agree("void f(void)", &observed));
    assert!(!names_agree("parse", &observed));
    assert!(is_generated("sub_401000"));
    assert!(is_generated("FUN_00401000"));
    assert!(is_generated("s_Hello_world_00402010"));
    assert!(is_generated("DAT_140001000"));
    assert!(!is_generated("sub_parser"));
    assert!(!is_generated("s_table"));
    assert!(is_generated_prototype(
        "undefined __fastcall FUN_140001008(undefined8 param_1)"
    ));
    assert!(!is_generated_prototype("int parse(char *text)"));
    assert_eq!(
        program_names_match("vmcrack.exe", "VMCRACK.dll"),
        Some(true)
    );
    assert_eq!(program_names_match("preview", "preview.bin"), Some(true));
    assert_eq!(
        program_names_match("keygenme.EXE", "vmcrack.exe"),
        Some(false)
    );
    assert_eq!(
        program_names_match("/tmp/keygenme.exe", "keygenme"),
        Some(true)
    );
    assert_eq!(program_names_match("CAFÉ.EXE", "café.exe"), Some(true));
    assert_eq!(program_names_match("Кейген.exe", "кейген.bin"), Some(true));
    assert_eq!(program_names_match("", "preview"), None);
    let (text, cleaned, cut) = clean_comment("a\r\nb\u{1}c");
    assert_eq!((text.as_str(), cleaned, cut), ("a\nb c", true, false));
    let (text, _, cut) = clean_comment(&"é".repeat(3000));
    assert!(cut && text.len() <= MAX_COMMENT_BYTES && text.is_char_boundary(text.len()));
}

#[test]
fn existing_annotations_are_kept_unless_overwrite() {
    let (scratch, binary_id) = elf_store("interop-conflict");
    let root = &scratch.0;
    annotations::apply(
        root,
        &binary_id,
        &[
            Edit::set(FUNCTION_NAME, "0x400100", "mine"),
            Edit::set(GLOBAL_NAME, "0x700280", "taken_name"),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    let text = "0000000000400100 T theirs\n0000000000600200 D taken_name\n";
    let kept = import_text(root, &binary_id, text, &ImportOptions::default());
    // The name another address has is kept with a suffix, not skipped.
    assert_eq!(kept["status"], "applied", "{kept:#}");
    assert_eq!(kept["skipped"]["conflict"], 1);
    assert!(kept["skipped"].get("name_taken").is_none(), "{kept:#}");
    assert_eq!(kept["renamed_duplicates"]["count"], 1, "{kept:#}");
    assert_eq!(
        kept["renamed_duplicates"]["entries"][0],
        json!({"address": "0x600200", "name": "taken_name", "stored_as": "taken_name_2"})
    );
    let set = annotations::load(root, &binary_id).unwrap();
    assert_eq!(set.get(FUNCTION_NAME, "0x400100").unwrap().value, "mine");
    assert_eq!(
        set.get(GLOBAL_NAME, "0x600200").unwrap().value,
        "taken_name_2"
    );
    let overwritten = import_text(
        root,
        &binary_id,
        text,
        &ImportOptions {
            overwrite: true,
            ..Default::default()
        },
    );
    assert_eq!(overwritten["status"], "applied", "{overwritten:#}");
    let set = annotations::load(root, &binary_id).unwrap();
    assert_eq!(set.get(FUNCTION_NAME, "0x400100").unwrap().value, "theirs");
    assert_eq!(
        set.get(GLOBAL_NAME, "0x700280").unwrap().value,
        "taken_name"
    );
}

fn seed(root: &Path, binary_id: &str) {
    let applied = annotations::apply(
        root,
        binary_id,
        &[
            Edit::set(FUNCTION_NAME, "0x400100", "start_parser"),
            Edit::set(FUNCTION_NAME, "0x400120", "code_marker"),
            Edit::set(GLOBAL_NAME, "0x600200", "g_greeting"),
            Edit::set(GLOBAL_NAME, "0x700280", "g_rw$quoted"),
            Edit::set(
                ADDRESS_COMMENT,
                "0x400100",
                "line one\nline two, with \"quotes\"\ttab",
            ),
            Edit::set(ADDRESS_COMMENT, "0x600210", "wide string, ünïcode"),
            Edit::set(FUNCTION_COMMENT, "0x400100", "Entry of the parser."),
            Edit::set(
                PROTOTYPE,
                "0x400100",
                json!({"c": "int start_parser(char *text)", "from": "idc"}),
            ),
            Edit::set(
                DATA_TYPE,
                "0x600200",
                json!({"c": "char[14]", "from": "ghidra_xml"}),
            ),
            Edit::set(
                FUNCTION,
                "0x400120",
                json!({"end": "0x400129", "from": "idc"}),
            ),
            Edit::set(annotations::NOTE, "summary", "a note\nover two lines"),
            Edit::set(annotations::TAG, "reviewed", true),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    assert!(
        matches!(applied, annotations::Applied::Applied { .. }),
        "{applied:?}"
    );
}

fn export_text(root: &Path, binary_id: &str, format: Format) -> (Value, String) {
    with_session(root, binary_id, |session| {
        cli::render(session, format, "ZwordAnnotations").unwrap()
    })
}

#[test]
fn csv_symbols_and_map_exports_import_back_to_the_same_set() {
    let (scratch, binary_id) = elf_store("interop-roundtrip-a");
    let root = &scratch.0;
    seed(root, &binary_id);
    let carried = |entries: BTreeMap<(String, String), Value>, kinds: &[&str]| {
        entries
            .into_iter()
            .filter(|((kind, _), _)| kinds.contains(&kind.as_str()))
            .map(|(key, mut value)| {
                // `from` names the format an entry was read from.
                if let Some(object) = value.as_object_mut() {
                    object.remove("from");
                }
                (key, value)
            })
            .collect::<BTreeMap<_, _>>()
    };
    let all = [
        FUNCTION_NAME,
        GLOBAL_NAME,
        ADDRESS_COMMENT,
        FUNCTION_COMMENT,
        PROTOTYPE,
        DATA_TYPE,
        FUNCTION,
    ];
    let names = [FUNCTION_NAME, GLOBAL_NAME];
    for (format, kinds) in [
        (Format::Csv, &all[..]),
        (Format::Symbols, &names[..]),
        (Format::Map, &names[..]),
    ] {
        let (reply, text) = export_text(root, &binary_id, format);
        assert_eq!(reply["status"], "complete", "{reply:#}");
        assert_eq!(reply["not_exported"]["tag"], 1, "{reply:#}");
        let (fresh, fresh_id) = elf_store(&format!("interop-roundtrip-{}", format.id()));
        assert_eq!(fresh_id, binary_id);
        let imported = import_text(&fresh.0, &fresh_id, &text, &ImportOptions::default());
        assert_eq!(
            imported["status"],
            "applied",
            "{}: {imported:#}\n{text}",
            format.id()
        );
        assert_eq!(imported["format"]["id"], format.id());
        assert_eq!(imported["verification"]["recorded_sha256"], "match");
        assert_eq!(
            carried(entries(&fresh.0, &fresh_id), kinds),
            carried(entries(root, &binary_id), kinds),
            "{}\n{text}",
            format.id()
        );
    }
}

#[test]
fn an_imported_type_is_not_written_back_in_zwords_rendering() {
    let (scratch, binary_id) = elf_store("interop-export-imported");
    let root = &scratch.0;
    let xml = format!(
        r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="fixture" IMAGE_BASE="400000">
  <PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{binary_id}"/></PROPERTIES>
  <FUNCTIONS><FUNCTION ENTRY_POINT="400100" NAME="FUN_00400100" LIBRARY_FUNCTION="n">
    <TYPEINFO_CMT>uint __fastcall FUN_00400100(char * text)</TYPEINFO_CMT>
  </FUNCTION></FUNCTIONS>
</PROGRAM>"#
    );
    let applied = import_text(root, &binary_id, &xml, &ImportOptions::default());
    assert_eq!(applied["status"], "applied", "{applied:#}");
    assert_eq!(applied["types"]["prototypes"]["promoted"], 1, "{applied:#}");
    let set = annotations::load(root, &binary_id).unwrap();
    let saved = set.get("type.function_signature", "0x400100").unwrap();
    assert_eq!(saved.value["source"], "imported");
    assert_eq!(
        saved.value["name"],
        Value::Null,
        "FUN_ is Ghidra's own name"
    );
    assert_eq!(saved.value["decl"], "uint __fastcall f(char *text)");
    for format in [Format::GhidraScript, Format::IdaPython, Format::Csv] {
        let (reply, text) = export_text(root, &binary_id, format);
        assert_eq!(
            reply["not_exported"]["type.function_signature:imported"], 1,
            "{reply:#}"
        );
        assert_eq!(
            reply["not_exported"]["type.typedef:imported"], 1,
            "{reply:#}"
        );
        assert!(
            reply["not_exported_why"]["type.function_signature:imported"]
                .as_str()
                .unwrap()
                .contains("interop.prototype"),
            "{reply:#}"
        );
        // The other tool's own text goes back, not a placeholder name.
        assert!(
            text.contains("uint __fastcall FUN_00400100(char * text)"),
            "{}\n{text}",
            format.id()
        );
        assert!(!text.contains(" f(char"), "{}\n{text}", format.id());
    }
    // A text-only import of the same file stores the same prototype text.
    let (fresh, fresh_id) = elf_store("interop-export-imported-text");
    let text_only = import_text(
        &fresh.0,
        &fresh_id,
        &xml,
        &ImportOptions {
            types: TypesMode::Text,
            ..Default::default()
        },
    );
    assert_eq!(text_only["types"]["mode"], "text", "{text_only:#}");
    let plain = annotations::load(&fresh.0, &fresh_id).unwrap();
    assert!(plain.get("type.function_signature", "0x400100").is_none());
    assert_eq!(
        plain.get(PROTOTYPE, "0x400100").unwrap().value,
        set.get(PROTOTYPE, "0x400100").unwrap().value
    );
    assert_eq!(
        export_text(&fresh.0, &fresh_id, Format::Csv)
            .1
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>(),
        export_text(root, &binary_id, Format::Csv)
            .1
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>(),
        "the export is the same with and without the saved type"
    );
}

#[test]
fn script_exports_carry_every_entry_and_check_the_input() {
    let (scratch, binary_id) = elf_store("interop-scripts");
    let root = &scratch.0;
    seed(root, &binary_id);
    // Entries of the types track (its schema: declaration text in `decl`).
    annotations::apply(
        root,
        &binary_id,
        &[
            Edit::set(
                "type.function_signature",
                "0x400120",
                json!({"source": "declared", "decl": "void code_marker(void)", "params": []}),
            ),
            Edit::set(
                "type.global",
                "0x700280",
                json!({"source": "declared", "type": "char[10]", "decl": "char g_rw[10]"}),
            ),
            Edit::set(
                "type.struct",
                "point",
                json!({"decl": "struct point { int x; };"}),
            ),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    let (reply, python) = export_text(root, &binary_id, Format::IdaPython);
    assert_eq!(reply["written"]["type.*"], 2, "{reply:#}");
    assert_eq!(reply["not_exported"]["type.struct"], 1, "{reply:#}");
    assert!(python.contains("(0x400120, \"void code_marker(void)\"),"));
    assert!(python.contains("(0x700280, \"char g_rw[10]\"),"));
    assert_eq!(reply["written"][FUNCTION_NAME], 2, "{reply:#}");
    assert_eq!(reply["not_exported"]["note"], 1);
    assert!(python.contains(&format!("ZWORD_BINARY_ID = \"{binary_id}\"")));
    assert!(python.contains("ZWORD_IMAGE_BASE = 0x400000"));
    assert!(python.contains("(0x400100, \"start_parser\", True),"));
    assert!(python.contains("(0x700280, \"g_rw$quoted\", False),"));
    assert!(python.contains("(0x400120, 0x400129),"));
    assert!(python.contains("(0x600210, \"wide string, ünïcode\"),"));
    assert!(python.contains("# note summary:\n# a note\n# over two lines"));
    let (reply, java) = export_text(root, &binary_id, Format::GhidraScript);
    assert_eq!(reply["save_as"], "ZwordAnnotations.java");
    assert!(java.contains("public class ZwordAnnotations extends GhidraScript"));
    assert!(java.contains("static final long ZWORD_IMAGE_BASE = 0x400000L;"));
    assert!(java.contains("N\\t400100\\tstart_parser\\n"));
    assert!(java.contains("C\\t400100\\tline one\\\\nline two, with \\\"quotes\\\"\\\\ttab\\n"));
    assert!(java.contains("\\u00fc"), "non-ASCII is escaped");
    // Paging cuts at line ends and joins back to the whole.
    let (first, next) = cli::page(&java, 0, 200).unwrap();
    assert!(first.ends_with('\n') && next.is_some());
    let mut joined = first.to_owned();
    let mut offset = next;
    while let Some(at) = offset {
        let (page, next) = cli::page(&java, at, 200).unwrap();
        joined.push_str(page);
        offset = next;
    }
    assert_eq!(joined, java);
    assert!(cli::page(&java, java.len() + 1, 200).is_err());
}

#[test]
fn hostile_inputs_fail_cleanly_and_write_nothing() {
    let (scratch, binary_id) = elf_store("interop-hostile");
    let root = &scratch.0;
    let deep = format!("<?xml version=\"1.0\"?><PROGRAM>{}", "<A>".repeat(100));
    let billion = "<?xml version=\"1.0\"?><!DOCTYPE PROGRAM [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">]><PROGRAM IMAGE_BASE=\"400000\"><COMMENTS><COMMENT ADDRESS=\"400100\" TYPE=\"end-of-line\">&c;&c;&c;</COMMENT></COMMENTS></PROGRAM>";
    let external = "<?xml version=\"1.0\"?><!DOCTYPE PROGRAM [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><PROGRAM><COMMENTS><COMMENT ADDRESS=\"400100\" TYPE=\"end-of-line\">&x;</COMMENT></COMMENTS></PROGRAM>";
    let garbage: String = (0..20_000u32)
        .map(|i| char::from(b'!' + (i % 90) as u8))
        .collect();
    for (text, format) in [
        (deep.as_str(), None),
        ("<?xml version=\"1.0\"?><PROGRAM><SYMBOL", None),
        ("set_name(0x400100, \"never closed", Some(Format::Idc)),
        (garbage.as_str(), None),
        ("\u{0}\u{1}\u{2}", Some(Format::Map)),
        ("", Some(Format::Csv)),
    ] {
        let reply = import_text(
            root,
            &binary_id,
            text,
            &ImportOptions {
                format,
                ..Default::default()
            },
        );
        assert!(
            matches!(
                reply["status"].as_str(),
                Some("failed" | "unchanged" | "rejected")
            ),
            "{reply:#}"
        );
    }
    // Entities are never expanded: the text stays as written.
    for text in [billion, external] {
        let reply = import_text(
            root,
            &binary_id,
            text,
            &ImportOptions {
                dry_run: true,
                allow_other_binary: true,
                ..Default::default()
            },
        );
        assert_eq!(reply["status"], "dry_run", "{reply:#}");
        assert_eq!(reply["read"]["counts"]["doctype_skipped"], 1);
        assert!(
            reply["warnings"][0]
                .as_str()
                .unwrap()
                .contains("not expanded")
        );
    }
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    // Bad addresses: beyond 64 bits, negative after the move.
    let reply = import_text(
        root,
        &binary_id,
        "# zword-image-base: 0x500000\n0000000000000010 T low\n1ffffffffffffffff T wide\n",
        &ImportOptions::default(),
    );
    assert_eq!(reply["status"], "rejected", "{reply:#}");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    // Format detection.
    assert_eq!(detect(IDC.as_bytes()), Some(Format::Idc));
    assert_eq!(
        detect(b"  Address         Publics by Value\n 0001:00000000 a\n"),
        Some(Format::Map)
    );
    assert_eq!(detect(b"0000000000401000 T main\n"), Some(Format::Symbols));
    assert_eq!(detect(b"address,name\n0x1,a\n"), Some(Format::Csv));
    assert_eq!(detect(b"\x00\x01binary"), None);
}

#[test]
fn ten_thousand_names_import_within_the_speed_goal() {
    let (scratch, binary_id) = elf_store("interop-speed");
    let root = &scratch.0;
    let mut text = String::new();
    for index in 0..10_000u64 {
        text.push_str(&format!("{:016x} D name_{index}\n", 0x600200 + index * 8));
    }
    let started = std::time::Instant::now();
    let reply = import_text(root, &binary_id, &text, &ImportOptions::default());
    let elapsed = started.elapsed();
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["written"][GLOBAL_NAME], 10_000);
    // A debug build is far slower than the release build the goal is for.
    assert!(elapsed.as_secs() < 30, "{elapsed:?}");
    let (reply, python) = export_text(root, &binary_id, Format::IdaPython);
    assert_eq!(reply["written"][GLOBAL_NAME], 10_000);
    assert!(python.len() > 10_000 * 20);
}

//! Ghidra's XML export (File > Export Program > XML, the `PROGRAM`
//! document), read with the bounded reader of [`super::xml`].
//!
//! Used: the program name, image base, memory sections, the executable's SHA-256 and MD5
//! properties, comments, symbols, functions (entry, first range, prototype,
//! comments), structure and union definitions, data types applied to data,
//! and typedefs (name and target, for reading prototypes). Counted only:
//! stack and register variables, everything else.

use std::io::Read;

use anyhow::Result;
use serde_json::{Value, json};

use super::{
    model::{Address, Item, Parsed, Place, StatedSection, parse_hex},
    xml::{Event, Reader, attribute},
};

/// Members kept per structure.
const MAX_MEMBERS: usize = 4096;

/// A Ghidra address in the default space. `None` for external, stack,
/// register and overlay addresses (`EXTERNAL:00000010`, `ovl::1000`).
pub fn address(text: &str) -> Option<u64> {
    let text = text.trim();
    match text.rsplit_once(':') {
        None => parse_hex(text),
        Some((space, rest)) if space.eq_ignore_ascii_case("ram") => parse_hex(rest),
        Some(_) => None,
    }
}

fn number(text: Option<&str>) -> Option<u64> {
    let text = text?.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    text.parse().ok()
}

fn place(kind: &str) -> Option<Place> {
    Some(match kind {
        "end-of-line" => Place::EndOfLine,
        "pre" => Place::Pre,
        "post" => Place::Post,
        "plate" => Place::Plate,
        "repeatable" => Place::Repeatable,
        _ => return None,
    })
}

/// What the text of the element being read belongs to.
enum Pending {
    None,
    Comment(Address, Place),
    FunctionComment(Address, Place),
    Prototype(Address),
}

struct Structure {
    name: String,
    kind: &'static str,
    size: Option<u64>,
    members: Vec<Value>,
    cut: bool,
}

/// Read the document, returning the program name its root element states
/// (`PROGRAM NAME="..."`), if any.
pub fn read_stating(input: impl Read, limit: u64, parsed: &mut Parsed) -> Result<Option<String>> {
    let mut reader = Reader::new(input, limit);
    let mut path: Vec<String> = Vec::new();
    let mut pending = Pending::None;
    let mut text = String::new();
    let mut function: Option<Address> = None;
    let mut function_range_seen = false;
    let mut structure: Option<Structure> = None;
    let mut saw_program = false;
    let mut stated_name: Option<String> = None;
    let result = (|| -> Result<()> {
        while let Some(event) = reader.next()? {
            match event {
                Event::Start {
                    name,
                    attributes,
                    empty,
                } => {
                    let attr = |key: &str| attribute(&attributes, key);
                    let parent = path.last().map(String::as_str).unwrap_or("");
                    match name.as_str() {
                        "PROGRAM" if path.is_empty() => {
                            saw_program = true;
                            parsed.stated_base = attr("IMAGE_BASE").and_then(address);
                            // The program name Ghidra recorded, which the
                            // import checks against the binary's input name.
                            stated_name = attr("NAME")
                                .map(str::trim)
                                .filter(|name| !name.is_empty())
                                .map(|name| name.chars().take(256).collect());
                        }
                        _ if !saw_program => {
                            anyhow::bail!("the document element is <{name}>, not <PROGRAM>")
                        }
                        "MEMORY_SECTION" => {
                            parsed.count("memory_sections");
                            if let (Some(name), Some(start), Some(length)) = (
                                attr("NAME"),
                                attr("START_ADDR").and_then(address),
                                number(attr("LENGTH")),
                            ) && attr("ARTIFICIAL") != Some("y")
                                && parsed.sections.len() < 4096
                            {
                                parsed.sections.push(StatedSection {
                                    name: name.chars().take(256).collect(),
                                    address: start,
                                    size: length,
                                });
                            }
                        }
                        "COMMENT" if parent == "COMMENTS" => {
                            parsed.count("comments");
                            match (
                                attr("ADDRESS").and_then(address),
                                attr("TYPE").and_then(place),
                            ) {
                                (Some(at), Some(kind)) => {
                                    pending = Pending::Comment(Address::Absolute(at), kind);
                                }
                                (None, _) => parsed.skipped.add(
                                    "external",
                                    || json!({"address": attr("ADDRESS"), "what": "comment"}),
                                ),
                                (_, None) => parsed.ignore("COMMENT TYPE"),
                            }
                        }
                        "PROPERTY" => match attr("NAME") {
                            Some("Program Information.Executable SHA256") => {
                                parsed.stated_sha256 =
                                    attr("VALUE").and_then(super::model::sha256_text);
                            }
                            Some("Program Information.Executable MD5") => {
                                parsed.stated_md5 =
                                    attr("VALUE").map(|value| value.chars().take(32).collect());
                            }
                            _ => {}
                        },
                        "SYMBOL" => {
                            parsed.count("symbols");
                            if attr("PRIMARY") == Some("n") {
                                // A second label at an address: the primary
                                // one is the name Ghidra shows.
                                parsed.skipped.add(
                                    "alias",
                                    || json!({"address": attr("ADDRESS"), "name": attr("NAME")}),
                                );
                            } else if let (Some(at), Some(symbol)) =
                                (attr("ADDRESS").and_then(address), attr("NAME"))
                            {
                                // The exporter ends the path with `::`, which
                                // Ghidra's importer strips.
                                let space = attr("NAMESPACE")
                                    .map(|space| space.strip_suffix("::").unwrap_or(space));
                                let full = match space {
                                    Some(space) if !space.is_empty() && space != "Global" => {
                                        format!("{space}::{symbol}")
                                    }
                                    _ => symbol.to_owned(),
                                };
                                parsed.push(Item::Name {
                                    address: Address::Absolute(at),
                                    name: full,
                                    function: None,
                                    source: attr("SOURCE_TYPE").map(str::to_owned),
                                });
                            } else {
                                parsed.skipped.add(
                                    "external",
                                    || json!({"address": attr("ADDRESS"), "name": attr("NAME")}),
                                );
                            }
                        }
                        "FUNCTION" if parent == "FUNCTIONS" => {
                            parsed.count("functions");
                            function_range_seen = false;
                            function = attr("ENTRY_POINT").and_then(address).map(Address::Absolute);
                            match &function {
                                Some(entry) => {
                                    if let Some(name) = attr("NAME") {
                                        parsed.push(Item::Name {
                                            address: entry.clone(),
                                            name: name.to_owned(),
                                            function: Some(true),
                                            source: Some("FUNCTION".to_owned()),
                                        });
                                    }
                                }
                                None => parsed.skipped.add("external", || {
                                    json!({"address": attr("ENTRY_POINT"), "name": attr("NAME"), "what": "function"})
                                }),
                            }
                            if empty && let Some(entry) = function.take() {
                                parsed.push(Item::Function {
                                    address: entry,
                                    end: None,
                                });
                            }
                        }
                        "ADDRESS_RANGE" if parent == "FUNCTION" => {
                            // The range holding the entry ends the body;
                            // Ghidra's END is inclusive.
                            if let Some(Address::Absolute(entry)) = function
                                && !function_range_seen
                                && attr("START").and_then(address) == Some(entry)
                            {
                                function_range_seen = true;
                                let end = attr("END")
                                    .and_then(address)
                                    .and_then(|end| end.checked_add(1));
                                parsed.push(Item::Function {
                                    address: Address::Absolute(entry),
                                    end,
                                });
                            }
                        }
                        "TYPEINFO_CMT" if parent == "FUNCTION" => {
                            if let Some(entry) = &function {
                                pending = Pending::Prototype(entry.clone());
                            }
                        }
                        "REGULAR_CMT" | "REPEATABLE_CMT" if parent == "FUNCTION" => {
                            if let Some(entry) = &function {
                                let kind = if name == "REGULAR_CMT" {
                                    Place::Function
                                } else {
                                    Place::FunctionRepeatable
                                };
                                pending = Pending::FunctionComment(entry.clone(), kind);
                            }
                        }
                        "STACK_VAR" => parsed.count("stack_variables"),
                        "REGISTER_VAR" => parsed.count("register_variables"),
                        "STRUCTURE" | "UNION" if parent == "DATATYPES" => {
                            parsed.count(if name == "UNION" {
                                "unions"
                            } else {
                                "structures"
                            });
                            let full = match attr("NAMESPACE") {
                                Some(space) if !space.is_empty() && space != "/" => {
                                    format!("{}/{}", space, attr("NAME").unwrap_or(""))
                                }
                                _ => attr("NAME").unwrap_or("").to_owned(),
                            };
                            let found = Structure {
                                name: full,
                                kind: if name == "UNION" { "union" } else { "struct" },
                                size: number(attr("SIZE")),
                                members: Vec::new(),
                                cut: false,
                            };
                            if empty {
                                finish_structure(parsed, found);
                            } else {
                                structure = Some(found);
                            }
                        }
                        "MEMBER" if matches!(parent, "STRUCTURE" | "UNION") => {
                            if let Some(open) = &mut structure {
                                if open.members.len() < MAX_MEMBERS {
                                    open.members.push(json!({
                                        "offset": number(attr("OFFSET")),
                                        "name": attr("NAME"),
                                        "type": attr("DATATYPE"),
                                        "size": number(attr("SIZE")),
                                    }));
                                } else {
                                    open.cut = true;
                                }
                            }
                        }
                        "TYPE_DEF" if parent == "DATATYPES" => {
                            parsed.count("typedefs");
                            if let (Some(name), Some(target)) = (attr("NAME"), attr("DATATYPE"))
                                && !name.is_empty()
                                && name.len() <= 256
                                && target.len() <= 256
                            {
                                let room =
                                    parsed.typedefs.len() < super::promote::MAX_FILE_TYPEDEFS;
                                if let Some(known) = parsed.typedefs.get_mut(name) {
                                    // Two targets for one name (two
                                    // namespaces): neither is used.
                                    if known.as_deref() != Some(target) {
                                        *known = None;
                                    }
                                } else if room {
                                    parsed
                                        .typedefs
                                        .insert(name.to_owned(), Some(target.to_owned()));
                                } else {
                                    parsed.limit("max_typedefs");
                                }
                            }
                        }
                        "DEFINED_DATA" => {
                            parsed.count("defined_data");
                            // Built-in types (namespace "/": strings,
                            // pointers, integers) are the loader's and the
                            // analyzer's; others name a declared type.
                            if let (Some(at), Some(kind), Some(space)) = (
                                attr("ADDRESS").and_then(address),
                                attr("DATATYPE"),
                                attr("DATATYPE_NAMESPACE"),
                            ) && space != "/"
                            {
                                // The loaders' own markup (/PE, /ELF,
                                // /MachO): headers, unwind and exception
                                // tables, not analysis anyone did.
                                if ["/PE", "/ELF", "/MachO", "/Mach-O"].iter().any(|loader| {
                                    space == *loader || space.starts_with(&format!("{loader}/"))
                                }) {
                                    parsed.skipped.add("generated", || {
                                        json!({"address": attr("ADDRESS"), "type": kind, "why": "loader markup"})
                                    });
                                } else {
                                    parsed.count("data_types");
                                    parsed.push(Item::Type {
                                        address: Address::Absolute(at),
                                        c: kind.to_owned(),
                                    });
                                }
                            }
                        }
                        other => {
                            if !matches!(
                                other,
                                "INFO_SOURCE"
                                    | "PROCESSOR"
                                    | "MEMORY_MAP"
                                    | "MEMORY_CONTENTS"
                                    | "COMMENTS"
                                    | "PROPERTIES"
                                    | "SYMBOL_TABLE"
                                    | "FUNCTIONS"
                                    | "DATATYPES"
                                    | "DATA"
                                    | "STACK_FRAME"
                                    | "RETURN_TYPE"
                                    | "PARAMETER"
                            ) {
                                parsed.ignore(other);
                            }
                        }
                    }
                    if !empty {
                        path.push(name);
                    }
                    text.clear();
                }
                Event::Text(chunk) => {
                    if !matches!(pending, Pending::None) && text.len() < super::xml::MAX_TEXT_BYTES
                    {
                        text.push_str(&chunk);
                    }
                }
                Event::End { name } => {
                    path.pop();
                    match std::mem::replace(&mut pending, Pending::None) {
                        Pending::Comment(at, kind) | Pending::FunctionComment(at, kind) => {
                            if !text.is_empty() {
                                parsed.push(Item::Comment {
                                    address: at,
                                    text: std::mem::take(&mut text),
                                    place: kind,
                                });
                            }
                        }
                        Pending::Prototype(at) => {
                            parsed.count("prototypes");
                            parsed.push(Item::Type {
                                address: at,
                                c: std::mem::take(&mut text),
                            });
                        }
                        Pending::None => {}
                    }
                    text.clear();
                    match name.as_str() {
                        "FUNCTION" => {
                            if let Some(entry) = function.take()
                                && !function_range_seen
                            {
                                parsed.push(Item::Function {
                                    address: entry,
                                    end: None,
                                });
                            }
                        }
                        "STRUCTURE" | "UNION" => {
                            if let Some(open) = structure.take() {
                                finish_structure(parsed, open);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if !saw_program {
            anyhow::bail!("the document has no <PROGRAM> element");
        }
        Ok(())
    })();
    parsed.read.insert("xml_bytes", reader.notes.bytes_read);
    if reader.notes.doctype_skipped > 0 {
        parsed
            .read
            .insert("doctype_skipped", reader.notes.doctype_skipped);
    }
    if reader.notes.unknown_entities > 0 {
        parsed.warn(format!(
            "{} entity references other than the predefined five were kept as written, not expanded",
            reader.notes.unknown_entities
        ));
    }
    if reader.notes.texts_cut > 0 {
        parsed.limit("text_too_long");
    }
    result?;
    Ok(stated_name)
}

/// [`read_stating`] without the stated program name.
pub fn read(input: impl Read, limit: u64, parsed: &mut Parsed) -> Result<()> {
    read_stating(input, limit, parsed)?;
    Ok(())
}

fn finish_structure(parsed: &mut Parsed, found: Structure) {
    if found.name.is_empty() || found.name.len() > crate::annotations::MAX_KEY_BYTES {
        parsed.skipped.add(
            "invalid",
            || json!({"struct": found.name.chars().take(64).collect::<String>()}),
        );
        return;
    }
    let mut value = json!({
        "kind": found.kind,
        "size": found.size,
        "members": found.members,
    });
    if found.cut {
        value["members_cut"] = json!(true);
    }
    parsed.push(Item::Struct {
        name: found.name,
        value,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const SAMPLE: &str = r#"<?xml version="1.0" standalone="yes"?>
<?program_dtd version="1"?>
<!DOCTYPE PROGRAM [
<!ELEMENT PROGRAM (DESCRIPTION?)>
<!-- don't [ trip ] on "this" -->
  <!ATTLIST PROGRAM NAME CDATA #REQUIRED>
]>
<PROGRAM NAME="t" IMAGE_BASE="100000">
    <MEMORY_MAP>
        <MEMORY_SECTION NAME=".text" START_ADDR="101000" LENGTH="0x2000" PERMISSIONS="rx">
            <MEMORY_CONTENTS FILE_NAME="t.bytes" FILE_OFFSET="0x0" />
        </MEMORY_SECTION>
        <MEMORY_SECTION NAME="tdb" START_ADDR="ff00000000" LENGTH="0x10" ARTIFICIAL="y" />
    </MEMORY_MAP>
    <DATATYPES>
        <STRUCTURE NAME="point" NAMESPACE="/my" SIZE="0x8">
            <MEMBER OFFSET="0x0" DATATYPE="int" DATATYPE_NAMESPACE="/" NAME="x" SIZE="0x4" />
            <MEMBER OFFSET="0x4" DATATYPE="int" DATATYPE_NAMESPACE="/" NAME="y" SIZE="0x4" />
        </STRUCTURE>
    </DATATYPES>
    <DATA>
        <DEFINED_DATA ADDRESS="102000" DATATYPE="point" DATATYPE_NAMESPACE="/my" SIZE="0x8" />
        <DEFINED_DATA ADDRESS="102010" DATATYPE="string" DATATYPE_NAMESPACE="/" SIZE="0x4" />
    </DATA>
    <COMMENTS>
        <COMMENT ADDRESS="101004" TYPE="end-of-line">counts &lt;bytes&gt;</COMMENT>
        <COMMENT ADDRESS="EXTERNAL:00000001" TYPE="pre">gone</COMMENT>
    </COMMENTS>
    <PROPERTIES>
        <PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="AB00000000000000000000000000000000000000000000000000000000000000" />
    </PROPERTIES>
    <SYMBOL_TABLE>
        <SYMBOL ADDRESS="101000" NAME="parse" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y" />
        <SYMBOL ADDRESS="102000" NAME="origin" NAMESPACE="geo" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y" />
        <SYMBOL ADDRESS="EXTERNAL:00000002" NAME="printf" NAMESPACE="libc.so.6" TYPE="global" SOURCE_TYPE="IMPORTED" PRIMARY="y" />
    </SYMBOL_TABLE>
    <FUNCTIONS>
        <FUNCTION ENTRY_POINT="101000" NAME="parse" LIBRARY_FUNCTION="n">
            <RETURN_TYPE DATATYPE="int" DATATYPE_NAMESPACE="/" SIZE="0x4" />
            <ADDRESS_RANGE START="101000" END="10103f" />
            <REGULAR_CMT>parses one header</REGULAR_CMT>
            <TYPEINFO_CMT>int parse(char * text)</TYPEINFO_CMT>
            <STACK_FRAME LOCAL_VAR_SIZE="0x8">
                <STACK_VAR STACK_PTR_OFFSET="-0x8" NAME="local_8" DATATYPE="int" DATATYPE_NAMESPACE="/" SIZE="0x4" />
            </STACK_FRAME>
        </FUNCTION>
        <FUNCTION ENTRY_POINT="101040" NAME="FUN_00101040" LIBRARY_FUNCTION="n" />
    </FUNCTIONS>
</PROGRAM>
"#;

    #[test]
    fn reads_a_program_document() {
        let mut parsed = Parsed::default();
        let stated_name = read_stating(SAMPLE.as_bytes(), u64::MAX, &mut parsed).unwrap();
        assert_eq!(stated_name.as_deref(), Some("t"));
        assert_eq!(parsed.stated_base, Some(0x100000));
        assert_eq!(
            parsed.stated_sha256.as_deref(),
            Some("ab00000000000000000000000000000000000000000000000000000000000000")
        );
        assert_eq!(parsed.sections.len(), 1);
        assert_eq!(parsed.read["functions"], 2);
        assert_eq!(parsed.read["symbols"], 3);
        assert_eq!(parsed.read["comments"], 2);
        assert_eq!(parsed.skipped.get("external"), 2);
        let has = |wanted: &Item| parsed.items.iter().any(|item| item == wanted);
        assert!(has(&Item::Comment {
            address: Address::Absolute(0x101004),
            text: "counts <bytes>".into(),
            place: Place::EndOfLine
        }));
        assert!(has(&Item::Comment {
            address: Address::Absolute(0x101000),
            text: "parses one header".into(),
            place: Place::Function
        }));
        assert!(has(&Item::Type {
            address: Address::Absolute(0x101000),
            c: "int parse(char * text)".into()
        }));
        assert!(has(&Item::Type {
            address: Address::Absolute(0x102000),
            c: "point".into()
        }));
        assert!(has(&Item::Function {
            address: Address::Absolute(0x101000),
            end: Some(0x101040)
        }));
        assert!(has(&Item::Function {
            address: Address::Absolute(0x101040),
            end: None
        }));
        assert!(has(&Item::Name {
            address: Address::Absolute(0x102000),
            name: "geo::origin".into(),
            function: None,
            source: Some("USER_DEFINED".into())
        }));
        assert!(parsed.items.iter().any(|item| matches!(item,
            Item::Struct { name, value } if name == "/my/point" && value["members"].as_array().unwrap().len() == 2)));
    }

    /// Ghidra's exporter ends a namespace path with `::` (its importer
    /// strips it): the name is joined with one separator.
    #[test]
    fn a_namespace_path_ending_in_the_separator_is_joined_once() {
        let mut parsed = Parsed::default();
        read(
            r#"<PROGRAM><SYMBOL_TABLE>
                <SYMBOL ADDRESS="114e" NAME="MapAnim" NAMESPACE="ns::Handlers::" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>
                <SYMBOL ADDRESS="1196" NAME="OnKeyDown" NAMESPACE="Input::" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>
                <SYMBOL ADDRESS="11a0" NAME="plain" NAMESPACE="Global::" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>
                <SYMBOL ADDRESS="11b0" NAME="origin" NAMESPACE="geo" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>
            </SYMBOL_TABLE></PROGRAM>"#
                .as_bytes(),
            u64::MAX,
            &mut parsed,
        )
        .unwrap();
        let names: Vec<_> = parsed
            .items
            .iter()
            .filter_map(|item| match item {
                Item::Name { address, name, .. } => Some((address.clone(), name.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(
            names,
            [
                (Address::Absolute(0x114e), "ns::Handlers::MapAnim"),
                (Address::Absolute(0x1196), "Input::OnKeyDown"),
                (Address::Absolute(0x11a0), "plain"),
                (Address::Absolute(0x11b0), "geo::origin"),
            ]
        );
    }

    #[test]
    fn hostile_documents_fail_or_stay_bounded() {
        for bad in [
            "<NOTPROGRAM/>",
            "<PROGRAM><FUNCTIONS><FUNCTION ENTRY_POINT='1'></PROGRAM>",
            "",
        ] {
            let mut parsed = Parsed::default();
            assert!(
                read(bad.as_bytes(), u64::MAX, &mut parsed).is_err(),
                "{bad}"
            );
        }
        // Addresses that are not hexadecimal are skipped, not trusted.
        let mut parsed = Parsed::default();
        read(
            "<PROGRAM><SYMBOL_TABLE><SYMBOL ADDRESS='zz' NAME='a'/><SYMBOL ADDRESS='1ffffffffffffffff' NAME='b'/></SYMBOL_TABLE></PROGRAM>".as_bytes(),
            u64::MAX,
            &mut parsed,
        )
        .unwrap();
        assert!(parsed.items.is_empty());
        assert_eq!(parsed.skipped.get("external"), 2);
    }
}

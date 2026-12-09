//! Coprocessor firmware identification: RTKit images and non-CPU payloads.
//!
//! Apple coprocessors (AOP, DCP, ANE, ISP, SIO, PMP, AVE, AGX, MTP, ANS and
//! others) run firmware built on the RTKit RTOS. This module identifies such
//! images from observed bytes:
//!
//! * container: Mach-O (parsed), or raw code recognized by exact ARM64 /
//!   Thumb instruction encodings, or data that is not CPU code;
//! * RTKit version strings and endpoint, mailbox and task strings (observed,
//!   with file offsets and, for Mach-O, virtual addresses);
//! * for ARM64 Mach-O images, functions that reference those strings through
//!   `ADRP`+`ADD` pairs, labelled as RTKit layer roles. These labels are
//!   inferences and are marked as such.
//!
//! Raw images have no load address in their bytes; references are only
//! resolved for Mach-O until a base address is supplied.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::Result;
use object::{Object, ObjectSection, ObjectSymbol};
use serde::Serialize;

use crate::img4;
use crate::img4_decode::{self, DecodeOutcome};

pub const MAX_FIRMWARE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_STRING_HITS: usize = 96;
const MAX_LABELS: usize = 256;
const MIN_STRING: usize = 4;
const CODE_SAMPLE: usize = 4 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct FirmwareReport {
    /// `complete`, `partial`, `unsupported`, or `failed` for the identification itself.
    pub status: &'static str,
    pub source_bytes: u64,
    pub container: Option<ContainerInfo>,
    /// `macho`, `raw_arm64`, `raw_thumb`, `not_cpu_code`, `encrypted`, or `unknown`.
    pub code_kind: &'static str,
    pub format: String,
    pub analyzed_bytes: u64,
    pub component: Option<ComponentGuess>,
    pub rtkit: bool,
    /// The RTKit build token (for example `RTKit_armv8_..._-3514.40.18.release`), when observed.
    pub rtkit_version: Option<String>,
    pub versions: Vec<StringHit>,
    /// Segments of an `rkosftab` firmware table; the `rkos` segment is analysed.
    pub ftab: Vec<FtabSegment>,
    pub endpoints: Vec<StringHit>,
    pub tasks: Vec<StringHit>,
    pub labels: Vec<InferredLabel>,
    /// Load base of a raw image from raw firmware base inference (inferred, not observed).
    pub base: Option<BaseSummary>,
    pub macho: Option<MachoSummary>,
    pub evidence: CodeEvidence,
    pub how_to_open: String,
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct FtabSegment {
    pub tag: String,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Serialize)]
pub struct ContainerInfo {
    pub kind: &'static str,
    pub im4p_type: Option<String>,
    pub description: Option<String>,
    pub keybag_present: bool,
    pub compression: Option<String>,
    pub payload_offset: u64,
    pub payload_length: u64,
}

#[derive(Debug, Serialize)]
pub struct ComponentGuess {
    pub name: &'static str,
    /// `im4p_type`, `file_name`, or `strings`.
    pub basis: &'static str,
    pub inferred: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StringHit {
    pub text: String,
    pub file_offset: u64,
    pub address: Option<u64>,
    /// Role keyword that matched, for endpoint and task strings.
    pub role: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct InferredLabel {
    pub name: String,
    pub function_address: u64,
    pub reference_address: u64,
    pub string: String,
    pub role: &'static str,
    /// `adrp_add`, `adr`, or `pointer_table`.
    pub via: &'static str,
    /// Always `inferred`: derived from code references to observed strings.
    pub provenance: &'static str,
}

#[derive(Debug, Serialize)]
pub struct BaseSummary {
    pub state: &'static str,
    pub base: Option<u64>,
    pub confidence: &'static str,
}

#[derive(Debug, Serialize)]
pub struct MachoSummary {
    pub architecture: String,
    pub entry: u64,
    pub sections: usize,
    pub text_bytes: u64,
    pub symbols: usize,
}

#[derive(Debug, Default, Serialize)]
pub struct CodeEvidence {
    pub sampled_bytes: u64,
    pub arm64_markers_per_kib: f64,
    pub thumb_markers_per_kib: f64,
    pub entropy_bits_per_byte: f64,
}

/// Coprocessor names keyed by IM4P four-character type.
fn component_for_type(tag: &str) -> Option<&'static str> {
    Some(match tag {
        "aopf" => "AOP (always-on processor)",
        "anef" => "ANE (neural engine)",
        "avef" => "AVE (video encoder)",
        "dcpf" => "DCP (display coprocessor)",
        "gfxf" => "AGX GPU firmware",
        "ispf" => "ISP (image signal processor)",
        "pmpf" => "PMP (power management processor)",
        "siof" => "SIO (smart I/O)",
        "mtpf" => "MTP (multitouch processor)",
        "ansf" | "rans" => "ANS (storage controller)",
        "lpmf" | "lpm0" => "LPM (low power mode)",
        "pmcf" => "PMC",
        "smcf" => "SMC",
        _ => return None,
    })
}

/// Match a coprocessor name at the start of a word of `name` (words are runs
/// of ASCII letters and digits). Substring matching mislabelled, for example,
/// "exclave" strings as AVE and "display" strings as ISP.
fn component_for_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let table: [(&str, &'static str); 14] = [
        ("aop", "AOP (always-on processor)"),
        ("ane", "ANE (neural engine)"),
        ("ave", "AVE (video encoder)"),
        ("dcp", "DCP (display coprocessor)"),
        ("armfw", "AGX GPU firmware"),
        ("isp", "ISP (image signal processor)"),
        ("pmp", "PMP (power management processor)"),
        ("smartio", "SIO (smart I/O)"),
        ("mtp", "MTP (multitouch processor)"),
        ("ansf", "ANS (storage controller)"),
        ("rans", "ANS (storage controller)"),
        ("applelpm", "LPM (low power mode)"),
        ("pmc", "PMC"),
        ("multitouch", "Multitouch"),
    ];
    table
        .iter()
        .find(|(needle, _)| {
            words.iter().any(|word| {
                // "ane" is also an English word fragment: require the whole word.
                if *needle == "ane" {
                    *word == "ane"
                } else {
                    word.starts_with(needle)
                }
            })
        })
        .map(|(_, name)| *name)
}

const ENDPOINT_KEYWORDS: [(&str, &str); 12] = [
    ("crashlog", "crashlog_endpoint"),
    ("syslog", "syslog_endpoint"),
    ("ioreport", "ioreport_endpoint"),
    ("oslog", "oslog_endpoint"),
    ("tracekit", "tracekit_endpoint"),
    ("mailbox", "mailbox"),
    ("endpoint", "endpoint"),
    ("mgmt", "management_endpoint"),
    ("management", "management_endpoint"),
    ("powerstate", "power_management"),
    ("panic", "panic"),
    ("watchdog", "watchdog"),
];

/// Identify a firmware file: IM4P wrappers are unwrapped (plaintext LZSS/LZFSE
/// payloads are decoded; encrypted payloads stop with an explicit state).
pub fn inspect_path(path: &Path) -> Result<FirmwareReport> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
    if img4::probe(&mut file, 0, length)?.is_some() {
        let info = img4::inspect_range(&mut file, 0, length, 0)?;
        let payload = info.payload;
        let mut container = ContainerInfo {
            kind: "im4p",
            im4p_type: Some(payload.component_type.clone()),
            description: payload.description.clone(),
            keybag_present: payload.keybag_present,
            compression: payload
                .compression_signature
                .map(|signature| format!("{signature:?}").to_ascii_lowercase()),
            payload_offset: payload.offset,
            payload_length: payload.length,
        };
        if payload.keybag_present {
            let mut report = empty(length);
            report.code_kind = "encrypted";
            report.status = "unsupported";
            report.format = "IM4P with a keybag: payload is encrypted".into();
            report.reason =
                Some("payload is encrypted; zword does not decrypt it or recover keys".into());
            report.component = guess(Some(&payload.component_type), name.as_deref(), &[]);
            report.container = Some(container);
            report.how_to_open = "not analysable without a user-supplied key".into();
            return Ok(report);
        }
        let bytes = if payload.compression_signature.is_some() {
            let mut decoded = Vec::new();
            match img4_decode::decode_range(&mut file, 0, length, MAX_FIRMWARE_BYTES, &mut decoded)?
            {
                DecodeOutcome::Decoded(_) => decoded,
                DecodeOutcome::Unsupported { reason } => {
                    let mut report = empty(length);
                    report.status = "unsupported";
                    report.reason = Some(format!("payload compression is not decodable: {reason}"));
                    report.container = Some(container);
                    return Ok(report);
                }
            }
        } else {
            if payload.length > MAX_FIRMWARE_BYTES {
                let mut report = empty(length);
                report.status = "unsupported";
                report.reason = Some("payload exceeds the 128 MiB analysis limit".into());
                report.container = Some(container);
                return Ok(report);
            }
            file.seek(SeekFrom::Start(payload.offset))?;
            let mut raw = vec![0; payload.length as usize];
            file.read_exact(&mut raw)?;
            raw
        };
        container.compression = container.compression.or(None);
        let mut report = inspect_bytes(&bytes, Some(&payload.component_type), name.as_deref());
        report.source_bytes = length;
        report.container = Some(container);
        return Ok(report);
    }
    if length > MAX_FIRMWARE_BYTES {
        let mut report = empty(length);
        report.status = "unsupported";
        report.reason = Some("input exceeds the 128 MiB analysis limit".into());
        return Ok(report);
    }
    // The IM4P probe moved the cursor.
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::with_capacity(length as usize);
    file.read_to_end(&mut bytes)?;
    Ok(inspect_bytes(&bytes, None, name.as_deref()))
}

fn empty(source_bytes: u64) -> FirmwareReport {
    FirmwareReport {
        status: "failed",
        source_bytes,
        container: None,
        code_kind: "unknown",
        format: String::new(),
        analyzed_bytes: 0,
        component: None,
        rtkit: false,
        rtkit_version: None,
        versions: Vec::new(),
        ftab: Vec::new(),
        endpoints: Vec::new(),
        tasks: Vec::new(),
        labels: Vec::new(),
        base: None,
        macho: None,
        evidence: CodeEvidence::default(),
        how_to_open: String::new(),
        reason: None,
    }
}

fn guess(
    im4p_type: Option<&str>,
    file_name: Option<&str>,
    versions: &[StringHit],
) -> Option<ComponentGuess> {
    if let Some(name) = im4p_type.and_then(component_for_type) {
        return Some(ComponentGuess {
            name,
            basis: "im4p_type",
            inferred: true,
        });
    }
    if let Some(name) = file_name.and_then(component_for_name) {
        return Some(ComponentGuess {
            name,
            basis: "file_name",
            inferred: true,
        });
    }
    versions
        .iter()
        .find_map(|hit| component_for_name(&hit.text))
        .map(|name| ComponentGuess {
            name,
            basis: "strings",
            inferred: true,
        })
}

/// Analyse plaintext firmware bytes.
pub fn inspect_bytes(
    bytes: &[u8],
    im4p_type: Option<&str>,
    file_name: Option<&str>,
) -> FirmwareReport {
    if let Some(segments) = ftab_segments(bytes) {
        // Analyse the RTKit OS segment; report every segment as observed.
        let rkos = segments
            .iter()
            .find(|segment| segment.tag == "rkos")
            .or_else(|| segments.iter().max_by_key(|segment| segment.size))
            .and_then(|segment| {
                bytes.get(segment.offset as usize..(segment.offset + segment.size) as usize)
            });
        let mut report = match rkos {
            Some(code) => inspect_plain(code, im4p_type, file_name),
            None => {
                let mut report = empty(bytes.len() as u64);
                report.status = "partial";
                report.reason = Some("firmware table has no rkos segment".into());
                report
            }
        };
        report.format = format!(
            "rkosftab firmware table ({} segments); analysed segment: {}",
            segments.len(),
            report.format
        );
        report.source_bytes = bytes.len() as u64;
        report.ftab = segments;
        return report;
    }
    inspect_plain(bytes, im4p_type, file_name)
}

/// Segments of an `rkosftab` table: magic at 0x20, a u32 count at 0x28, and
/// 16-byte entries (`tag[4]`, u32 offset, u32 size, u32 reserved) from 0x30.
pub fn ftab_segments(bytes: &[u8]) -> Option<Vec<FtabSegment>> {
    if bytes.get(0x20..0x28)? != b"rkosftab" {
        return None;
    }
    let count = u32::from_le_bytes(bytes.get(0x28..0x2c)?.try_into().ok()?) as usize;
    if count == 0 || count > 1024 {
        return None;
    }
    let mut segments = Vec::with_capacity(count);
    for index in 0..count {
        let entry = bytes.get(0x30 + index * 16..0x40 + index * 16)?;
        let offset = u64::from(u32::from_le_bytes(entry[4..8].try_into().ok()?));
        let size = u64::from(u32::from_le_bytes(entry[8..12].try_into().ok()?));
        if offset.checked_add(size)? > bytes.len() as u64 {
            return None;
        }
        segments.push(FtabSegment {
            tag: String::from_utf8_lossy(&entry[..4]).into_owned(),
            offset,
            size,
        });
    }
    Some(segments)
}

fn inspect_plain(bytes: &[u8], im4p_type: Option<&str>, file_name: Option<&str>) -> FirmwareReport {
    let mut report = empty(bytes.len() as u64);
    report.analyzed_bytes = bytes.len() as u64;
    report.evidence = evidence(bytes);
    let macho = parse_macho(bytes);
    let strings = scan_strings(bytes);
    let address_of = |offset: u64| macho.as_ref().and_then(|m| m.address_of(offset));
    for (offset, text) in &strings {
        let offset = *offset;
        if text.contains("RTKit") || text.contains("RTKIT") {
            if report.versions.len() < MAX_STRING_HITS {
                report.versions.push(StringHit {
                    text: text.clone(),
                    file_offset: offset,
                    address: address_of(offset),
                    role: Some("rtkit_version_or_marker"),
                });
            }
            continue;
        }
        let lower = text.to_ascii_lowercase();
        if let Some((_, role)) = ENDPOINT_KEYWORDS.iter().find(|(k, _)| lower.contains(k)) {
            if report.endpoints.len() < MAX_STRING_HITS {
                report.endpoints.push(StringHit {
                    text: text.clone(),
                    file_offset: offset,
                    address: address_of(offset),
                    role: Some(role),
                });
            }
            continue;
        }
        if (lower.starts_with("rtk") || lower.contains("task"))
            && report.tasks.len() < MAX_STRING_HITS
        {
            report.tasks.push(StringHit {
                text: text.clone(),
                file_offset: offset,
                address: address_of(offset),
                role: Some("task_or_rtk_symbol"),
            });
        }
    }
    report.rtkit = !report.versions.is_empty();
    report.rtkit_version = report.versions.iter().find_map(|hit| {
        let start = hit
            .text
            .find("RTKit_")
            .or_else(|| hit.text.find("RTKit-"))?;
        let token: String = hit.text[start..]
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '"' && *c != ')')
            .collect();
        (token.len() > 6).then_some(token)
    });
    report.component = guess(im4p_type, file_name, &report.versions);
    let evidence = &report.evidence;
    if let Some(macho) = &macho {
        report.code_kind = "macho";
        report.format = format!("Mach-O {}", macho.summary.architecture);
        if macho.arm64 {
            let mut targets = BTreeMap::new();
            for hit in report
                .versions
                .iter()
                .chain(&report.endpoints)
                .chain(&report.tasks)
            {
                if let (Some(address), Some(role)) = (hit.address, hit.role) {
                    targets.insert(address, (hit.text.clone(), role));
                }
            }
            report.labels = macho.label_references(bytes, &targets);
        }
        report.macho = Some(macho.summary.clone_summary());
        report.status = "complete";
        report.how_to_open = "materialize this payload and use find_functions, decompile, xrefs, callers, or start_sweep on its binary_id".into();
    } else if evidence.arm64_markers_per_kib >= 0.5 {
        report.code_kind = "raw_arm64";
        report.format = "raw ARM64 code (no container header)".into();
        report.status = "partial";
        // The load address comes from the raw-firmware base inference; labels
        // are only resolved when it names a base.
        let inference =
            crate::firmware_base::infer(bytes, crate::firmware_base::RawArch::Aarch64, &[], None);
        report.base = Some(BaseSummary {
            state: inference.state,
            base: inference.base,
            confidence: inference.confidence,
        });
        // A low-confidence base would turn coincidental bit patterns into labels.
        if let Some(base) = inference
            .base
            .filter(|base| matches!(inference.confidence, "high" | "medium") && *base < 1 << 48)
        {
            let flat = Macho {
                arm64: true,
                summary: MachoSummaryBuilder {
                    architecture: "aarch64".into(),
                    entry: base,
                    sections: 1,
                    text_bytes: bytes.len() as u64,
                    symbols: 0,
                },
                ranges: vec![(0, bytes.len() as u64, base)],
                code: vec![(0, bytes.len() as u64, base)],
                symbols: Vec::new(),
            };
            let mut targets = BTreeMap::new();
            for hit in report
                .versions
                .iter_mut()
                .chain(report.endpoints.iter_mut())
                .chain(report.tasks.iter_mut())
            {
                hit.address = Some(base + hit.file_offset);
                if let Some(role) = hit.role {
                    targets.insert(base + hit.file_offset, (hit.text.clone(), role));
                }
            }
            report.labels = flat.label_references(bytes, &targets);
            report.reason = Some(format!(
                "raw image: string addresses and labels use the {} base {base:#x} from raw firmware base inference",
                inference.confidence
            ));
        } else {
            report.reason = Some(
                "raw image: no load address was inferred with medium or high confidence, so string references are not resolved".into(),
            );
        }
        report.how_to_open = "materialize this payload and open it as raw firmware (apple_firmware) with the inferred or a supplied base".into();
    } else if evidence.thumb_markers_per_kib >= 0.3 {
        report.code_kind = "raw_thumb";
        report.format = "raw ARM Thumb code (no container header)".into();
        report.status = "partial";
        report.reason = Some(
            "raw image: no load address is recorded in its bytes, so string references are not resolved".into(),
        );
        report.how_to_open =
            "materialize this payload; analysis of raw images needs a base address".into();
    } else {
        report.format = identify_data(bytes, evidence.entropy_bits_per_byte);
        report.code_kind = if evidence.entropy_bits_per_byte > 7.95 {
            "unknown"
        } else {
            "not_cpu_code"
        };
        report.status = "unsupported";
        report.reason = Some(if report.code_kind == "not_cpu_code" {
            "unsupported: not CPU code (no ARM64 or Thumb instruction evidence)".into()
        } else {
            "unsupported: high-entropy payload, possibly encrypted or compressed; no CPU code recognized".into()
        });
        report.how_to_open = "not a CPU image; inspect bytes or strings only".into();
    }
    report
}

fn identify_data(bytes: &[u8], entropy: f64) -> String {
    if bytes.starts_with(b"<?xml") || bytes.starts_with(b"<dict>") || bytes.starts_with(b"<plist") {
        return "XML property list data".into();
    }
    if bytes.starts_with(b"bplist00") {
        return "binary property list data".into();
    }
    if bytes.starts_with(b"iBootIm") {
        return "iBootIm image (boot graphics asset)".into();
    }
    if bytes.starts_with(b"\x7fELF") {
        return "ELF image for a non-ARM machine".into();
    }
    if bytes.starts_with(b"bvx") {
        return "LZFSE stream".into();
    }
    if entropy > 7.95 {
        return "high-entropy data".into();
    }
    format!(
        "unrecognized data (magic {:02x?})",
        &bytes[..bytes.len().min(8)]
    )
}

fn evidence(bytes: &[u8]) -> CodeEvidence {
    let sample = &bytes[..bytes.len().min(CODE_SAMPLE)];
    let kib = (sample.len() as f64 / 1024.0).max(1.0 / 1024.0);
    let mut arm64 = 0u64;
    for word in sample.chunks_exact(4) {
        let insn = u32::from_le_bytes(word.try_into().unwrap());
        // Exact encodings: RET, RETAB, PACIBSP, NOP, and STP X29, X30, [SP, #imm]!.
        if matches!(insn, 0xd65f_03c0 | 0xd65f_0fff | 0xd503_237f | 0xd503_201f)
            || insn & 0xffc0_7fff == 0xa980_7bfd
        {
            arm64 += 1;
        }
    }
    let mut thumb = 0u64;
    for half in sample.chunks_exact(2) {
        // BX LR, PUSH {R4-R7, LR}, POP {R4-R7, PC}.
        if matches!(
            u16::from_le_bytes([half[0], half[1]]),
            0x4770 | 0xb5f0 | 0xbdf0
        ) {
            thumb += 1;
        }
    }
    let mut counts = [0u64; 256];
    for byte in &sample[..sample.len().min(1 << 20)] {
        counts[usize::from(*byte)] += 1;
    }
    let total = sample.len().min(1 << 20) as f64;
    let entropy = if total == 0.0 {
        0.0
    } else {
        counts
            .iter()
            .filter(|count| **count > 0)
            .map(|count| {
                let p = *count as f64 / total;
                -p * p.log2()
            })
            .sum()
    };
    CodeEvidence {
        sampled_bytes: sample.len() as u64,
        arm64_markers_per_kib: (arm64 as f64 / kib * 1000.0).round() / 1000.0,
        thumb_markers_per_kib: (thumb as f64 / kib * 1000.0).round() / 1000.0,
        entropy_bits_per_byte: (entropy * 1000.0).round() / 1000.0,
    }
}

fn scan_strings(bytes: &[u8]) -> Vec<(u64, String)> {
    let mut found = Vec::new();
    let mut start = None;
    for (index, byte) in bytes.iter().enumerate() {
        let printable = (0x20..0x7f).contains(byte);
        match (printable, start) {
            (true, None) => start = Some(index),
            (false, Some(begin)) => {
                if index - begin >= MIN_STRING && index - begin <= 256 {
                    found.push((
                        begin as u64,
                        String::from_utf8_lossy(&bytes[begin..index]).into_owned(),
                    ));
                }
                start = None;
            }
            _ => {}
        }
        if found.len() >= 200_000 {
            break;
        }
    }
    found
}

struct MachoSummaryBuilder {
    architecture: String,
    entry: u64,
    sections: usize,
    text_bytes: u64,
    symbols: usize,
}

impl MachoSummaryBuilder {
    fn clone_summary(&self) -> MachoSummary {
        MachoSummary {
            architecture: self.architecture.clone(),
            entry: self.entry,
            sections: self.sections,
            text_bytes: self.text_bytes,
            symbols: self.symbols,
        }
    }
}

struct Macho {
    arm64: bool,
    summary: MachoSummaryBuilder,
    /// (file offset, size, address) of every section with file contents.
    ranges: Vec<(u64, u64, u64)>,
    /// (file offset, size, address) of executable sections.
    code: Vec<(u64, u64, u64)>,
    symbols: Vec<(u64, String)>,
}

fn parse_macho(bytes: &[u8]) -> Option<Macho> {
    if !matches!(
        bytes.get(..4),
        Some(b"\xcf\xfa\xed\xfe") | Some(b"\xce\xfa\xed\xfe")
    ) {
        return None;
    }
    let file = object::File::parse(bytes).ok()?;
    let arm64 = file.architecture() == object::Architecture::Aarch64;
    let mut ranges = Vec::new();
    let mut code = Vec::new();
    let mut text_bytes = 0;
    for section in file.sections() {
        let Some((offset, size)) = section.file_range() else {
            continue;
        };
        ranges.push((offset, size, section.address()));
        if section.kind() == object::SectionKind::Text {
            code.push((offset, size, section.address()));
            text_bytes += size;
        }
    }
    let mut symbols: Vec<(u64, String)> = file
        .symbols()
        .filter(|symbol| symbol.kind() == object::SymbolKind::Text && symbol.address() != 0)
        .filter_map(|symbol| Some((symbol.address(), symbol.name().ok()?.to_owned())))
        .collect();
    symbols.sort();
    Some(Macho {
        arm64,
        summary: MachoSummaryBuilder {
            architecture: format!("{:?}", file.architecture()).to_ascii_lowercase(),
            entry: file.entry(),
            sections: ranges.len(),
            text_bytes,
            symbols: symbols.len(),
        },
        ranges,
        code,
        symbols,
    })
}

impl Macho {
    fn address_of(&self, offset: u64) -> Option<u64> {
        self.ranges
            .iter()
            .find(|(start, size, _)| (*start..start + size).contains(&offset))
            .map(|(start, _, address)| address + (offset - start))
    }

    /// Find code that materializes a target string address (`ADRP`+`ADD` or
    /// `ADR`) and label the enclosing function (symbol, or nearest prologue).
    /// Pointer tables in data that hold a string pointer next to a code
    /// pointer (endpoint name/handler pairs) label the code pointer.
    fn label_references(
        &self,
        bytes: &[u8],
        targets: &BTreeMap<u64, (String, &'static str)>,
    ) -> Vec<InferredLabel> {
        let mut labels = Vec::new();
        if targets.is_empty() {
            return labels;
        }
        let mut seen = std::collections::HashSet::new();
        let mut record = |labels: &mut Vec<InferredLabel>,
                          function: u64,
                          pc: u64,
                          address: u64,
                          via: &'static str| {
            let Some((text, role)) = targets.get(&address) else {
                return;
            };
            if !seen.insert((function, address)) || labels.len() >= MAX_LABELS {
                return;
            }
            let symbol = self
                .symbols
                .iter()
                .find(|(start, _)| *start == function)
                .map(|(_, name)| name.clone());
            let suffix = if via == "pointer_table" {
                "_handler"
            } else {
                ""
            };
            labels.push(InferredLabel {
                name: symbol.unwrap_or_else(|| format!("rtkit_{role}{suffix}_{function:x}")),
                function_address: function,
                reference_address: pc,
                string: text.clone(),
                role,
                via,
                provenance: "inferred",
            });
        };
        for (offset, size, base) in &self.code {
            let Some(code) = bytes.get(*offset as usize..(*offset + *size) as usize) else {
                continue;
            };
            let words: Vec<u32> = code
                .chunks_exact(4)
                .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                .collect();
            for (index, insn) in words.iter().enumerate() {
                let pc = base + index as u64 * 4;
                let immlo = u64::from((insn >> 29) & 3);
                let immhi = u64::from((insn >> 5) & 0x7ffff);
                let raw = (immhi << 2) | immlo;
                let signed = (raw << 43) as i64 >> 43;
                match insn & 0x9f00_0000 {
                    // ADR Xd, label
                    0x1000_0000 => {
                        let address = pc.wrapping_add(signed as u64);
                        if targets.contains_key(&address) {
                            let function = self.function_start(&words, *base, index);
                            record(&mut labels, function, pc, address, "adr");
                        }
                    }
                    // ADRP Xd, page ; ADD Xd', Xd, #imm
                    0x9000_0000 => {
                        let rd = insn & 31;
                        let page = (pc & !0xfff).wrapping_add((signed << 12) as u64);
                        for next in words.iter().skip(index + 1).take(4) {
                            if next & 0xff80_0000 != 0x9100_0000 || (next >> 5) & 31 != rd {
                                continue;
                            }
                            let shift = if (next >> 22) & 1 == 1 { 12 } else { 0 };
                            let address =
                                page.wrapping_add(u64::from((next >> 10) & 0xfff) << shift);
                            if targets.contains_key(&address) {
                                let function = self.function_start(&words, *base, index);
                                record(&mut labels, function, pc, address, "adrp_add");
                            }
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        let in_code = |address: u64| {
            self.code
                .iter()
                .any(|(_, size, base)| (*base..base + size).contains(&address))
        };
        for (offset, size, base) in &self.ranges {
            if self.code.iter().any(|(_, _, code_base)| code_base == base) {
                continue;
            }
            let Some(data) = bytes.get(*offset as usize..(*offset + *size) as usize) else {
                continue;
            };
            let slots: Vec<u64> = data
                .chunks_exact(8)
                .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
                .collect();
            for (index, value) in slots.iter().enumerate() {
                if !targets.contains_key(value) {
                    continue;
                }
                let at = base + index as u64 * 8;
                for neighbor in [index + 1, index.wrapping_sub(1)] {
                    if let Some(code) = slots.get(neighbor).copied().filter(|v| in_code(*v)) {
                        record(&mut labels, code, at, *value, "pointer_table");
                        break;
                    }
                }
            }
        }
        labels
    }
    fn function_start(&self, words: &[u32], base: u64, index: usize) -> u64 {
        let pc = base + index as u64 * 4;
        if let Some((start, _)) = self.symbols.iter().rev().find(|(start, _)| *start <= pc)
            && pc - start < 64 * 1024
        {
            return *start;
        }
        let lowest = index.saturating_sub(16 * 1024);
        for back in (lowest..=index).rev() {
            let insn = words[back];
            if insn == 0xd503_237f || insn & 0xffc0_7fff == 0xa980_7bfd {
                // A PACIBSP directly before the frame setup starts the function.
                if back > 0 && words[back - 1] == 0xd503_237f {
                    return base + (back as u64 - 1) * 4;
                }
                return base + back as u64 * 4;
            }
        }
        pc
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! A minimal ARM64 Mach-O built from the published `mach-o/loader.h`
    //! layouts: one `__TEXT` segment with `__text` and `__cstring` sections.

    pub fn rtkit_like_macho() -> Vec<u8> {
        let base = 0x1_0000_0000u64;
        let text_offset = 0x400u64;
        let cstring_offset = 0x800u64;
        let strings: &[u8] =
            b"RTKit_iOS-2804.40.4.release\0crashlog\0syslog: buffer full\0rtk_task_main\0";
        // Code: function A references "crashlog", function B references "syslog...".
        let crash_va = base + cstring_offset + 28;
        let syslog_va = base + cstring_offset + 37;
        let mut code = Vec::new();
        let adrp = |pc: u64, rd: u32, target: u64| -> u32 {
            let delta = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
            let immlo = (delta as u32) & 3;
            let immhi = ((delta as u32) >> 2) & 0x7ffff;
            0x9000_0000 | (immlo << 29) | (immhi << 5) | rd
        };
        let add = |rd: u32, rn: u32, imm: u64| -> u32 {
            0x9100_0000 | (((imm & 0xfff) as u32) << 10) | (rn << 5) | rd
        };
        let text_va = base + text_offset;
        let emit = |code: &mut Vec<u8>, word: u32| code.extend(word.to_le_bytes());
        // Function A at text_va: pacibsp; stp x29,x30,[sp,#-16]!; adrp x0; add x0; ret
        emit(&mut code, 0xd503_237f);
        emit(&mut code, 0xa9bf_7bfd);
        let pc = text_va + code.len() as u64;
        emit(&mut code, adrp(pc, 0, crash_va));
        emit(&mut code, add(0, 0, crash_va));
        emit(&mut code, 0xd65f_03c0);
        // Function B: stp x29,x30,[sp,#-32]!; nop; adrp x1; add x1; retab
        emit(&mut code, 0xa9be_7bfd);
        emit(&mut code, 0xd503_201f);
        let pc = text_va + code.len() as u64;
        emit(&mut code, adrp(pc, 1, syslog_va));
        emit(&mut code, add(1, 1, syslog_va));
        emit(&mut code, 0xd65f_0fff);
        let mut image = vec![0u8; 0x1000];
        // mach_header_64
        let header: [u32; 8] = [0xfeed_facf, 0x0100_000c, 0, 2, 1, 72 + 2 * 80, 0, 0];
        for (i, word) in header.iter().enumerate() {
            image[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        // segment_command_64 for __TEXT
        let mut lc = Vec::new();
        lc.extend(0x19u32.to_le_bytes());
        lc.extend((72u32 + 2 * 80).to_le_bytes());
        let mut name = [0u8; 16];
        name[..6].copy_from_slice(b"__TEXT");
        lc.extend(name);
        lc.extend(base.to_le_bytes());
        lc.extend(0x1000u64.to_le_bytes());
        lc.extend(0u64.to_le_bytes());
        lc.extend(0x1000u64.to_le_bytes());
        lc.extend(5u32.to_le_bytes());
        lc.extend(5u32.to_le_bytes());
        lc.extend(2u32.to_le_bytes());
        lc.extend(0u32.to_le_bytes());
        for (sect, offset, size, flags) in [
            (
                &b"__text"[..],
                text_offset,
                code.len() as u64,
                0x8000_0400u32,
            ),
            (&b"__cstring"[..], cstring_offset, strings.len() as u64, 0x2),
        ] {
            let mut sectname = [0u8; 16];
            sectname[..sect.len()].copy_from_slice(sect);
            lc.extend(sectname);
            lc.extend(name);
            lc.extend((base + offset).to_le_bytes());
            lc.extend(size.to_le_bytes());
            lc.extend((offset as u32).to_le_bytes());
            lc.extend(2u32.to_le_bytes());
            lc.extend(0u32.to_le_bytes());
            lc.extend(0u32.to_le_bytes());
            lc.extend(flags.to_le_bytes());
            lc.extend([0u8; 12]);
        }
        image[32..32 + lc.len()].copy_from_slice(&lc);
        image[text_offset as usize..text_offset as usize + code.len()].copy_from_slice(&code);
        image[cstring_offset as usize..cstring_offset as usize + strings.len()]
            .copy_from_slice(strings);
        image
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_functions_that_reference_rtkit_strings() {
        let image = fixtures::rtkit_like_macho();
        let report = inspect_bytes(&image, Some("aopf"), None);
        assert_eq!(report.code_kind, "macho");
        assert!(report.rtkit);
        assert_eq!(report.versions[0].text, "RTKit_iOS-2804.40.4.release");
        assert_eq!(report.versions[0].address, Some(0x1_0000_0800));
        assert_eq!(report.component.as_ref().unwrap().basis, "im4p_type");
        let roles: Vec<_> = report
            .labels
            .iter()
            .map(|l| (l.role, l.function_address))
            .collect();
        // Function A starts at the PACIBSP at the start of __text, B at text + 20.
        assert!(
            roles.contains(&("crashlog_endpoint", 0x1_0000_0400)),
            "{roles:?}"
        );
        assert!(
            roles.contains(&("syslog_endpoint", 0x1_0000_0414)),
            "{roles:?}"
        );
        assert!(report.labels.iter().all(|l| l.provenance == "inferred"));
        assert!(report.tasks.iter().any(|t| t.text == "rtk_task_main"));
    }

    #[test]
    fn component_names_match_whole_word_prefixes_only() {
        // Review regression: the real iPhone18,1 ExclaveOS firmware (IM4P type
        // `excl`) was guessed to be the AVE video encoder because "exclave"
        // contains "ave".
        assert_eq!(component_for_name("RTKit exclave_core"), None);
        assert_eq!(component_for_name("display pipe"), None);
        assert_eq!(component_for_name("plane manager"), None);
        assert_eq!(
            component_for_name("aopfw-t8150aop.im4p"),
            Some("AOP (always-on processor)")
        );
        assert_eq!(
            component_for_name("ane_fw_h17.im4p"),
            Some("ANE (neural engine)")
        );
        assert_eq!(
            component_for_name("armfw_g17p.im4p"),
            Some("AGX GPU firmware")
        );
        let mut image = vec![0u8; 4096];
        image[64..64 + 27].copy_from_slice(b"RTKit_exclave-1.0.release\0\0");
        let report = inspect_bytes(&image, Some("excl"), None);
        assert!(report.rtkit);
        assert!(report.component.is_none(), "{:?}", report.component);
    }

    #[test]
    fn non_code_and_raw_code_are_distinguished() {
        // A repeating table of small integers: low entropy, no instruction markers.
        let data: Vec<u8> = (0..65_536u32).map(|i| (i % 7) as u8).collect();
        let report = inspect_bytes(&data, Some("anef"), None);
        assert_eq!(report.code_kind, "not_cpu_code");
        assert_eq!(report.status, "unsupported");
        assert!(report.reason.unwrap().contains("not CPU code"));

        let mut raw = Vec::new();
        for _ in 0..2048 {
            for word in [0xa9bf_7bfdu32, 0x9100_0000, 0xd503_201f, 0xd65f_03c0] {
                raw.extend(word.to_le_bytes());
            }
        }
        let report = inspect_bytes(&raw, None, Some("firmware.bin"));
        assert_eq!(report.code_kind, "raw_arm64");
        assert_eq!(report.status, "partial");
    }
}

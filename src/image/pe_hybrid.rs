//! Windows on ARM hybrid PE metadata: ARM64X, ARM64EC and x86 CHPE.
//!
//! An ARM64X image (machine ARM64) holds native ARM64 code, ARM64EC code
//! and x64 code in one file. Its load configuration points at an
//! `IMAGE_ARM64EC_METADATA` record whose code map gives the architecture of
//! each code range, and at a dynamic value relocation table whose ARM64X
//! entries rewrite the image into its x64 ("emulation compatible") view
//! when an x64 process loads it. An ARM64EC image (machine AMD64) has the
//! same record without the native view. An x86 CHPE image (machine i386)
//! has `IMAGE_CHPE_METADATA_X86`, whose code map marks ARM64 ranges.
//!
//! Layouts follow the Windows SDK `winnt.h` (`IMAGE_LOAD_CONFIG_DIRECTORY`,
//! `IMAGE_ARM64EC_METADATA`, `IMAGE_CHPE_RANGE_ENTRY`,
//! `IMAGE_ARM64EC_CODE_RANGE_ENTRY_POINT`,
//! `IMAGE_ARM64EC_REDIRECTION_ENTRY`, `IMAGE_DYNAMIC_RELOCATION_TABLE`,
//! `IMAGE_DVRT_ARM64X_FIXUP_RECORD`) and Microsoft's ARM64EC ABI notes.
//!
//! Everything here is read from the file: the table rows, their file
//! offsets, the rewritten header fields of the x64 view. Nothing is
//! inferred from code bytes. Every count and address is bounded and
//! checked against the image; a row that does not check is dropped with a
//! reason in `partial_reasons`, so a caller can tell a complete map from a
//! partial one.

use serde::{Deserialize, Serialize};

/// At most this many code map rows are read (the record's count is a
/// 32-bit field of the file).
pub(crate) const MAX_CODE_RANGES: usize = 4096;
/// At most this many entry-point ranges, redirections or extra x64
/// runtime-function rows are read.
pub(crate) const MAX_TABLE_ROWS: usize = 65_536;
/// The largest dynamic value relocation table that is read.
pub(crate) const MAX_DVRT_BYTES: usize = 16 << 20;
/// At most this many ARM64X fixups are decoded.
pub(crate) const MAX_ARM64X_FIXUPS: usize = 1 << 20;
/// At most this many fixups of the PE headers are listed.
const MAX_HEADER_FIXUPS: usize = 256;

const MACHINE_I386: u16 = 0x014c;
const MACHINE_AMD64: u16 = 0x8664;
const MACHINE_ARM64: u16 = 0xaa64;
const SECTION_EXECUTE: u32 = 0x2000_0000;
const SECTION_CODE: u32 = 0x0000_0020;
/// `IMAGE_DYNAMIC_RELOCATION_ARM64X`.
const DVRT_SYMBOL_ARM64X: u64 = 6;

/// The architecture a code map row declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeArchitecture {
    /// Native ARM64 code (ARM64X code map type 0, or an ARM64 range of an
    /// x86 CHPE image).
    Arm64,
    /// ARM64EC code (type 1): ARM64 instructions under the x64-compatible
    /// register and calling rules.
    Arm64ec,
    /// x64 code (type 2).
    X64,
    /// x86 code of an x86 CHPE image.
    X86,
}

impl CodeArchitecture {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::Arm64ec => "arm64ec",
            Self::X64 => "x64",
            Self::X86 => "x86",
        }
    }

    /// Whether ARM64 instructions are decoded here.
    pub(crate) fn is_arm64(self) -> bool {
        matches!(self, Self::Arm64 | Self::Arm64ec)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HybridKind {
    /// Machine ARM64 with an ARM64EC metadata record: an ARM64X image.
    Arm64x,
    /// Machine AMD64 with an ARM64EC metadata record.
    Arm64ec,
    /// Machine i386 with x86 CHPE metadata.
    ChpeX86,
}

/// One row of the code map, checked against the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HybridCodeRange {
    pub start: u64,
    /// Exclusive.
    pub end: u64,
    pub architecture: CodeArchitecture,
    /// File offset of the row in the code map.
    pub row_file_offset: u64,
}

/// `IMAGE_ARM64EC_CODE_RANGE_ENTRY_POINT`: the entry point for calls
/// into a range of code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HybridEntryPointRange {
    pub start: u64,
    pub end: u64,
    pub entry_point: u64,
}

/// `IMAGE_ARM64EC_REDIRECTION_ENTRY`: calls to `source` are redirected to
/// `destination`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HybridRedirection {
    pub source: u64,
    pub destination: u64,
}

/// A named pointer field of the metadata record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HybridPointer {
    pub field: &'static str,
    pub address: u64,
}

/// One x64 `RUNTIME_FUNCTION` row of the extra runtime-function table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HybridRuntimeFunction {
    pub start: u64,
    pub end: u64,
    pub unwind_info: u64,
    pub row_file_offset: u64,
}

/// A fixup of the PE headers by the ARM64X relocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeaderFixup {
    pub field: String,
    pub rva: u32,
    pub size: u8,
    /// The value the x64 view holds (for a zero fill, zero).
    pub value: u64,
}

/// The x64 view that the ARM64X dynamic relocations describe.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Arm64xView {
    pub table_address: u64,
    pub table_file_offset: u64,
    pub version: u32,
    pub fixups: usize,
    pub zero_fills: usize,
    pub values: usize,
    pub deltas: usize,
    /// Fixups of the PE headers, decoded by field.
    pub header_fixups: Vec<HeaderFixup>,
    /// The machine of the x64 view, when a fixup rewrites it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine: Option<u16>,
    /// The entry point of the x64 view, when a fixup rewrites it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<u64>,
    /// Other dynamic relocation kinds present, by symbol.
    pub other_symbols: Vec<u64>,
    pub truncated: bool,
}

/// The hybrid metadata of a PE image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeHybrid {
    pub kind: HybridKind,
    pub machine: u16,
    pub metadata_address: u64,
    pub metadata_file_offset: u64,
    pub version: u32,
    /// Sorted, non-overlapping and inside executable section data.
    pub code_ranges: Vec<HybridCodeRange>,
    /// The record's own count, before rows were checked or capped.
    pub declared_code_ranges: u64,
    pub entry_point_ranges: Vec<HybridEntryPointRange>,
    pub redirections: Vec<HybridRedirection>,
    pub extra_runtime_functions: Vec<HybridRuntimeFunction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alternate_entry_point: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auxiliary_iat: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auxiliary_iat_copy: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auxiliary_delay_import_iat: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auxiliary_delay_import_iat_copy: Option<u64>,
    /// The dispatcher and helper pointers the loader fills.
    pub pointers: Vec<HybridPointer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x64_view: Option<Arm64xView>,
    /// Why a part of the metadata was not used. Empty when every row
    /// checked.
    pub partial_reasons: Vec<String>,
}

impl PeHybrid {
    /// The code map row that holds `address`.
    pub(crate) fn range_at(&self, address: u64) -> Option<&HybridCodeRange> {
        let index = self
            .code_ranges
            .partition_point(|range| range.start <= address)
            .checked_sub(1)?;
        let range = &self.code_ranges[index];
        (address < range.end).then_some(range)
    }

    /// The end of the run of rows of one instruction set (ARM64 and
    /// ARM64EC rows continue each other) that starts with the row at
    /// `address`.
    pub(crate) fn run_end(&self, address: u64) -> Option<u64> {
        let first = self.range_at(address)?;
        let arm64 = first.architecture.is_arm64();
        let mut end = first.end;
        while let Some(next) = self.range_at(end) {
            if next.start != end || next.architecture.is_arm64() != arm64 {
                break;
            }
            end = next.end;
        }
        Some(end)
    }

    /// Whether every declared code map row was read and checked.
    #[cfg(test)]
    pub(crate) fn code_map_is_complete(&self) -> bool {
        self.declared_code_ranges == self.code_ranges.len() as u64
            && !self
                .partial_reasons
                .iter()
                .any(|reason| reason.starts_with(CODE_MAP_REASON))
    }

    /// Ranges of one family, merged: ARM64 instructions (`arm64` true) or
    /// x64 instructions.
    pub(crate) fn ranges_of(&self, arm64: bool) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        for range in &self.code_ranges {
            let wanted = if arm64 {
                range.architecture.is_arm64()
            } else {
                range.architecture == CodeArchitecture::X64
            };
            if !wanted {
                continue;
            }
            match out.last_mut() {
                Some(last) if last.1 == range.start => last.1 = range.end,
                _ => out.push((range.start, range.end)),
            }
        }
        out
    }
}

const CODE_MAP_REASON: &str = "code map: ";

/// The `pe_hybrid` section of `inspect`: the metadata with its tables
/// paged, and what analysis does with each kind of range.
#[derive(Debug, Clone, Serialize)]
pub struct PeHybridReport {
    /// `complete` when every row checked, `partial` when some part was
    /// dropped (see `partial_reasons`), `failed` when the declared metadata
    /// could not be read.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<PeHybrid>,
    /// Code bytes per architecture over the checked code map rows.
    pub bytes_by_architecture: Vec<(CodeArchitecture, u64)>,
    pub code_range_count: usize,
    pub offset: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    /// How instruction analysis treats the ranges of this kind of image.
    pub analysis: &'static str,
}

const ARM64X_ANALYSIS: &str = "observed code map: x64 ranges are decoded and decompiled as x86-64, ARM64 and ARM64EC ranges as AArch64; control flow that crosses into a range of the other instruction set ends the function partial. Sweep profile v121 and later, and analyze or decompile of one function, use the map; earlier sweep profiles decode the whole image as AArch64";
const ARM64EC_ANALYSIS: &str = "unsupported: this image's machine is AMD64 and analysis decodes it as x86-64 throughout, including its ARM64EC ranges; use the code map to tell which functions are not x64 code";
const CHPE_X86_ANALYSIS: &str = "unsupported: analysis decodes this image as x86 throughout, including its ARM64 ranges; use the code map to tell which functions are not x86 code";

/// The report of a read (or failed) metadata record, its code map paged
/// by `offset` and `limit` (at least one row), the other tables capped at
/// `limit` rows.
pub(crate) fn report(
    status: Result<Option<&PeHybrid>, &str>,
    offset: usize,
    limit: usize,
) -> Option<PeHybridReport> {
    let hybrid = match status {
        Ok(None) => return None,
        Err(error) => {
            return Some(PeHybridReport {
                status: "failed",
                error: Some(error.to_owned()),
                metadata: None,
                bytes_by_architecture: Vec::new(),
                code_range_count: 0,
                offset,
                next_offset: None,
                analysis: "the declared hybrid metadata could not be read; analysis uses the image machine",
            });
        }
        Ok(Some(hybrid)) => hybrid,
    };
    let limit = limit.max(1);
    let mut bytes = std::collections::BTreeMap::new();
    for range in &hybrid.code_ranges {
        *bytes.entry(range.architecture).or_insert(0) += range.end - range.start;
    }
    let mut metadata = hybrid.clone();
    let count = metadata.code_ranges.len();
    let end = offset.saturating_add(limit).min(count);
    metadata.code_ranges = metadata
        .code_ranges
        .get(offset.min(count)..end)
        .unwrap_or_default()
        .to_vec();
    metadata.entry_point_ranges.truncate(limit);
    metadata.redirections.truncate(limit);
    metadata.extra_runtime_functions.truncate(limit);
    if let Some(view) = &mut metadata.x64_view {
        view.header_fixups.truncate(limit.max(16));
    }
    Some(PeHybridReport {
        status: if hybrid.partial_reasons.is_empty() {
            "complete"
        } else {
            "partial"
        },
        error: None,
        bytes_by_architecture: bytes.into_iter().collect(),
        code_range_count: count,
        offset,
        next_offset: (end < count).then_some(end),
        analysis: match hybrid.kind {
            HybridKind::Arm64x => ARM64X_ANALYSIS,
            HybridKind::Arm64ec => ARM64EC_ANALYSIS,
            HybridKind::ChpeX86 => CHPE_X86_ANALYSIS,
        },
        metadata: Some(metadata),
    })
}

/// A section of the image as its header declares it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SectionLayout {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

/// The header facts the parser needs.
pub(crate) struct PeLayout {
    pub machine: u16,
    pub pe64: bool,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    /// File offset of the `PE\0\0` signature.
    pub nt_offset: u32,
    pub load_config: (u32, u32),
    pub sections: Vec<SectionLayout>,
}

impl PeLayout {
    /// The file offset of `rva` when `len` bytes from it are file data of
    /// one section (or of the headers).
    fn file_offset(&self, rva: u32, len: u32) -> Option<u64> {
        let end = rva.checked_add(len)?;
        if end <= self.size_of_headers {
            return Some(u64::from(rva));
        }
        self.sections.iter().find_map(|section| {
            let offset = rva.checked_sub(section.virtual_address)?;
            (offset.checked_add(len)? <= section.raw_size)
                .then(|| u64::from(section.raw_offset) + u64::from(offset))
        })
    }

    /// Whether `rva` is a byte of an executable section's file data. A code
    /// map row may span the alignment gap between two code sections, so
    /// only its start is required to be one.
    fn executable(&self, rva: u32) -> bool {
        self.sections.iter().any(|section| {
            section.characteristics & (SECTION_EXECUTE | SECTION_CODE) != 0
                && rva >= section.virtual_address
                && rva - section.virtual_address < section.raw_size.min(section.virtual_size)
        })
    }

    fn rva_of(&self, address: u64) -> Option<u32> {
        u32::try_from(address.checked_sub(self.image_base)?).ok()
    }
}

/// The header facts of a PE file, read from its DOS, NT and section
/// headers. `None` when they are not a PE image's.
pub(crate) fn layout<F: FileBytes + ?Sized>(file: &F) -> Option<PeLayout> {
    let dos = file.read(0, 0x40)?;
    if dos.get(..2)? != b"MZ" {
        return None;
    }
    let nt_offset = u32_at(&dos, 0x3c)?;
    let nt = file.read(u64::from(nt_offset), 24)?;
    if nt.get(..4)? != b"PE\0\0" {
        return None;
    }
    let machine = u16_at(&nt, 4)?;
    let sections = usize::from(u16_at(&nt, 6)?).min(96);
    let optional_size = u16_at(&nt, 20)?;
    let optional = file.read(u64::from(nt_offset) + 24, usize::from(optional_size))?;
    let pe64 = match u16_at(&optional, 0)? {
        0x20b => true,
        0x10b => false,
        _ => return None,
    };
    let image_base = if pe64 {
        u64_at(&optional, 24)?
    } else {
        u64::from(u32_at(&optional, 28)?)
    };
    let size_of_image = u32_at(&optional, 56)?;
    let size_of_headers = u32_at(&optional, 60)?;
    let (count_at, directories) = if pe64 { (108, 112) } else { (92, 96) };
    let directory_count = u32_at(&optional, count_at)?;
    let load_config = if directory_count > 10 {
        (
            u32_at(&optional, directories + 80).unwrap_or(0),
            u32_at(&optional, directories + 84).unwrap_or(0),
        )
    } else {
        (0, 0)
    };
    let table = file.read(
        u64::from(nt_offset) + 24 + u64::from(optional_size),
        sections * 40,
    )?;
    let sections = table
        .chunks_exact(40)
        .map(|row| SectionLayout {
            virtual_size: u32_at(row, 8).unwrap_or(0),
            virtual_address: u32_at(row, 12).unwrap_or(0),
            raw_size: u32_at(row, 16).unwrap_or(0),
            raw_offset: u32_at(row, 20).unwrap_or(0),
            characteristics: u32_at(row, 36).unwrap_or(0),
        })
        .collect();
    Some(PeLayout {
        machine,
        pe64,
        image_base,
        size_of_image,
        size_of_headers,
        nt_offset,
        load_config,
        sections,
    })
}

/// Reads `len` bytes at a file offset.
pub(crate) trait FileBytes {
    fn read(&self, offset: u64, len: usize) -> Option<Vec<u8>>;
}

impl FileBytes for [u8] {
    fn read(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        let start = usize::try_from(offset).ok()?;
        self.get(start..start.checked_add(len)?).map(<[u8]>::to_vec)
    }
}

struct Reader<'a, F: FileBytes + ?Sized> {
    layout: &'a PeLayout,
    file: &'a F,
}

impl<F: FileBytes + ?Sized> Reader<'_, F> {
    fn bytes(&self, rva: u32, len: u32) -> Option<(u64, Vec<u8>)> {
        let offset = self.layout.file_offset(rva, len)?;
        Some((offset, self.file.read(offset, len as usize)?))
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// Load configuration fields: CHPEMetadataPointer, DynamicValueRelocTable,
/// DynamicValueRelocTableOffset and DynamicValueRelocTableSection.
struct LoadConfig {
    chpe: u64,
    dvrt: u64,
    dvrt_offset: u32,
    dvrt_section: u16,
}

fn load_config<F: FileBytes + ?Sized>(reader: &Reader<'_, F>) -> Option<LoadConfig> {
    let (rva, size) = reader.layout.load_config;
    if rva == 0 {
        return None;
    }
    let header = reader.bytes(rva, 4)?.1;
    // The structure's own Size field bounds the fields present, as does
    // the directory size.
    let declared = u32_at(&header, 0)?.min(size.max(4)).min(0x400);
    let (_, bytes) = reader.bytes(rva, declared)?;
    let field = |offset: usize, width: usize| -> u64 {
        if offset + width > bytes.len() {
            return 0;
        }
        match width {
            2 => u64::from(u16_at(&bytes, offset).unwrap_or(0)),
            4 => u64::from(u32_at(&bytes, offset).unwrap_or(0)),
            _ => u64_at(&bytes, offset).unwrap_or(0),
        }
    };
    Some(if reader.layout.pe64 {
        LoadConfig {
            dvrt: field(0xc0, 8),
            chpe: field(0xc8, 8),
            dvrt_offset: field(0xe0, 4) as u32,
            dvrt_section: field(0xe4, 2) as u16,
        }
    } else {
        LoadConfig {
            dvrt: field(0x78, 4),
            chpe: field(0x7c, 4),
            dvrt_offset: field(0x88, 4) as u32,
            dvrt_section: field(0x8c, 2) as u16,
        }
    })
}

/// Parse the hybrid metadata. `None` when the image has no CHPE metadata
/// pointer (an ordinary image); `Err` when it has one that does not lead
/// to a readable record.
pub(crate) fn parse<F: FileBytes + ?Sized>(
    layout: &PeLayout,
    file: &F,
) -> Result<Option<PeHybrid>, String> {
    let reader = Reader { layout, file };
    let Some(config) = load_config(&reader) else {
        return Ok(None);
    };
    if config.chpe == 0 {
        return Ok(None);
    }
    let kind = match layout.machine {
        MACHINE_ARM64 => HybridKind::Arm64x,
        MACHINE_AMD64 => HybridKind::Arm64ec,
        MACHINE_I386 => HybridKind::ChpeX86,
        other => {
            return Err(format!(
                "CHPE metadata pointer in an image of machine 0x{other:04x}"
            ));
        }
    };
    let metadata_rva = layout.rva_of(config.chpe).ok_or_else(|| {
        format!(
            "CHPE metadata pointer 0x{:x} is outside the image",
            config.chpe
        )
    })?;
    let (record_size, minimum) = match kind {
        HybridKind::ChpeX86 => (48, 12),
        _ => (92, 80),
    };
    let (metadata_file_offset, record) = reader
        .bytes(metadata_rva, record_size)
        .or_else(|| reader.bytes(metadata_rva, minimum))
        .ok_or_else(|| format!("CHPE metadata at RVA 0x{metadata_rva:x} is not file data"))?;
    let word = |index: usize| u32_at(&record, index * 4);
    let version = word(0).unwrap_or(0);
    let mut hybrid = PeHybrid {
        kind,
        machine: layout.machine,
        metadata_address: config.chpe,
        metadata_file_offset,
        version,
        code_ranges: Vec::new(),
        declared_code_ranges: 0,
        entry_point_ranges: Vec::new(),
        redirections: Vec::new(),
        extra_runtime_functions: Vec::new(),
        alternate_entry_point: None,
        auxiliary_iat: None,
        auxiliary_iat_copy: None,
        auxiliary_delay_import_iat: None,
        auxiliary_delay_import_iat_copy: None,
        pointers: Vec::new(),
        x64_view: None,
        partial_reasons: Vec::new(),
    };
    let address = |rva: u32| (rva != 0).then(|| layout.image_base + u64::from(rva));
    if kind == HybridKind::ChpeX86 {
        // IMAGE_CHPE_METADATA_X86: Version, CHPECodeAddressRangeOffset,
        // CHPECodeAddressRangeCount, then the WowA64 helper pointers.
        if !(1..=4).contains(&version) {
            hybrid.partial_reasons.push(format!(
                "x86 CHPE metadata version {version} is not a known version (1 to 4)"
            ));
        }
        code_map(
            &reader,
            &mut hybrid,
            word(1).unwrap_or(0),
            word(2).unwrap_or(0),
        );
        const NAMES: [&str; 7] = [
            "WowA64ExceptionHandlerFunctionPointer",
            "WowA64DispatchCallFunctionPointer",
            "WowA64DispatchIndirectCallFunctionPointer",
            "WowA64DispatchIndirectCallCfgFunctionPointer",
            "WowA64DispatchRetFunctionPointer",
            "WowA64DispatchRetLeafFunctionPointer",
            "WowA64DispatchJumpFunctionPointer",
        ];
        for (index, field) in NAMES.into_iter().enumerate() {
            // These hold virtual addresses in a 32-bit image.
            if let Some(value) = word(3 + index).filter(|value| *value != 0) {
                hybrid.pointers.push(HybridPointer {
                    field,
                    address: u64::from(value),
                });
            }
        }
        return Ok(Some(hybrid));
    }
    // IMAGE_ARM64EC_METADATA.
    if !(1..=2).contains(&version) {
        hybrid.partial_reasons.push(format!(
            "ARM64EC metadata version {version} is not a known version (1 or 2); its fields are read as version 2"
        ));
    }
    code_map(
        &reader,
        &mut hybrid,
        word(1).unwrap_or(0),
        word(2).unwrap_or(0),
    );
    entry_point_ranges(
        &reader,
        &mut hybrid,
        word(3).unwrap_or(0),
        word(12).unwrap_or(0),
    );
    redirections(
        &reader,
        &mut hybrid,
        word(4).unwrap_or(0),
        word(13).unwrap_or(0),
    );
    extra_runtime_functions(
        &reader,
        &mut hybrid,
        word(16).unwrap_or(0),
        word(17).unwrap_or(0),
    );
    const POINTERS: [(usize, &str); 8] = [
        (5, "__os_arm64x_dispatch_call_no_redirect"),
        (6, "__os_arm64x_dispatch_ret"),
        (7, "__os_arm64x_dispatch_call"),
        (8, "__os_arm64x_dispatch_icall"),
        (9, "__os_arm64x_dispatch_icall_cfg"),
        (14, "GetX64InformationFunctionPointer"),
        (15, "SetX64InformationFunctionPointer"),
        (18, "__os_arm64x_dispatch_fptr"),
    ];
    for (index, field) in POINTERS {
        if let Some(address) = word(index).and_then(address) {
            hybrid.pointers.push(HybridPointer { field, address });
        }
    }
    hybrid.alternate_entry_point = word(10).and_then(address);
    hybrid.auxiliary_iat = word(11).and_then(address);
    hybrid.auxiliary_iat_copy = word(19).and_then(address);
    if version >= 2 {
        hybrid.auxiliary_delay_import_iat = word(20).and_then(address);
        hybrid.auxiliary_delay_import_iat_copy = word(21).and_then(address);
    }
    if kind == HybridKind::Arm64x {
        match arm64x_view(&reader, &config) {
            Ok(view) => hybrid.x64_view = view,
            Err(reason) => hybrid
                .partial_reasons
                .push(format!("ARM64X dynamic relocations: {reason}")),
        }
        if hybrid.x64_view.is_none() {
            hybrid.partial_reasons.push(
                "ARM64X image without ARM64X dynamic relocations: its x64 view is not described"
                    .to_owned(),
            );
        }
    }
    Ok(Some(hybrid))
}

fn code_map<F: FileBytes + ?Sized>(
    reader: &Reader<'_, F>,
    hybrid: &mut PeHybrid,
    rva: u32,
    count: u32,
) {
    hybrid.declared_code_ranges = u64::from(count);
    if count == 0 {
        hybrid.partial_reasons.push(format!(
            "{CODE_MAP_REASON}the metadata declares no code ranges"
        ));
        return;
    }
    let rows = (count as usize).min(MAX_CODE_RANGES);
    if rows < count as usize {
        hybrid.partial_reasons.push(format!(
            "{CODE_MAP_REASON}{count} rows declared; only the first {MAX_CODE_RANGES} are read"
        ));
    }
    let Some((offset, bytes)) = reader.bytes(rva, rows as u32 * 8) else {
        hybrid.partial_reasons.push(format!(
            "{CODE_MAP_REASON}{rows} rows at RVA 0x{rva:x} are not file data"
        ));
        return;
    };
    let layout = reader.layout;
    let mut ranges = Vec::with_capacity(rows);
    for (index, row) in bytes.chunks_exact(8).enumerate() {
        let start_field = u32_at(row, 0).unwrap_or(0);
        let length = u32_at(row, 4).unwrap_or(0);
        let row_file_offset = offset + index as u64 * 8;
        let (start, architecture) = if hybrid.kind == HybridKind::ChpeX86 {
            // NativeCode:1, AddressBits:31.
            let architecture = if start_field & 1 != 0 {
                CodeArchitecture::Arm64
            } else {
                CodeArchitecture::X86
            };
            (start_field & !1, architecture)
        } else {
            let architecture = match start_field & 3 {
                0 => CodeArchitecture::Arm64,
                1 => CodeArchitecture::Arm64ec,
                2 => CodeArchitecture::X64,
                _ => {
                    hybrid.partial_reasons.push(format!(
                        "{CODE_MAP_REASON}row {index} has the reserved type 3; the range is not used"
                    ));
                    continue;
                }
            };
            (start_field & !3, architecture)
        };
        if length == 0 {
            hybrid.partial_reasons.push(format!(
                "{CODE_MAP_REASON}row {index} is empty; the range is not used"
            ));
            continue;
        }
        let in_image = start
            .checked_add(length)
            .is_some_and(|end| end <= layout.size_of_image);
        if !in_image || !layout.executable(start) {
            hybrid.partial_reasons.push(format!(
                "{CODE_MAP_REASON}row {index} [RVA 0x{start:x}, +0x{length:x}) does not start in executable section data or ends past the image; the range is not used"
            ));
            continue;
        }
        ranges.push(HybridCodeRange {
            start: layout.image_base + u64::from(start),
            end: layout.image_base + u64::from(start) + u64::from(length),
            architecture,
            row_file_offset,
        });
    }
    ranges.sort_by_key(|range| (range.start, range.end));
    // Overlapping rows give one address two architectures: neither is used.
    let mut keep = vec![true; ranges.len()];
    for index in 1..ranges.len() {
        let (previous, current) = (ranges[index - 1], ranges[index]);
        if current.start < previous.end {
            keep[index - 1] = false;
            keep[index] = false;
            hybrid.partial_reasons.push(format!(
                "{CODE_MAP_REASON}ranges at 0x{:x} and 0x{:x} overlap; neither is used",
                previous.start, current.start
            ));
        }
    }
    hybrid.code_ranges = ranges
        .into_iter()
        .zip(keep)
        .filter_map(|(range, keep)| keep.then_some(range))
        .collect();
}

fn table<F: FileBytes + ?Sized>(
    reader: &Reader<'_, F>,
    hybrid: &mut PeHybrid,
    name: &str,
    rva: u32,
    count: u32,
    row: u32,
) -> Option<(u64, Vec<u8>)> {
    if rva == 0 || count == 0 {
        return None;
    }
    let rows = (count as usize).min(MAX_TABLE_ROWS);
    if rows < count as usize {
        hybrid.partial_reasons.push(format!(
            "{name}: {count} rows declared; only the first {MAX_TABLE_ROWS} are read"
        ));
    }
    let bytes = reader.bytes(rva, rows as u32 * row);
    if bytes.is_none() {
        hybrid.partial_reasons.push(format!(
            "{name}: {rows} rows at RVA 0x{rva:x} are not file data"
        ));
    }
    bytes
}

fn in_image(layout: &PeLayout, rva: u32) -> Option<u64> {
    (rva < layout.size_of_image).then(|| layout.image_base + u64::from(rva))
}

fn entry_point_ranges<F: FileBytes + ?Sized>(
    reader: &Reader<'_, F>,
    hybrid: &mut PeHybrid,
    rva: u32,
    count: u32,
) {
    let name = "code range entry points";
    let Some((_, bytes)) = table(reader, hybrid, name, rva, count, 12) else {
        return;
    };
    for (index, row) in bytes.chunks_exact(12).enumerate() {
        let (start, end, entry) = (
            u32_at(row, 0).unwrap_or(0),
            u32_at(row, 4).unwrap_or(0),
            u32_at(row, 8).unwrap_or(0),
        );
        let layout = reader.layout;
        if start >= end || end > layout.size_of_image || entry >= layout.size_of_image {
            hybrid.partial_reasons.push(format!(
                "{name}: row {index} is outside the image or empty; it is not used"
            ));
            continue;
        }
        hybrid.entry_point_ranges.push(HybridEntryPointRange {
            start: layout.image_base + u64::from(start),
            end: layout.image_base + u64::from(end),
            entry_point: layout.image_base + u64::from(entry),
        });
    }
}

fn redirections<F: FileBytes + ?Sized>(
    reader: &Reader<'_, F>,
    hybrid: &mut PeHybrid,
    rva: u32,
    count: u32,
) {
    let name = "redirection metadata";
    let Some((_, bytes)) = table(reader, hybrid, name, rva, count, 8) else {
        return;
    };
    for (index, row) in bytes.chunks_exact(8).enumerate() {
        let (source, destination) = (u32_at(row, 0).unwrap_or(0), u32_at(row, 4).unwrap_or(0));
        let layout = reader.layout;
        match (in_image(layout, source), in_image(layout, destination)) {
            (Some(source), Some(destination)) => hybrid.redirections.push(HybridRedirection {
                source,
                destination,
            }),
            _ => hybrid.partial_reasons.push(format!(
                "{name}: row {index} is outside the image; it is not used"
            )),
        }
    }
}

fn extra_runtime_functions<F: FileBytes + ?Sized>(
    reader: &Reader<'_, F>,
    hybrid: &mut PeHybrid,
    rva: u32,
    size: u32,
) {
    let name = "extra x64 runtime functions";
    if size % 12 != 0 {
        hybrid.partial_reasons.push(format!(
            "{name}: table size {size} is not a multiple of 12; the trailing bytes are not read"
        ));
    }
    let Some((offset, bytes)) = table(reader, hybrid, name, rva, size / 12, 12) else {
        return;
    };
    for (index, row) in bytes.chunks_exact(12).enumerate() {
        let (start, end, unwind) = (
            u32_at(row, 0).unwrap_or(0),
            u32_at(row, 4).unwrap_or(0),
            u32_at(row, 8).unwrap_or(0),
        );
        let start_address = reader.layout.image_base + u64::from(start);
        let in_x64 = hybrid.range_at(start_address).is_some_and(|range| {
            range.architecture == CodeArchitecture::X64
                && u64::from(end) + reader.layout.image_base <= range.end
        });
        if start >= end || !in_x64 {
            hybrid.partial_reasons.push(format!(
                "{name}: row {index} [RVA 0x{start:x}, 0x{end:x}) is not inside one x64 code range; it is not used"
            ));
            continue;
        }
        hybrid.extra_runtime_functions.push(HybridRuntimeFunction {
            start: start_address,
            end: reader.layout.image_base + u64::from(end),
            unwind_info: reader.layout.image_base + u64::from(unwind),
            row_file_offset: offset + index as u64 * 12,
        });
    }
}

/// Header field names by offset from the `PE\0\0` signature, with the
/// optional header's data directories.
fn header_field(layout: &PeLayout, rva: u32) -> String {
    let Some(relative) = rva.checked_sub(layout.nt_offset) else {
        return format!("headers+0x{rva:x}");
    };
    let optional = 24;
    let directories = optional + if layout.pe64 { 112 } else { 96 };
    const DIRECTORIES: [&str; 16] = [
        "export",
        "import",
        "resource",
        "exception",
        "security",
        "base_relocation",
        "debug",
        "architecture",
        "global_pointer",
        "tls",
        "load_config",
        "bound_import",
        "iat",
        "delay_import",
        "clr",
        "reserved",
    ];
    match relative {
        4 => "machine".to_owned(),
        r if r == optional + 16 => "address_of_entry_point".to_owned(),
        r if r >= directories && r < directories + 128 => {
            let index = ((r - directories) / 8) as usize;
            let part = if (r - directories) % 8 == 0 {
                "rva"
            } else {
                "size"
            };
            format!("data_directory.{}.{part}", DIRECTORIES[index])
        }
        r => format!("nt_headers+0x{r:x}"),
    }
}

fn arm64x_view<F: FileBytes + ?Sized>(
    reader: &Reader<'_, F>,
    config: &LoadConfig,
) -> Result<Option<Arm64xView>, String> {
    let layout = reader.layout;
    let rva = if config.dvrt_section != 0 {
        let section = layout
            .sections
            .get(usize::from(config.dvrt_section) - 1)
            .ok_or_else(|| format!("table section {} does not exist", config.dvrt_section))?;
        section
            .virtual_address
            .checked_add(config.dvrt_offset)
            .ok_or("table offset overflows")?
    } else if config.dvrt != 0 {
        layout
            .rva_of(config.dvrt)
            .ok_or("table address is outside the image")?
    } else {
        return Ok(None);
    };
    let (table_file_offset, header) = reader
        .bytes(rva, 8)
        .ok_or_else(|| format!("table header at RVA 0x{rva:x} is not file data"))?;
    let version = u32_at(&header, 0).unwrap_or(0);
    let size = u32_at(&header, 4).unwrap_or(0) as usize;
    if version != 1 {
        return Err(format!(
            "table version {version} is not read (only version 1)"
        ));
    }
    if size > MAX_DVRT_BYTES {
        return Err(format!("table of {size} bytes exceeds {MAX_DVRT_BYTES}"));
    }
    let (_, body) = reader
        .bytes(rva + 8, size as u32)
        .ok_or("table body is not file data")?;
    let mut view = Arm64xView {
        table_address: layout.image_base + u64::from(rva),
        table_file_offset,
        version,
        ..Arm64xView::default()
    };
    let header_size = if layout.pe64 { 12 } else { 8 };
    let mut at = 0;
    let mut found = false;
    while at + header_size <= body.len() {
        let symbol = if layout.pe64 {
            u64_at(&body, at).unwrap_or(0)
        } else {
            u64::from(u32_at(&body, at).unwrap_or(0))
        };
        let length = u32_at(&body, at + header_size - 4).unwrap_or(0) as usize;
        let start = at + header_size;
        let end = start
            .checked_add(length)
            .filter(|end| *end <= body.len())
            .ok_or("a relocation entry runs past the table")?;
        if symbol == DVRT_SYMBOL_ARM64X {
            found = true;
            arm64x_blocks(layout, &body[start..end], &mut view)?;
        } else if !view.other_symbols.contains(&symbol) {
            view.other_symbols.push(symbol);
        }
        at = end;
    }
    Ok(found.then_some(view))
}

fn arm64x_blocks(layout: &PeLayout, blocks: &[u8], view: &mut Arm64xView) -> Result<(), String> {
    let mut at = 0;
    while at + 8 <= blocks.len() {
        let page = u32_at(blocks, at).unwrap_or(0);
        let size = u32_at(blocks, at + 4).unwrap_or(0) as usize;
        if size < 8 || at + size > blocks.len() {
            return Err(format!("block at +0x{at:x} has an invalid size {size}"));
        }
        let mut entry = at + 8;
        let end = at + size;
        while entry + 2 <= end {
            let raw = u16_at(blocks, entry).unwrap_or(0);
            entry += 2;
            if raw == 0 {
                // Padding to the block's 4-byte alignment.
                continue;
            }
            if view.fixups == MAX_ARM64X_FIXUPS {
                view.truncated = true;
                return Ok(());
            }
            let rva = page
                .checked_add(u32::from(raw & 0xfff))
                .ok_or("fixup address overflows")?;
            let meta = (raw >> 14) as u8;
            let (size, value) = match (raw >> 12) & 3 {
                0 => {
                    view.zero_fills += 1;
                    (1u8 << meta, 0)
                }
                1 => {
                    let width = 1usize << meta;
                    let bytes = blocks
                        .get(entry..entry + width)
                        .filter(|_| entry + width <= end)
                        .ok_or("a value fixup runs past its block")?;
                    entry += width;
                    view.values += 1;
                    let mut value = [0; 8];
                    value[..width].copy_from_slice(bytes);
                    (width as u8, u64::from_le_bytes(value))
                }
                2 => {
                    // A 16-bit count of 4-byte (meta bit 1 clear) or 8-byte
                    // units, negative when meta bit 0 is set, added to the
                    // 4-byte value at the address.
                    let delta = u16_at(blocks, entry)
                        .filter(|_| entry + 2 <= end)
                        .ok_or("a delta fixup runs past its block")?;
                    entry += 2;
                    view.deltas += 1;
                    let scale = if meta & 2 != 0 { 8 } else { 4 };
                    let magnitude = i64::from(delta) * scale;
                    let signed = if meta & 1 != 0 { -magnitude } else { magnitude };
                    (4, signed as u64)
                }
                _ => return Err(format!("fixup at RVA 0x{rva:x} has the reserved type 3")),
            };
            view.fixups += 1;
            if rva < layout.size_of_headers && view.header_fixups.len() < MAX_HEADER_FIXUPS {
                let field = header_field(layout, rva);
                let kind = (raw >> 12) & 3;
                if kind == 1 && field == "machine" && size == 2 {
                    view.machine = Some(value as u16);
                }
                if kind == 1 && field == "address_of_entry_point" && size == 4 {
                    view.entry_point = Some(layout.image_base + value);
                }
                view.header_fixups.push(HeaderFixup {
                    field: if kind == 2 {
                        format!("{field} (delta)")
                    } else {
                        field
                    },
                    rva,
                    size,
                    value,
                });
            }
        }
        at = end;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

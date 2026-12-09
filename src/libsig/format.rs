//! The signature set file: format `zword-libsig`, version 1.
//!
//! A set is UTF-8 text, one record per line, fields separated by a tab.
//! Every free-text field is escaped (see [`escape`]) so that it holds no
//! tab, newline, or separator. `docs/library-signatures.md` describes the
//! format for people; this module is its only reader and writer.
//!
//! ```text
//! zword-libsig    1
//! set    name=libc    version=2.39    arch=x86_64    object_format=elf    source=/usr/lib/x86_64-linux-gnu/libc.a    source_sha256=<64 hex>    generator=zword 0.1.0    functions=2899
//! compiler    GCC:%20(Ubuntu%2013.3.0)%2013.3.0
//! skipped    too_large    1
//! f    <name>    <len>    <hash>    <prefix>    <masks>    <aliases>    <refs>    <member>
//! ```
//!
//! A function record holds:
//! - `name`: the symbol; `aliases`: other symbols naming the same code
//!   (`-` when none), comma separated;
//! - `len`: the length in bytes of the function's code, decimal;
//! - `hash`: FNV-1a 64 of the masked body, 16 hex digits;
//! - `prefix`: the first [`PREFIX_BYTES`] bytes (fewer when the function is
//!   shorter) with the mask applied, hex;
//! - `masks`: `-`, or comma separated `offset:mask` items: at the decimal
//!   byte offset, the hex mask bytes. A mask bit 1 keeps the bit; 0 marks a
//!   bit the linker may change (a relocated field). Bytes outside every item
//!   are kept whole;
//! - `refs`: `-`, or `;` separated `offset:kind:adjust:target` items: at the
//!   relocated field `offset`, a `call` to the function named `target`, the
//!   address of the `data` symbol (or function) named `target`, or a
//!   `str`ing whose first bytes are `target`. The referenced address is the
//!   field's address plus the field's value plus `adjust` (decimal, signed);
//!   on AArch64 the field value of a branch is its displacement in bytes;
//! - `member`: the archive member (object file) the function came from.

use std::{collections::BTreeMap, fmt::Write as _};

use anyhow::{Context, Result, bail, ensure};

/// The first line of every set file.
pub const MAGIC: &str = "zword-libsig";
pub const VERSION: u32 = 1;
/// Bytes of a function's start kept verbatim (masked) as its lookup key.
pub const PREFIX_BYTES: usize = 32;
/// Longest function a signature describes.
pub const MAX_FUNCTION_BYTES: u32 = 1 << 20;
/// Signatures one set holds at most.
pub const MAX_SIGNATURES: usize = 1_000_000;
/// Bytes of a set file read at most.
pub const MAX_SET_BYTES: u64 = 256 << 20;
/// References one signature keeps.
pub const MAX_REFS: usize = 8;
/// Aliases one signature keeps.
pub const MAX_ALIASES: usize = 16;
/// Bytes of a referenced string kept.
pub const MAX_STRING_REF: usize = 64;
/// Bytes of a name (after unescaping).
pub const MAX_NAME_BYTES: usize = 4096;
/// Mask items of one signature.
pub const MAX_MASKS: usize = 1 << 16;
/// Header values (compiler strings, skip reasons) kept.
pub const MAX_HEADER_ITEMS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub fn as_str(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "x86_64" => Some(Arch::X86_64),
            "aarch64" => Some(Arch::Aarch64),
            _ => None,
        }
    }
}

/// One masked range: `bits[i]` keeps the bits of byte `offset + i` it has set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mask {
    pub offset: u32,
    pub bits: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    Call,
    Str,
    Data,
}

impl RefKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RefKind::Call => "call",
            RefKind::Str => "str",
            RefKind::Data => "data",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// Offset of the relocated field (AArch64: of the instruction).
    pub offset: u32,
    pub kind: RefKind,
    pub adjust: i64,
    /// A function name, or the first bytes of a string (at most
    /// [`MAX_STRING_REF`]).
    pub target: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub name: String,
    pub aliases: Vec<String>,
    pub len: u32,
    pub hash: u64,
    pub prefix: Vec<u8>,
    pub masks: Vec<Mask>,
    pub refs: Vec<Reference>,
    pub member: String,
}

impl Signature {
    /// The keep-mask of the first `count` bytes.
    pub fn prefix_mask(&self, count: usize) -> Vec<u8> {
        let mut mask = vec![0xff; count];
        for item in &self.masks {
            let start = item.offset as usize;
            if start >= count {
                continue;
            }
            for (index, bits) in item.bits.iter().enumerate() {
                if let Some(slot) = mask.get_mut(start + index) {
                    *slot &= bits;
                }
            }
        }
        mask
    }

    /// Bits the masks keep, in bytes (rounded down).
    pub fn solid_bytes(&self) -> u32 {
        let masked: u32 = self
            .masks
            .iter()
            .flat_map(|item| item.bits.iter())
            .map(|bits| bits.count_zeros())
            .sum();
        (self.len.saturating_mul(8).saturating_sub(masked)) / 8
    }
}

/// FNV-1a 64 of `bytes` masked by `masks` (offsets relative to `bytes`).
pub fn masked_hash(bytes: &[u8], masks: &[Mask]) -> u64 {
    fnv64(&apply_masks(bytes, masks))
}

/// FNV-1a 64.
pub fn fnv64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Sort masks by offset and merge overlapping or adjacent items.
pub fn normalize_masks(masks: &mut Vec<Mask>, len: u32) {
    let mut bytes: BTreeMap<u32, u8> = BTreeMap::new();
    for item in masks.iter() {
        for (index, bits) in item.bits.iter().enumerate() {
            let Some(at) = item.offset.checked_add(index as u32) else {
                continue;
            };
            if at >= len {
                continue;
            }
            *bytes.entry(at).or_insert(0xff) &= bits;
        }
    }
    let mut out: Vec<Mask> = Vec::new();
    for (at, bits) in bytes {
        if bits == 0xff {
            continue;
        }
        match out.last_mut() {
            Some(last) if last.offset + last.bits.len() as u32 == at => last.bits.push(bits),
            _ => out.push(Mask {
                offset: at,
                bits: vec![bits],
            }),
        }
    }
    *masks = out;
}

/// Apply masks to a copy of `bytes`.
pub fn apply_masks(bytes: &[u8], masks: &[Mask]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for item in masks {
        for (index, bits) in item.bits.iter().enumerate() {
            if let Some(slot) = out.get_mut(item.offset as usize + index) {
                *slot &= bits;
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetHeader {
    pub name: String,
    pub version: String,
    pub arch: Option<Arch>,
    /// `elf` or `coff`: the object format the set was built from.
    pub object_format: String,
    pub source: String,
    pub source_sha256: String,
    pub generator: String,
    pub compilers: Vec<String>,
    /// Functions not described, by reason.
    pub skipped: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default)]
pub struct SigSet {
    pub header: SetHeader,
    pub signatures: Vec<Signature>,
}

/// Escape bytes that are not printable ASCII or are separators: `%XX`.
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if (0x21..=0x7e).contains(&byte) && !b"%,;:=\t".contains(&byte) {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub fn unescape(text: &str, max: usize) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(max));
    let mut index = 0;
    while index < bytes.len() {
        ensure!(out.len() < max, "a field exceeds {max} bytes");
        if bytes[index] == b'%' {
            let digits = text
                .get(index + 1..index + 3)
                .context("a truncated escape")?;
            out.push(u8::from_str_radix(digits, 16).context("a malformed escape")?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    Ok(out)
}

fn unescape_name(text: &str) -> Result<String> {
    let bytes = unescape(text, MAX_NAME_BYTES)?;
    ensure!(!bytes.is_empty(), "an empty name");
    String::from_utf8(bytes).context("a name that is not UTF-8")
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex(text: &str, max: usize) -> Result<Vec<u8>> {
    ensure!(
        text.len() % 2 == 0 && text.len() / 2 <= max,
        "malformed hex"
    );
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).context("malformed hex"))
        .collect()
}

/// Write a set as text.
pub fn write(set: &SigSet) -> String {
    let header = &set.header;
    let mut out = String::new();
    let _ = writeln!(out, "{MAGIC}\t{VERSION}");
    let _ = writeln!(
        out,
        "set\tname={}\tversion={}\tarch={}\tobject_format={}\tsource={}\tsource_sha256={}\tgenerator={}\tfunctions={}",
        escape(header.name.as_bytes()),
        escape(header.version.as_bytes()),
        header.arch.map_or("unknown", Arch::as_str),
        escape(header.object_format.as_bytes()),
        escape(header.source.as_bytes()),
        escape(header.source_sha256.as_bytes()),
        escape(header.generator.as_bytes()),
        set.signatures.len()
    );
    for compiler in header.compilers.iter().take(MAX_HEADER_ITEMS) {
        let _ = writeln!(out, "compiler\t{}", escape(compiler.as_bytes()));
    }
    for (reason, count) in header.skipped.iter().take(MAX_HEADER_ITEMS) {
        let _ = writeln!(out, "skipped\t{}\t{count}", escape(reason.as_bytes()));
    }
    for signature in &set.signatures {
        let masks = if signature.masks.is_empty() {
            "-".to_owned()
        } else {
            signature
                .masks
                .iter()
                .map(|item| format!("{}:{}", item.offset, hex(&item.bits)))
                .collect::<Vec<_>>()
                .join(",")
        };
        let aliases = if signature.aliases.is_empty() {
            "-".to_owned()
        } else {
            signature
                .aliases
                .iter()
                .map(|alias| escape(alias.as_bytes()))
                .collect::<Vec<_>>()
                .join(",")
        };
        let refs = if signature.refs.is_empty() {
            "-".to_owned()
        } else {
            signature
                .refs
                .iter()
                .map(|item| {
                    format!(
                        "{}:{}:{}:{}",
                        item.offset,
                        item.kind.as_str(),
                        item.adjust,
                        escape(&item.target)
                    )
                })
                .collect::<Vec<_>>()
                .join(";")
        };
        let _ = writeln!(
            out,
            "f\t{}\t{}\t{:016x}\t{}\t{masks}\t{aliases}\t{refs}\t{}",
            escape(signature.name.as_bytes()),
            signature.len,
            signature.hash,
            hex(&signature.prefix),
            escape(signature.member.as_bytes()),
        );
    }
    out
}

/// Parse a set. Every field is checked: a damaged or foreign file is an
/// error, never a partial set.
pub fn parse(text: &str) -> Result<SigSet> {
    ensure!(
        text.len() as u64 <= MAX_SET_BYTES,
        "a signature set holds at most {MAX_SET_BYTES} bytes"
    );
    let mut lines = text.lines().enumerate();
    let (_, first) = lines.next().context("an empty signature set")?;
    let mut magic = first.split('\t');
    ensure!(
        magic.next() == Some(MAGIC),
        "not a zword signature set (no {MAGIC} line)"
    );
    let version: u32 = magic
        .next()
        .context("no format version")?
        .parse()
        .context("a malformed format version")?;
    ensure!(
        version == VERSION,
        "signature set format version {version} is not supported (this build reads {VERSION})"
    );
    let mut set = SigSet::default();
    let mut declared = None;
    let mut seen_header = false;
    for (number, line) in lines {
        let line_number = number + 1;
        if line.is_empty() {
            continue;
        }
        let result = (|| -> Result<()> {
            let mut fields = line.split('\t');
            match fields.next() {
                Some("set") => {
                    ensure!(!seen_header, "a second set line");
                    seen_header = true;
                    for field in fields {
                        let (key, value) = field.split_once('=').context("a malformed field")?;
                        let text = || -> Result<String> {
                            String::from_utf8(unescape(value, MAX_NAME_BYTES)?).context("not UTF-8")
                        };
                        match key {
                            "name" => set.header.name = text()?,
                            "version" => set.header.version = text()?,
                            "arch" => set.header.arch = Arch::parse(value),
                            "object_format" => set.header.object_format = text()?,
                            "source" => set.header.source = text()?,
                            "source_sha256" => set.header.source_sha256 = text()?,
                            "generator" => set.header.generator = text()?,
                            "functions" => {
                                let count: usize = value.parse().context("functions")?;
                                ensure!(count <= MAX_SIGNATURES, "too many functions");
                                declared = Some(count);
                            }
                            // Later versions of version 1 writers may add keys.
                            _ => {}
                        }
                    }
                }
                Some("compiler") => {
                    if set.header.compilers.len() < MAX_HEADER_ITEMS {
                        let value = fields.next().context("no compiler")?;
                        set.header.compilers.push(
                            String::from_utf8_lossy(&unescape(value, MAX_NAME_BYTES)?).into_owned(),
                        );
                    }
                }
                Some("skipped") => {
                    if set.header.skipped.len() < MAX_HEADER_ITEMS {
                        let reason = String::from_utf8_lossy(&unescape(
                            fields.next().context("no reason")?,
                            MAX_NAME_BYTES,
                        )?)
                        .into_owned();
                        let count: u64 = fields
                            .next()
                            .context("no count")?
                            .parse()
                            .context("count")?;
                        set.header.skipped.insert(reason, count);
                    }
                }
                Some("f") => {
                    ensure!(seen_header, "a function before the set line");
                    ensure!(
                        set.signatures.len() < MAX_SIGNATURES,
                        "more than {MAX_SIGNATURES} functions"
                    );
                    set.signatures.push(parse_function(fields)?);
                }
                Some(other) => bail!("unknown record {other:?}"),
                None => {}
            }
            Ok(())
        })();
        result.with_context(|| format!("signature set line {line_number}"))?;
    }
    ensure!(seen_header, "no set line");
    ensure!(
        set.header.arch.is_some(),
        "the set names no known architecture"
    );
    if let Some(count) = declared {
        ensure!(
            count == set.signatures.len(),
            "the set declares {count} functions and holds {}",
            set.signatures.len()
        );
    }
    Ok(set)
}

fn parse_function<'a>(mut fields: impl Iterator<Item = &'a str>) -> Result<Signature> {
    let mut next = |what: &str| fields.next().with_context(|| format!("no {what}"));
    let name = unescape_name(next("name")?)?;
    let len: u32 = next("length")?.parse().context("length")?;
    ensure!(
        (1..=MAX_FUNCTION_BYTES).contains(&len),
        "length {len} out of range"
    );
    let hash = u64::from_str_radix(next("hash")?, 16).context("hash")?;
    let prefix = unhex(next("prefix")?, PREFIX_BYTES)?;
    ensure!(
        prefix.len() == (len as usize).min(PREFIX_BYTES),
        "the prefix length does not match the function length"
    );
    let masks_text = next("masks")?;
    let mut masks = Vec::new();
    if masks_text != "-" {
        for item in masks_text.split(',') {
            ensure!(masks.len() < MAX_MASKS, "too many masks");
            let (offset, bits) = item.split_once(':').context("a malformed mask")?;
            let offset: u32 = offset.parse().context("mask offset")?;
            let bits = unhex(bits, MAX_FUNCTION_BYTES as usize)?;
            ensure!(
                !bits.is_empty() && u64::from(offset) + bits.len() as u64 <= u64::from(len),
                "a mask outside the function"
            );
            masks.push(Mask { offset, bits });
        }
        ensure!(
            masks
                .windows(2)
                .all(|pair| pair[0].offset + pair[0].bits.len() as u32 <= pair[1].offset),
            "masks out of order or overlapping"
        );
    }
    let aliases_text = next("aliases")?;
    let mut aliases = Vec::new();
    if aliases_text != "-" {
        for alias in aliases_text.split(',') {
            ensure!(aliases.len() < MAX_ALIASES, "too many aliases");
            aliases.push(unescape_name(alias)?);
        }
    }
    let refs_text = next("references")?;
    let mut refs = Vec::new();
    if refs_text != "-" {
        for item in refs_text.split(';') {
            ensure!(refs.len() < MAX_REFS, "too many references");
            let mut parts = item.splitn(4, ':');
            let offset: u32 = parts
                .next()
                .context("reference offset")?
                .parse()
                .context("reference offset")?;
            ensure!(offset < len, "a reference outside the function");
            let kind = match parts.next() {
                Some("call") => RefKind::Call,
                Some("str") => RefKind::Str,
                Some("data") => RefKind::Data,
                _ => bail!("an unknown reference kind"),
            };
            let adjust: i64 = parts
                .next()
                .context("reference adjust")?
                .parse()
                .context("reference adjust")?;
            let target = unescape(
                parts.next().context("reference target")?,
                MAX_NAME_BYTES.max(MAX_STRING_REF),
            )?;
            ensure!(!target.is_empty(), "an empty reference target");
            refs.push(Reference {
                offset,
                kind,
                adjust,
                target,
            });
        }
    }
    let member = String::from_utf8_lossy(&unescape(next("member")?, MAX_NAME_BYTES)?).into_owned();
    let signature = Signature {
        name,
        aliases,
        len,
        hash,
        prefix,
        masks,
        refs,
        member,
    };
    let mask = signature.prefix_mask(signature.prefix.len());
    ensure!(
        signature
            .prefix
            .iter()
            .zip(&mask)
            .all(|(byte, bits)| byte & !bits == 0),
        "the prefix has bits its mask clears"
    );
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SigSet {
        let body = [0x55u8, 0x48, 0x89, 0xe5, 0xe8, 1, 2, 3, 4, 0x5d, 0xc3];
        let masks = vec![Mask {
            offset: 5,
            bits: vec![0; 4],
        }];
        SigSet {
            header: SetHeader {
                name: "libdemo".into(),
                version: "1.0 beta".into(),
                arch: Some(Arch::X86_64),
                object_format: "elf".into(),
                source: "/tmp/lib demo.a".into(),
                source_sha256: "ab".repeat(32),
                generator: "zword test".into(),
                compilers: vec!["GCC: (Ubuntu) 13.3.0".into()],
                skipped: BTreeMap::from([("too_short".into(), 3)]),
            },
            signatures: vec![Signature {
                name: "demo:fn%1".into(),
                aliases: vec!["__demo".into()],
                len: body.len() as u32,
                hash: masked_hash(&body, &masks),
                prefix: apply_masks(&body, &masks),
                masks,
                refs: vec![Reference {
                    offset: 5,
                    kind: RefKind::Str,
                    adjust: 4,
                    target: b"hello;\tworld".to_vec(),
                }],
                member: "demo.o".into(),
            }],
        }
    }

    #[test]
    fn a_set_survives_writing_and_reading() {
        let set = sample();
        let text = write(&set);
        let read = parse(&text).unwrap();
        assert_eq!(read.header, set.header);
        assert_eq!(read.signatures, set.signatures);
        assert_eq!(read.signatures[0].solid_bytes(), 7);
    }

    #[test]
    fn the_hash_ignores_masked_bytes_only() {
        let masks = vec![Mask {
            offset: 1,
            bits: vec![0x0f, 0],
        }];
        let a = masked_hash(&[1, 0x12, 0x34, 9], &masks);
        let b = masked_hash(&[1, 0xf2, 0x99, 9], &masks);
        let c = masked_hash(&[1, 0x13, 0x34, 9], &masks);
        assert_eq!(a, b);
        assert_ne!(a, c);
        let mut items = vec![
            Mask {
                offset: 3,
                bits: vec![0, 0],
            },
            Mask {
                offset: 2,
                bits: vec![0xf0, 0xff],
            },
        ];
        normalize_masks(&mut items, 4);
        assert_eq!(
            items,
            vec![Mask {
                offset: 2,
                bits: vec![0xf0, 0]
            }]
        );
    }

    #[test]
    fn damaged_sets_are_refused() {
        let text = write(&sample());
        for (from, to) in [
            ("zword-libsig\t1", "zword-libsig\t2"),
            ("zword-libsig\t1", "elf"),
            ("functions=1", "functions=2"),
            ("arch=x86_64", "arch=mips"),
            ("\t11\t", "\t0\t"),
            ("\t11\t", "\t99999999999\t"),
            ("5:00000000", "9:00000000"),
            ("5:00000000", "5:0000zz00"),
            ("5:str:4:", "5:jmp:4:"),
            ("5:str:4:", "50:str:4:"),
            ("%3B", "%3"),
        ] {
            assert!(text.contains(from), "{from}");
            let damaged = text.replacen(from, to, 1);
            assert!(parse(&damaged).is_err(), "{from} -> {to}");
        }
        // A prefix byte with a masked bit set.
        let damaged = text.replacen("554889e5e800000000", "554889e5e8ff000000", 1);
        assert!(parse(&damaged).is_err());
        // Random truncation never panics.
        for cut in 0..text.len() {
            let _ = parse(&text[..cut]);
        }
    }
}

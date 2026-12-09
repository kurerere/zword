//! Generator and check of the native replay harness's type shim,
//! `benchmarks/replay/native-replay/shims/zword_types.h`.
//!
//! The library typing pass prints C and Windows type names (`DWORD`,
//! `HWND`, `size_t`, `EFI_GUID *`) taken from the prototype database and
//! from the built-in tables in [`super::known`]. The replay harness compiles
//! zword's text against `include/zword.h`, which defines none of them, for
//! an x86-64 Linux target. The shim defines every name the pass can print,
//! once per data model, with the widths and signedness zword's own model
//! gives it, spelled with the fixed-width types of `zword.h` only (never
//! `long`, which is 64 bits under the Linux target but 32 under LLP64):
//!
//! - every typedef of the Windows table (LLP64, under `ZW_LLP64`, which the
//!   translator defines for PE text) and of the Posix table (LP64, the
//!   default: ELF and Mach-O);
//! - every name in the spellings of the built-in tables reachable from the
//!   driver and UEFI entry signatures (LLP64) and the OpenSSL `BIO`
//!   functions (both models).
//!
//! Structures and unions stay incomplete (only pointers to them are
//! printed), enumerations are `int32_t`, function types are unprototyped
//! (`ret ()`), `const` is dropped. A name whose definition would need a type
//! zword does not model is left out, and a pointer to one becomes `void *`.
//! Under `ZW_TYPES_CHECK` each model ends with static assertions of the
//! size and signedness zword's model gives each name, so a header that
//! compiles under that flag agrees with the pass.
//!
//! Regenerate with `ZWORD_WRITE_TYPE_SHIM=1 cargo test --lib type_shim`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;

use super::known::{self, FnSig, K, Layout, To};
use crate::decompile::protos::{
    DataModel, Family, FloatKind, IntKind, Signedness, TypeKind, TypeRef,
};

const HEADER: &str = "benchmarks/replay/native-replay/shims/zword_types.h";

/// Names `include/zword.h` defines (or C reserves): never redefined.
const PROVIDED: &[&str] = &[
    "uint8_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "int8_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "uint128_t",
    "int128_t",
    "uintptr_t",
    "bool",
    "flags_t",
    "true",
    "false",
];

const C_WORDS: &[&str] = &[
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool",
    "const", "volatile", "restrict", "struct", "union", "enum", "typedef", "static", "extern",
    "auto", "register", "inline", "sizeof", "return", "if", "else", "for", "while", "do", "switch",
    "case", "default", "break", "continue", "goto", "_Complex", "__int128",
];

/// A type as the shim writes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Ct {
    Void,
    Bool,
    /// Plain `char`.
    Char,
    Int {
        bytes: u8,
        signed: bool,
    },
    Float(&'static str),
    /// Another name: a typedef of the shim or one `zword.h` provides.
    Named(String),
    /// `struct tag` / `union tag`.
    Tag(&'static str, String),
    Ptr(Box<Ct>),
    Arr(Box<Ct>, Option<u32>),
    /// Unprototyped function type returning the inner type.
    Fn(Box<Ct>),
}

impl Ct {
    fn ptr(inner: Ct) -> Ct {
        Ct::Ptr(Box::new(inner))
    }

    fn base(&self) -> String {
        match self {
            Ct::Void => "void".into(),
            Ct::Bool => "_Bool".into(),
            Ct::Char => "char".into(),
            Ct::Int { bytes, signed } => {
                format!(
                    "{}int{}_t",
                    if *signed { "" } else { "u" },
                    u32::from(*bytes) * 8
                )
            }
            Ct::Float(name) => (*name).into(),
            Ct::Named(name) => name.clone(),
            Ct::Tag(kind, tag) => format!("{kind} {tag}"),
            Ct::Ptr(_) | Ct::Arr(..) | Ct::Fn(_) => unreachable!("not a base type"),
        }
    }

    /// C declaration of `inner` with this type.
    fn declare(&self, inner: &str) -> String {
        match self {
            Ct::Ptr(pointee) => {
                let declarator = format!("*{inner}");
                match **pointee {
                    Ct::Arr(..) | Ct::Fn(_) => pointee.declare(&format!("({declarator})")),
                    _ => pointee.declare(&declarator),
                }
            }
            Ct::Arr(element, len) => {
                let len = len.map(|len| len.to_string()).unwrap_or_default();
                element.declare(&format!("{inner}[{len}]"))
            }
            Ct::Fn(ret) => ret.declare(&format!("{inner}()")),
            base => format!("{} {inner}", base.base()),
        }
    }

    fn refs(&self, out: &mut BTreeSet<String>) {
        match self {
            Ct::Named(name) => {
                out.insert(name.clone());
            }
            Ct::Ptr(inner) | Ct::Arr(inner, _) | Ct::Fn(inner) => inner.refs(out),
            _ => {}
        }
    }
}

fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A name the shim may define.
fn definable(name: &str) -> bool {
    is_identifier(name)
        && !C_WORDS.contains(&name)
        && !PROVIDED.contains(&name)
        && !["zw_", "zr_", "ZW_", "ZR_", "__builtin"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// A name a definition may refer to.
fn nameable(name: &str) -> bool {
    definable(name) || PROVIDED.contains(&name)
}

fn int_ct(kind: IntKind, model: DataModel) -> Ct {
    if kind == IntKind::Char {
        return Ct::Char;
    }
    Ct::Int {
        bytes: kind.bytes(model),
        signed: kind.signedness() == Signedness::Signed,
    }
}

fn float_ct(kind: FloatKind, model: DataModel) -> Ct {
    Ct::Float(match kind {
        FloatKind::Float => "float",
        FloatKind::Double => "double",
        // MSVC's `long double` is binary64; the target's is x87.
        FloatKind::LongDouble if model == DataModel::Llp64 => "double",
        FloatKind::LongDouble => "long double",
        FloatKind::Float128 => "__float128",
    })
}

/// The shim's spelling of a type of the prototype tables, or `None` when
/// zword does not model it.
fn proto_ct(ty: TypeRef, model: DataModel, depth: usize) -> Option<Ct> {
    if depth > 48 {
        return None;
    }
    Some(match ty.kind() {
        TypeKind::Void => Ct::Void,
        TypeKind::Bool => Ct::Bool,
        TypeKind::Int(kind) => int_ct(kind, model),
        TypeKind::Float(kind) => float_ct(kind, model),
        TypeKind::Pointer { pointee, .. } => {
            Ct::ptr(proto_ct(pointee, model, depth + 1).unwrap_or(Ct::Void))
        }
        TypeKind::Typedef { name, target } => {
            if nameable(name) {
                Ct::Named(name.to_owned())
            } else {
                proto_ct(target, model, depth + 1)?
            }
        }
        TypeKind::Struct(tag) if is_identifier(tag) => Ct::Tag("struct", tag.to_owned()),
        TypeKind::Union(tag) if is_identifier(tag) => Ct::Tag("union", tag.to_owned()),
        TypeKind::Struct(_) | TypeKind::Union(_) => return None,
        TypeKind::Enum(_) => Ct::Int {
            bytes: 4,
            signed: true,
        },
        TypeKind::Function(signature) => Ct::Fn(Box::new(
            proto_ct(signature.return_type(), model, depth + 1).unwrap_or(Ct::Void),
        )),
        TypeKind::Array { element, len } => {
            Ct::Arr(Box::new(proto_ct(element, model, depth + 1)?), len)
        }
        TypeKind::Handle => Ct::ptr(Ct::Void),
        TypeKind::VaList => Ct::Named("va_list".into()),
        TypeKind::Unsupported(_) => return None,
    })
}

/// One way a name was defined, with what zword's model says of it.
#[derive(Debug, Clone)]
struct Candidate {
    ty: Ct,
    size: Option<u32>,
    /// `Some(signed)` for an integer whose signedness zword fixes.
    signed: Option<bool>,
    origin: &'static str,
}

#[derive(Default)]
struct Collect {
    /// Name, then its distinct candidates with how often each was seen.
    names: BTreeMap<String, Vec<(Candidate, usize)>>,
    enum_tags: BTreeSet<String>,
    seen_layouts: HashSet<&'static str>,
    seen_sigs: HashSet<*const FnSig>,
}

impl Collect {
    fn add(&mut self, name: &str, candidate: Candidate) {
        let list = self.names.entry(name.to_owned()).or_default();
        match list.iter_mut().find(|(known, _)| known.ty == candidate.ty) {
            Some((_, count)) => *count += 1,
            None => list.push((candidate, 1)),
        }
    }

    fn table(&mut self, family: Family, model: DataModel) {
        for ty in family.table().type_refs() {
            match ty.kind() {
                TypeKind::Typedef { name, target } if definable(name) => {
                    let Some(ct) = proto_ct(target, model, 0) else {
                        continue;
                    };
                    let signed = match ty.resolved().kind() {
                        TypeKind::Int(kind) => match kind.signedness() {
                            Signedness::Signed => Some(true),
                            Signedness::Unsigned => Some(false),
                            Signedness::Plain => None,
                        },
                        TypeKind::Enum(_) => Some(true),
                        _ => None,
                    };
                    self.add(
                        name,
                        Candidate {
                            ty: ct,
                            size: ty.size(model),
                            signed,
                            origin: family.name(),
                        },
                    );
                }
                TypeKind::Enum(tag) if definable(tag) => {
                    self.enum_tags.insert(tag.to_owned());
                }
                _ => {}
            }
        }
    }

    // --- built-in tables -------------------------------------------------

    fn known_root(&mut self, signature: &'static FnSig) {
        self.walk_sig(signature);
    }

    fn walk_sig(&mut self, signature: &'static FnSig) {
        if !self.seen_sigs.insert(std::ptr::from_ref(signature)) {
            return;
        }
        if let Some(ret) = &signature.ret {
            self.k(ret);
        }
        for (_, ty) in signature.params {
            self.k(ty);
        }
    }

    fn walk_layout(&mut self, layout: &'static Layout) {
        if !self.seen_layouts.insert(layout.tag) {
            return;
        }
        for field in layout.fields {
            self.k(&field.ty);
        }
    }

    fn walk_to(&mut self, to: &To) {
        match to {
            To::Opaque(_) => {}
            To::Struct(layout) => self.walk_layout(layout),
            To::Fn(signature) => self.walk_sig(signature),
            To::Type(inner) => self.k(inner),
        }
    }

    /// Defines every name in the spelling of `ty`.
    fn k(&mut self, ty: &K) {
        match *ty {
            K::U(name, bytes) | K::S(name, bytes) => {
                if definable(name) {
                    self.add(
                        name,
                        Candidate {
                            ty: Ct::Int {
                                bytes,
                                signed: matches!(ty, K::S(..)),
                            },
                            size: Some(u32::from(bytes)),
                            signed: Some(matches!(ty, K::S(..))),
                            origin: "known",
                        },
                    );
                }
            }
            K::P(spelling, to) => {
                let (base, stars) = split_spelling(spelling);
                if stars == 0 {
                    if definable(&base) {
                        self.add(
                            &base,
                            Candidate {
                                ty: Ct::ptr(to_ct(&to)),
                                size: Some(8),
                                signed: None,
                                origin: "known",
                            },
                        );
                    }
                } else {
                    self.pointee(&base, stars - 1, &to);
                }
                self.walk_to(&to);
            }
        }
    }

    /// Defines `base` so that `base` followed by `stars` stars is what
    /// `to` describes.
    fn pointee(&mut self, base: &str, stars: usize, to: &To) {
        if !definable(base) {
            return;
        }
        if stars > 0 {
            match to {
                // `inner` is spelled with one star less; `k` defines it.
                To::Type(_) => {}
                // Not described: the base names a structure.
                _ => self.opaque(base, ""),
            }
            return;
        }
        match to {
            To::Opaque(tag) => self.opaque(base, tag),
            To::Struct(layout) => self.add(
                base,
                Candidate {
                    ty: Ct::Tag("struct", layout.tag.to_owned()),
                    size: None,
                    signed: None,
                    origin: "known",
                },
            ),
            To::Fn(signature) => self.add(
                base,
                Candidate {
                    ty: Ct::Fn(Box::new(sig_ret(signature))),
                    size: None,
                    signed: None,
                    origin: "known",
                },
            ),
            To::Type(inner) => {
                let spelled_alike = match inner {
                    K::U(name, _) | K::S(name, _) | K::P(name, _) => {
                        split_spelling(name) == (base.to_owned(), 0)
                    }
                };
                if !spelled_alike {
                    let (size, signed) = match inner {
                        K::U(_, bytes) => (u32::from(*bytes), Some(false)),
                        K::S(_, bytes) => (u32::from(*bytes), Some(true)),
                        K::P(..) => (8, None),
                    };
                    self.add(
                        base,
                        Candidate {
                            ty: k_ct(inner),
                            size: Some(size),
                            signed,
                            origin: "known",
                        },
                    );
                }
            }
        }
    }

    fn opaque(&mut self, base: &str, tag: &str) {
        let ty = if !tag.is_empty() {
            Ct::Tag("struct", tag.to_owned())
        } else if base == "VOID" {
            Ct::Void
        } else {
            Ct::Tag("struct", base.to_owned())
        };
        self.add(
            base,
            Candidate {
                ty,
                size: None,
                signed: None,
                origin: "known",
            },
        );
    }
}

/// `const EFI_GUID **` → (`EFI_GUID`, 2).
fn split_spelling(spelling: &str) -> (String, usize) {
    let stars = spelling.matches('*').count();
    let base = spelling
        .replace('*', " ")
        .split_whitespace()
        .filter(|word| *word != "const")
        .collect::<Vec<_>>()
        .join(" ");
    (base, stars)
}

/// A C keyword spelling of an integer or `void`.
fn keyword_ct(base: &str, bytes: Option<u8>, signed: bool) -> Ct {
    match base {
        "void" => Ct::Void,
        "char" => Ct::Char,
        _ => Ct::Int {
            bytes: bytes.unwrap_or(match base {
                "unsigned char" | "signed char" => 1,
                "short" | "unsigned short" => 2,
                _ => 4,
            }),
            signed: signed && !base.starts_with("unsigned"),
        },
    }
}

/// A built-in type as a reference in a definition.
fn k_ct(ty: &K) -> Ct {
    match *ty {
        K::U(name, bytes) | K::S(name, bytes) => {
            if nameable(name) {
                Ct::Named(name.to_owned())
            } else {
                keyword_ct(name, Some(bytes), matches!(ty, K::S(..)))
            }
        }
        K::P(spelling, to) => {
            let (base, stars) = split_spelling(spelling);
            if stars == 0 {
                return if nameable(&base) {
                    Ct::Named(base)
                } else {
                    Ct::ptr(to_ct(&to))
                };
            }
            let mut ct = if nameable(&base) {
                Ct::Named(base)
            } else {
                keyword_ct(&base, None, true)
            };
            for _ in 0..stars {
                ct = Ct::ptr(ct);
            }
            ct
        }
    }
}

/// What a built-in pointer points to.
fn to_ct(to: &To) -> Ct {
    match to {
        To::Opaque("") => Ct::Void,
        To::Opaque(tag) => Ct::Tag("struct", (*tag).to_owned()),
        To::Struct(layout) => Ct::Tag("struct", layout.tag.to_owned()),
        To::Fn(signature) => Ct::Fn(Box::new(sig_ret(signature))),
        To::Type(inner) => k_ct(inner),
    }
}

fn sig_ret(signature: &FnSig) -> Ct {
    signature.ret.as_ref().map_or(Ct::Void, k_ct)
}

/// The definitions of one data model, in dependency order.
#[derive(Debug)]
pub(super) struct ModelShim {
    /// (name, definition line, size, signedness).
    pub defs: Vec<(String, String, Option<u32>, Option<bool>)>,
    pub enum_tags: Vec<String>,
    /// Names with definitions that disagree: the name, the one kept, the
    /// others.
    pub conflicts: Vec<(String, String, Vec<String>)>,
    /// Names defined more than one way with the same meaning.
    pub equivalent: usize,
    /// Names left out, with the reason.
    pub dropped: Vec<(String, &'static str)>,
    /// Complete structure definitions of the target layouts the
    /// array-types layer names fields of (`struct passwd { ... };`), with
    /// their size and field offsets.
    pub bodies: Vec<(String, u32, Vec<(&'static str, u32)>)>,
}

/// Resolution of a type through the chosen definitions, for comparing two
/// definitions of a name.
fn canon(ty: &Ct, chosen: &BTreeMap<String, Candidate>, depth: usize) -> String {
    if depth > 48 {
        return "deep".into();
    }
    match ty {
        Ct::Named(name) => match chosen.get(name) {
            Some(candidate) => canon(&candidate.ty, chosen, depth + 1),
            None if name == "uintptr_t" => "u64".into(),
            None => name.clone(),
        },
        Ct::Int { bytes, signed } => format!("{}{}", if *signed { "i" } else { "u" }, bytes * 8),
        Ct::Ptr(inner) => format!("ptr({})", canon(inner, chosen, depth + 1)),
        Ct::Arr(inner, len) => format!("arr({},{len:?})", canon(inner, chosen, depth + 1)),
        Ct::Fn(_) => "fn".into(),
        other => other.base(),
    }
}

fn build(collect: Collect) -> ModelShim {
    let mut builtin = BTreeMap::new();
    for (name, ty, size, signed) in [
        ("va_list", Ct::Named("__builtin_va_list".into()), None, None),
        (
            "intptr_t",
            Ct::Int {
                bytes: 8,
                signed: true,
            },
            Some(8),
            Some(true),
        ),
    ] {
        builtin.insert(
            name.to_owned(),
            Candidate {
                ty,
                size,
                signed,
                origin: "builtin",
            },
        );
    }
    // The candidate seen most often, then the first.
    let mut chosen: BTreeMap<String, Candidate> = builtin.clone();
    for (name, list) in &collect.names {
        if builtin.contains_key(name) {
            continue;
        }
        let best = list
            .iter()
            .enumerate()
            .max_by_key(|(index, (_, count))| (*count, std::cmp::Reverse(*index)))
            .map(|(_, (candidate, _))| candidate.clone())
            .expect("a name has a candidate");
        chosen.insert(name.clone(), best);
    }
    let mut conflicts = Vec::new();
    let mut equivalent = 0;
    for (name, list) in &collect.names {
        let kept = &chosen[name];
        let others: Vec<&Candidate> = list
            .iter()
            .map(|(candidate, _)| candidate)
            .filter(|candidate| candidate.ty != kept.ty)
            .collect();
        if others.is_empty() {
            continue;
        }
        let kept_canon = canon(&kept.ty, &chosen, 0);
        let differing: Vec<String> = others
            .iter()
            .filter(|candidate| canon(&candidate.ty, &chosen, 0) != kept_canon)
            .map(|candidate| format!("{} ({})", candidate.ty.declare(name), candidate.origin))
            .collect();
        if differing.is_empty() {
            equivalent += 1;
        } else {
            conflicts.push((
                name.clone(),
                format!("{} ({})", kept.ty.declare(name), kept.origin),
                differing,
            ));
        }
    }

    // Structure and union tags: the first kind seen for a tag wins.
    let mut tag_kind: BTreeMap<String, &'static str> = BTreeMap::new();
    for candidate in chosen.values() {
        note_tags(&candidate.ty, &mut tag_kind);
    }
    let mut dropped = Vec::new();
    // Drop what refers to a missing name (outside a pointer) or to a tag of
    // the other kind; pointers to them become `void *`. Repeat until stable.
    loop {
        let mut changed = false;
        let mut next = BTreeMap::new();
        for (name, candidate) in &chosen {
            match fixup(&candidate.ty, &chosen, &tag_kind) {
                Ok(ty) => {
                    changed |= ty != candidate.ty;
                    next.insert(
                        name.clone(),
                        Candidate {
                            ty,
                            ..candidate.clone()
                        },
                    );
                }
                Err(reason) => {
                    changed = true;
                    dropped.push((name.clone(), reason));
                }
            }
        }
        chosen = next;
        if !changed {
            break;
        }
    }

    // Dependency order: a name after every name it refers to.
    let mut defs = Vec::new();
    let mut state: BTreeMap<String, u8> = BTreeMap::new();
    fn visit(
        name: &str,
        chosen: &BTreeMap<String, Candidate>,
        state: &mut BTreeMap<String, u8>,
        defs: &mut Vec<(String, String, Option<u32>, Option<bool>)>,
        dropped: &mut Vec<(String, &'static str)>,
    ) -> bool {
        match state.get(name) {
            Some(2) => return true,
            Some(_) => return false,
            None => {}
        }
        let Some(candidate) = chosen.get(name) else {
            // Provided by zword.h or the compiler.
            return true;
        };
        state.insert(name.to_owned(), 1);
        let mut refs = BTreeSet::new();
        candidate.ty.refs(&mut refs);
        let mut ok = true;
        for dep in &refs {
            if dep != name {
                ok &= visit(dep, chosen, state, defs, dropped);
            } else {
                ok = false;
            }
        }
        if ok {
            state.insert(name.to_owned(), 2);
            defs.push((
                name.to_owned(),
                format!("typedef {};", candidate.ty.declare(name)),
                candidate.size,
                candidate.signed,
            ));
        } else {
            state.insert(name.to_owned(), 3);
            dropped.push((name.to_owned(), "cyclic definition"));
        }
        ok
    }
    for name in chosen.keys() {
        visit(name, &chosen, &mut state, &mut defs, &mut dropped);
    }
    let enum_tags = collect
        .enum_tags
        .into_iter()
        .filter(|tag| !tag_kind.contains_key(tag))
        .collect();
    dropped.sort();
    dropped.dedup();
    ModelShim {
        defs,
        enum_tags,
        conflicts,
        equivalent,
        dropped,
        bodies: Vec::new(),
    }
}

/// `struct tag { ... };` for a layout of plain, non-overlapping scalar
/// fields whose types the shim defines, padded to the documented offsets.
/// A layout with a union, a nested or array field, or a type the shim
/// left out gets none (the tag stays incomplete).
fn body(layout: &Layout, shim: &ModelShim) -> Option<(String, u32, Vec<(&'static str, u32)>)> {
    let defined: BTreeSet<&str> = shim.defs.iter().map(|(name, ..)| name.as_str()).collect();
    let mut fields: Vec<_> = layout.fields.iter().collect();
    fields.sort_by_key(|field| field.offset);
    let mut text = format!("struct {} {{", layout.tag);
    let mut at = 0;
    let mut offsets = Vec::new();
    for field in fields {
        if field.count != 1 || !is_identifier(field.name) || field.offset < at {
            return None;
        }
        let bytes = match field.ty {
            K::U(_, bytes) | K::S(_, bytes) => u32::from(bytes),
            K::P(..) => 8,
        };
        let ty = k_ct(&field.ty);
        let mut refs = BTreeSet::new();
        ty.refs(&mut refs);
        if refs
            .iter()
            .any(|name| !defined.contains(name.as_str()) && !PROVIDED.contains(&name.as_str()))
        {
            return None;
        }
        if field.offset > at {
            let _ = write!(text, " uint8_t zw_pad_{at:x}[{}];", field.offset - at);
        }
        let _ = write!(text, " {};", ty.declare(field.name));
        offsets.push((field.name, field.offset));
        at = field.offset + bytes;
    }
    if at > layout.size {
        return None;
    }
    if layout.size > at {
        let _ = write!(text, " uint8_t zw_pad_{at:x}[{}];", layout.size - at);
    }
    text.push_str(" };");
    Some((text, layout.size, offsets))
}

fn note_tags(ty: &Ct, tags: &mut BTreeMap<String, &'static str>) {
    match ty {
        Ct::Tag(kind, tag) => {
            tags.entry(tag.clone()).or_insert(kind);
        }
        Ct::Ptr(inner) | Ct::Arr(inner, _) | Ct::Fn(inner) => note_tags(inner, tags),
        _ => {}
    }
}

fn fixup(
    ty: &Ct,
    available: &BTreeMap<String, Candidate>,
    tags: &BTreeMap<String, &'static str>,
) -> Result<Ct, &'static str> {
    match ty {
        Ct::Named(name) => {
            if available.contains_key(name)
                || PROVIDED.contains(&name.as_str())
                || name == "__builtin_va_list"
            {
                Ok(ty.clone())
            } else {
                Err("refers to a type the shim cannot define")
            }
        }
        Ct::Tag(kind, tag) => {
            if tags.get(tag) == Some(kind) {
                Ok(ty.clone())
            } else {
                Err("names a tag the shim declares with the other of struct and union")
            }
        }
        Ct::Ptr(inner) => Ok(Ct::ptr(fixup(inner, available, tags).unwrap_or(Ct::Void))),
        Ct::Arr(inner, len) => {
            if incomplete(inner, available, 0) {
                return Err("array of a type whose layout zword does not record");
            }
            Ok(Ct::Arr(Box::new(fixup(inner, available, tags)?), *len))
        }
        Ct::Fn(ret) => Ok(Ct::Fn(Box::new(
            fixup(ret, available, tags).unwrap_or(Ct::Void),
        ))),
        _ => Ok(ty.clone()),
    }
}

/// A type C cannot make an array of.
fn incomplete(ty: &Ct, available: &BTreeMap<String, Candidate>, depth: usize) -> bool {
    match ty {
        Ct::Void | Ct::Tag(..) | Ct::Fn(_) | Ct::Arr(_, None) => true,
        Ct::Named(name) => available
            .get(name)
            .is_some_and(|candidate| depth > 48 || incomplete(&candidate.ty, available, depth + 1)),
        _ => false,
    }
}

pub(super) fn model(windows: bool) -> ModelShim {
    let mut collect = Collect::default();
    if windows {
        collect.table(Family::Windows, DataModel::Llp64);
        collect.known_root(&known::DRIVER_ENTRY);
        collect.known_root(&known::efi::IMAGE_ENTRY_POINT);
        for layout in [
            &known::UNICODE_STRING,
            &known::DRIVER_OBJECT,
            &known::DRIVER_EXTENSION,
            &known::efi::SYSTEM_TABLE,
            &known::efi::BOOT_SERVICES,
            &known::efi::RUNTIME_SERVICES,
            &known::efi::SIMPLE_TEXT_OUTPUT,
        ] {
            collect.walk_layout(layout);
        }
    } else {
        collect.table(Family::Posix, DataModel::Lp64);
    }
    for signature in &known::OPENSSL {
        collect.known_root(signature);
    }
    // The use-types layer's documented declarations: ntdll's on Windows,
    // Darwin's in the LP64 model.
    let declared: &[super::known::FnSig] = if windows {
        &super::declared::NTDLL
    } else {
        &super::declared::DARWIN
    };
    let frameworks: &[super::known::FnSig] = if windows {
        &[]
    } else {
        &super::declared::DARWIN_FRAMEWORKS
    };
    for signature in declared.iter().chain(frameworks) {
        collect.known_root(signature);
    }
    // The array-types layer's target layouts. `stat` differs between the
    // two LP64 ports and is left incomplete; the others are alike on both.
    let layouts: &[&'static Layout] = if windows {
        &[
            &known::nt::OBJECT_ATTRIBUTES,
            &known::nt::IO_STATUS_BLOCK,
            &known::nt::LIST_ENTRY,
            &known::nt::CLIENT_ID,
            &known::nt::RTL_BITMAP,
            &known::nt::RTL_CRITICAL_SECTION,
        ]
    } else {
        &[
            &known::posix::PASSWD,
            &known::posix::GROUP,
            &known::posix::TM,
            &known::posix::TIMESPEC,
            &known::posix::TIMEVAL,
        ]
    };
    for layout in layouts {
        collect.walk_layout(layout);
    }
    let mut shim = build(collect);
    shim.bodies = layouts
        .iter()
        .filter_map(|layout| body(layout, &shim))
        .collect();
    shim
}

fn write_model(out: &mut String, label: &str, shim: &ModelShim) {
    let _ = writeln!(
        out,
        "/* {label}: {} names, {} enumeration tags, {} names defined alike more than one way */",
        shim.defs.len(),
        shim.enum_tags.len(),
        shim.equivalent
    );
    for (name, kept, others) in &shim.conflicts {
        let _ = writeln!(
            out,
            "/* conflict {name}: kept `{kept}`; also `{}` */",
            others.join("`, `")
        );
    }
    for (name, reason) in &shim.dropped {
        let _ = writeln!(out, "/* left out {name}: {reason} */");
    }
    for tag in &shim.enum_tags {
        let _ = writeln!(out, "enum {tag} {{ zw_enum_{tag} }};");
    }
    for (_, line, _, _) in &shim.defs {
        out.push_str(line);
        out.push('\n');
    }
    for (line, _, _) in &shim.bodies {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("#ifdef ZW_TYPES_CHECK\n");
    for (line, size, offsets) in &shim.bodies {
        let tag = line
            .strip_prefix("struct ")
            .and_then(|rest| rest.split(' ').next())
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "_Static_assert(sizeof(struct {tag}) == {size}, \"struct {tag}\");"
        );
        for (field, offset) in offsets {
            let _ = writeln!(
                out,
                "_Static_assert(__builtin_offsetof(struct {tag}, {field}) == {offset}, \"{tag}.{field}\");"
            );
        }
    }
    for (name, _, size, signed) in &shim.defs {
        if let Some(size) = size {
            let _ = writeln!(out, "_Static_assert(sizeof({name}) == {size}, \"{name}\");");
        }
        if let Some(signed) = signed {
            let _ = writeln!(
                out,
                "_Static_assert((({name})-1 < ({name})0) == {}, \"{name} is {}\");",
                u8::from(*signed),
                if *signed { "signed" } else { "unsigned" }
            );
        }
    }
    out.push_str("#endif\n");
}

pub(super) fn generate() -> String {
    let mut out = String::new();
    out.push_str(
        "/* Type names zword's pseudocode prints, for the native replay harness.\n \
         * Generated by src/decompile/library_types/type_shim.rs from the prototype\n \
         * tables and the built-in tables of the library typing pass; do not edit.\n \
         * Regenerate: ZWORD_WRITE_TYPE_SHIM=1 cargo test --lib type_shim\n \
         *\n \
         * Include after zword.h. Define ZW_LLP64 for PE text (Windows, LLP64);\n \
         * the default is LP64 (ELF, Mach-O). Every definition uses the fixed-width\n \
         * types of zword.h, so the widths hold under the harness's Linux target.\n \
         * ZW_TYPES_CHECK adds static assertions of the size and signedness zword's\n \
         * model gives each name. */\n\
         #ifndef ZWORD_TYPES_H\n#define ZWORD_TYPES_H\n",
    );
    out.push_str("#if defined(ZW_LLP64)\n");
    write_model(&mut out, "LLP64 (PE)", &model(true));
    out.push_str("#else\n");
    write_model(&mut out, "LP64 (ELF, Mach-O)", &model(false));
    out.push_str("#endif\n#endif\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_path() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(HEADER)
    }

    #[test]
    fn checked_in_header_is_generated() {
        let text = generate();
        let path = header_path();
        if std::env::var_os("ZWORD_WRITE_TYPE_SHIM").is_some() {
            std::fs::write(&path, &text).expect("write the type shim");
        }
        for windows in [true, false] {
            let shim = model(windows);
            for (name, kept, others) in &shim.conflicts {
                eprintln!("type shim conflict {name}: kept {kept}; also {others:?}");
            }
        }
        let stored = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        assert!(
            stored == text,
            "{HEADER} is out of date: rerun with ZWORD_WRITE_TYPE_SHIM=1"
        );
    }

    fn find<'a>(
        shim: &'a ModelShim,
        name: &str,
    ) -> &'a (String, String, Option<u32>, Option<bool>) {
        shim.defs
            .iter()
            .find(|def| def.0 == name)
            .unwrap_or_else(|| panic!("{name} is not defined"))
    }

    #[test]
    fn key_names_have_the_model_widths() {
        let windows = model(true);
        for (name, line, size, signed) in [
            ("DWORD", "typedef uint32_t DWORD;", 4, Some(false)),
            ("LONG", "typedef int32_t LONG;", 4, Some(true)),
            ("ULONG", "typedef uint32_t ULONG;", 4, Some(false)),
            ("BOOL", "typedef int32_t BOOL;", 4, Some(true)),
            ("BYTE", "typedef uint8_t BYTE;", 1, Some(false)),
            ("WORD", "typedef uint16_t WORD;", 2, Some(false)),
            ("ULONG_PTR", "typedef uint64_t ULONG_PTR;", 8, Some(false)),
            ("LONG_PTR", "typedef int64_t LONG_PTR;", 8, Some(true)),
            ("HANDLE", "typedef void *HANDLE;", 8, None),
            ("PVOID", "typedef void *PVOID;", 8, None),
        ] {
            let def = find(&windows, name);
            assert_eq!(def.1, line, "{name}");
            assert_eq!((def.2, def.3), (Some(size), signed), "{name}");
        }
        for (name, size, signed) in [
            ("HWND", 8, None),
            ("LPCWSTR", 8, None),
            ("LRESULT", 8, Some(true)),
            ("WPARAM", 8, Some(false)),
            ("LPARAM", 8, Some(true)),
            ("SIZE_T", 8, Some(false)),
            ("HRESULT", 4, Some(true)),
        ] {
            let def = find(&windows, name);
            assert_eq!((def.2, def.3), (Some(size), signed), "{name}");
        }
        // Built-in names of the driver and UEFI tables.
        assert_eq!(
            find(&windows, "EFI_GUID").1,
            "typedef struct EFI_GUID EFI_GUID;"
        );
        assert_eq!(find(&windows, "CHAR16").1, "typedef uint16_t CHAR16;");
        assert_eq!(find(&windows, "VOID").1, "typedef void VOID;");
        assert_eq!(find(&windows, "BIO").1, "typedef struct bio_st BIO;");
        assert_eq!(find(&windows, "PDRIVER_DISPATCH").2, Some(8));
        assert!(
            find(&windows, "PDRIVER_DISPATCH")
                .1
                .contains("(*PDRIVER_DISPATCH)()")
        );

        let posix = model(false);
        // Spelled through glibc's internal names (`__pid_t`), which the
        // shim defines first.
        for (name, size, signed) in [
            ("size_t", 8, Some(false)),
            ("ssize_t", 8, Some(true)),
            ("off_t", 8, Some(true)),
            ("pid_t", 4, Some(true)),
            ("wchar_t", 4, Some(true)),
        ] {
            let def = find(&posix, name);
            assert_eq!((def.2, def.3), (Some(size), signed), "{name}");
        }
        assert!(find(&posix, "FILE").1.starts_with("typedef struct "));
        assert_eq!(find(&posix, "BIO").1, "typedef struct bio_st BIO;");
        // Nothing zword.h defines is redefined, and no line uses `long`
        // (64 bits under the harness's target).
        for shim in [&windows, &posix] {
            for (name, line, _, _) in &shim.defs {
                assert!(!PROVIDED.contains(&name.as_str()), "{name}");
                assert!(
                    !line
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .any(|word| word == "long")
                        || line.contains("long double"),
                    "{line}"
                );
            }
        }
    }
}

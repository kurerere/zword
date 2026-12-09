//! 32-bit x86 Windows calling conventions (PE i386 graphs, IR schema 49).
//!
//! A 32-bit call passes its arguments on the stack, and under `__stdcall`,
//! `__fastcall` and `__thiscall` the callee removes them itself with
//! `ret N` ("Argument passing and naming conventions", Microsoft Learn).
//! The stack pointer after a call therefore depends on the callee, and no
//! value of it can be assumed without evidence. This module reads that
//! evidence, labels where it came from, and models a call only when it
//! fixes the bytes the callee pops:
//!
//! - the callee's own code (observed, [`I386Basis::CalleeCode`]): every
//!   `ret N` of a direct callee with its stack pointer back at the return
//!   address, followed through the callee's pushes, pops, frame pointer and
//!   its own calls, and the registers ECX and EDX it reads before writing
//!   them (`__thiscall`, `__fastcall`). [`annotate`] records it in the
//!   caller's graph as `i386 callee stack:` warnings;
//! - an `@N` decoration of an import name (observed, [`I386Basis::Decoration`]);
//! - the declared prototype of an import (`WINAPI` is `__stdcall`; inferred
//!   from the prototype database, [`I386Basis::ImportPrototype`]);
//! - the caller removing the bytes it passed right after the call
//!   (`add esp, N`, `pop ecx`; inferred `__cdecl`, [`I386Basis::CallerCleanup`]).
//!
//! The same register evidence fixes a function's own interface: a function
//! whose entry reads ECX or EDX before writing them is `__thiscall` or
//! `__fastcall` (see [`own_convention`]), so its parameter list names those
//! registers and not only the stack words its returns pop. A body that
//! reads another register at entry, which no 32-bit convention passes,
//! keeps the convention its returns show; a read of the frame pointer EBP
//! is no such register, because a prologue helper may set it.
//!
//! Where none applies, or the evidence disagrees, the call keeps its opaque
//! effect with a reason saying which. A modeled call is `Effect::AbiCall`
//! under [`CallConvention::I386`], followed, when the callee pops bytes, by
//! the write `esp = esp + N` (see `callee_effects::kept_call`). The caller's
//! stack depth is then followed over its graph with the modeled calls: a
//! return whose stack pointer is not the one at entry, or a join whose paths
//! disagree about it, puts every call of the function back.
//!
//! [`annotate`] also attributes calls and jumps through import address
//! table slots (`call [__imp__X]`, and `call esi` after `mov esi,
//! [__imp__X]` on every path), as the x86-64 graph annotation does for
//! RIP-relative slots.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
    OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::analysis::{AnalysisProfile, FunctionGraph, InstructionRecord, Limits};
use crate::image::Image;
use crate::ir::{
    BinaryOp, CallConvention, ControlTarget, Effect, IrBlock, LiftStatus, Location, RegisterSlice,
    Value,
};
use crate::pe_import_calls::{PeImportTransfer, PeImportUse};
use crate::pe_metadata::PeImportTarget;

/// Prefix of the graph warning that lists, per direct callee, what its
/// code shows about its stack and register interface.
pub const CALLEE_STACK_WARNING_PREFIX: &str = "i386 callee stack: ";

/// The convention of one modeled call.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum I386Kind {
    /// Arguments on the stack, removed by the caller.
    Cdecl,
    /// Arguments on the stack, removed by the callee.
    Stdcall,
    /// The first two arguments in ECX and EDX, the rest on the stack,
    /// removed by the callee.
    Fastcall,
    /// `this` in ECX, the arguments on the stack, removed by the callee.
    Thiscall,
    /// The MSVC stack probe (`_alloca_probe`, `__chkstk`): it moves the
    /// stack pointer down by EAX bytes and returns.
    StackProbe,
}

impl I386Kind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cdecl => "i386_cdecl",
            Self::Stdcall => "i386_stdcall",
            Self::Fastcall => "i386_fastcall",
            Self::Thiscall => "i386_thiscall",
            Self::StackProbe => "i386_stack_probe",
        }
    }

    /// The registers a call reads: the stack pointer and the register
    /// arguments.
    pub const fn input_registers(self) -> &'static [&'static str] {
        match self {
            Self::Cdecl | Self::Stdcall => &["esp"],
            Self::Fastcall => &["esp", "ecx", "edx"],
            Self::Thiscall => &["esp", "ecx"],
            Self::StackProbe => &["esp", "eax"],
        }
    }

    /// Integer argument registers in parameter order.
    pub const fn argument_registers(self) -> &'static [&'static str] {
        match self {
            Self::Cdecl | Self::Stdcall | Self::StackProbe => &[],
            Self::Fastcall => &["ecx", "edx"],
            Self::Thiscall => &["ecx"],
        }
    }
}

/// What fixed the convention of a call.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum I386Basis {
    /// The callee's returns, read from its code (observed).
    CalleeCode,
    /// The `@N` of the import's decorated name (observed).
    Decoration,
    /// The import's declared prototype (inferred from the database).
    ImportPrototype,
    /// The caller removes the pushed arguments right after the call
    /// (inferred `__cdecl`).
    CallerCleanup,
    /// The function's own returns (its own interface).
    OwnReturns,
    /// The registers the function's own entry reads (its own interface):
    /// ECX for `__thiscall`, ECX and EDX for `__fastcall`.
    OwnEntry,
    /// The Control Flow Guard check slot the load configuration declares
    /// (observed): `__guard_check_icall_fptr`, called with the target in
    /// ECX and removing nothing.
    GuardCheck,
}

impl I386Basis {
    pub const fn name(self) -> &'static str {
        match self {
            Self::CalleeCode => "callee ret",
            Self::Decoration => "decorated name",
            Self::ImportPrototype => "import prototype",
            Self::CallerCleanup => "caller cleanup",
            Self::OwnReturns => "own returns",
            Self::OwnEntry => "own entry registers",
            Self::GuardCheck => "load config guard check",
        }
    }
}

/// A modeled 32-bit call.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct I386Call {
    pub kind: I386Kind,
    /// Bytes of arguments the callee removes when it returns (`ret N`).
    pub callee_pops: u16,
    /// Stack argument words the call passes, when the evidence fixes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_words: Option<u8>,
    pub basis: I386Basis,
}

// ---------------------------------------------------------------------------
// Evidence about a callee
// ---------------------------------------------------------------------------

/// What a callee's code shows about its interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CalleeStack {
    /// The `N` of every return, when all agree and each finds the stack
    /// pointer at the return address; otherwise why not.
    pub pops: Result<u16, String>,
    /// ECX or EDX read before the callee writes it.
    pub ecx: bool,
    pub edx: bool,
    /// A register outside the conventions' inputs read before it is
    /// written (EAX, EBX, ESI, EDI, EBP), other than to save it. The first
    /// such register, named in the call-site messages; [`Self::others`] has
    /// the whole set.
    pub other: Option<&'static str>,
    /// Every register outside the conventions' inputs read before it is
    /// written, by [`REGISTERS`] bit. The walk fills it; the warning text
    /// names only [`Self::other`], so [`Self::parse`] leaves it empty.
    pub others: u8,
    /// Bytes of stack arguments the callee reads above its return address.
    pub stack_read: u16,
    /// The address of an argument slot is used as a value: the callee may
    /// read any number of arguments (a variadic callee, a `va_list`).
    pub escapes: bool,
    /// The callee is the MSVC stack probe.
    pub probe: bool,
    /// The code of a callee that is one block without branches or calls
    /// ending in its return (observed bytes): a call to it can be composed
    /// exactly (`inline::compose`) when no convention describes it.
    pub straight: Option<Vec<u8>>,
    /// The address is the load configuration's guard check slot (the
    /// entry is a slot, not a callee).
    pub guard: bool,
}

impl Default for CalleeStack {
    fn default() -> Self {
        Self {
            pops: Err("not analyzed".to_owned()),
            ecx: false,
            edx: false,
            other: None,
            others: 0,
            stack_read: 0,
            escapes: false,
            probe: false,
            straight: None,
            guard: false,
        }
    }
}

#[path = "x86_32_inline.rs"]
mod inline;

/// Distinct callees summarized per function.
const MAX_SUMMARIZED_CALLEES: usize = 128;
/// Levels of nested direct callees a summary follows.
const NESTED_DEPTH: u32 = 2;
/// Bounds of one callee's traversal.
const SUMMARY_LIMITS: Limits = Limits {
    max_instructions: 4096,
    max_blocks: 512,
};
/// Summaries one thread keeps per image.
const MAX_CACHED: usize = 1 << 16;
/// Most stack argument words a call is shown with.
const MAX_STACK_WORDS: u16 = 64;

thread_local! {
    static CACHE: RefCell<(u64, HashMap<(u64, u32), CalleeStack>)> =
        RefCell::new((0, HashMap::new()));
    static IMPORTS: RefCell<Option<(u64, Option<std::sync::Arc<PeImportIndex>>)>> =
        const { RefCell::new(None) };
}

use crate::pe_metadata::PeImportIndex;

thread_local! {
    static GUARD: RefCell<Option<(u64, Option<u64>)>> = const { RefCell::new(None) };
}

/// The guard check slot of a PE32 image's load configuration, read once
/// per image and thread.
fn pe32_guard_slot(image: &Image, key: u64) -> Option<u64> {
    if let Some(known) = GUARD.with(|cache| {
        cache
            .borrow()
            .filter(|(image, _)| *image == key)
            .map(|(_, slot)| slot)
    }) {
        return known;
    }
    let slot = image.read_pe32_guard_check_slot().ok().flatten();
    GUARD.with(|cache| *cache.borrow_mut() = Some((key, slot)));
    slot
}

/// The import slots of a PE32 image, read once per image and thread.
pub(crate) fn pe32_imports(image: &Image, key: u64) -> Option<std::sync::Arc<PeImportIndex>> {
    if let Some(known) = IMPORTS.with(|cache| {
        cache
            .borrow()
            .as_ref()
            .filter(|(image, _)| *image == key)
            .map(|(_, index)| index.clone())
    }) {
        return known;
    }
    let index = image
        .read_pe32_import_index()
        .ok()
        .flatten()
        .map(std::sync::Arc::new);
    IMPORTS.with(|cache| *cache.borrow_mut() = Some((key, index.clone())));
    index
}

impl CalleeStack {
    pub(crate) fn words(&self) -> Vec<String> {
        let mut words = Vec::new();
        if self.probe {
            words.push("probe".to_owned());
            return words;
        }
        if self.guard {
            words.push("guard".to_owned());
            return words;
        }
        match &self.pops {
            Ok(pops) => words.push(format!("ret={pops}")),
            Err(reason) => words.push(format!("unknown={reason}")),
        }
        if self.ecx {
            words.push("ecx".to_owned());
        }
        if self.edx {
            words.push("edx".to_owned());
        }
        if let Some(other) = self.other {
            words.push(format!("in={other}"));
        }
        if self.stack_read > 0 {
            words.push(format!("args={}", self.stack_read));
        }
        if self.escapes {
            words.push("escapes".to_owned());
        }
        if let Some(code) = &self.straight {
            words.push(format!(
                "code={}",
                code.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ));
        }
        words
    }

    fn parse(words: &[String]) -> Option<Self> {
        let mut summary = Self::default();
        for word in words {
            match word.as_str() {
                "probe" => summary.probe = true,
                "guard" => summary.guard = true,
                "ecx" => summary.ecx = true,
                "edx" => summary.edx = true,
                "escapes" => summary.escapes = true,
                word => {
                    if let Some(pops) = word.strip_prefix("ret=") {
                        summary.pops = Ok(pops.parse().ok()?);
                    } else if let Some(reason) = word.strip_prefix("unknown=") {
                        summary.pops = Err(reason.to_owned());
                    } else if let Some(register) = word.strip_prefix("in=") {
                        summary.other = Some(register_name(register)?);
                    } else if let Some(bytes) = word.strip_prefix("args=") {
                        summary.stack_read = bytes.parse().ok()?;
                    } else if let Some(hex) = word.strip_prefix("code=") {
                        let code = crate::ir::decode_hex(hex)?;
                        if code.is_empty() || code.len() > inline::MAX_HELPER_BYTES {
                            return None;
                        }
                        summary.straight = Some(code);
                    } else {
                        return None;
                    }
                }
            }
        }
        Some(summary)
    }
}

fn register_name(name: &str) -> Option<&'static str> {
    REGISTERS
        .iter()
        .map(|(_, name)| *name)
        .find(|known| *known == name)
}

/// The general registers, in the order of [`State::entry`]'s bits.
const REGISTERS: [(Register, &str); 8] = [
    (Register::EAX, "eax"),
    (Register::ECX, "ecx"),
    (Register::EDX, "edx"),
    (Register::EBX, "ebx"),
    (Register::ESP, "esp"),
    (Register::EBP, "ebp"),
    (Register::ESI, "esi"),
    (Register::EDI, "edi"),
];
const ESP: usize = 4;
const EBP: usize = 5;
/// EAX, ECX and EDX: what a call under every convention may change.
const VOLATILE: u8 = 0b111;

fn is_high_byte(register: Register) -> bool {
    matches!(
        register,
        Register::AH | Register::CH | Register::DH | Register::BH
    )
}

/// The bytes of a register root an 8-, 16- or 32-bit access covers: bit 0
/// is the low byte, bit 1 the high byte (AH, CH, DH, BH).
fn byte_mask(register: Register) -> u8 {
    if is_high_byte(register) {
        return 0b0010;
    }
    match register.size() {
        1 => 0b0001,
        2 => 0b0011,
        _ => 0b1111,
    }
}

fn index_of(register: Register) -> Option<usize> {
    if register == Register::None || !register.is_gpr() {
        return None;
    }
    let full = register.full_register32();
    REGISTERS.iter().position(|(known, _)| *known == full)
}

// ---------------------------------------------------------------------------
// Graph annotation (analysis)
// ---------------------------------------------------------------------------

/// Attribute the import slots of a PE i386 graph's calls and jumps, and
/// record what the code of each direct callee shows about its interface.
/// The warnings are evidence, not gaps: they mark nothing partial.
pub(crate) fn annotate(image: &Image, graph: &mut FunctionGraph) {
    if graph.format != "pe" || graph.architecture != "i386" {
        return;
    }
    let key = crate::callee_effects::image_key(image);
    if let Some(imports) = pe32_imports(image, key) {
        attribute_import_slots(graph, &imports);
    }
    let guard = pe32_guard_slot(image, key);
    let mut targets = BTreeSet::new();
    let mut guarded = false;
    for record in graph.blocks.iter().flat_map(|block| &block.instructions) {
        let Some(instruction) = decode(record) else {
            continue;
        };
        if record.flow == "call" && instruction.op0_kind() == OpKind::NearBranch32 {
            let target = instruction.near_branch_target();
            if target != instruction.next_ip() && image.is_executable_address(target) {
                targets.insert(target);
            }
        }
        if record.flow == "indirect_call" && guard.is_some() && absolute_slot(&instruction) == guard
        {
            guarded = true;
        }
    }
    if targets.is_empty() && !guarded {
        return;
    }
    let mut summaries: BTreeMap<u64, Vec<String>> = targets
        .into_iter()
        .take(MAX_SUMMARIZED_CALLEES)
        .map(|target| (target, summarize(image, key, target, NESTED_DEPTH).words()))
        .collect();
    if let Some(slot) = guard.filter(|_| guarded) {
        summaries.insert(
            slot,
            CalleeStack {
                guard: true,
                ..CalleeStack::default()
            }
            .words(),
        );
    }
    for warning in crate::callee_effects::warnings(CALLEE_STACK_WARNING_PREFIX, &summaries) {
        if !graph.warnings.contains(&warning) {
            graph.warnings.push(warning);
        }
    }
}

/// The callee summaries a graph's warnings record.
pub(crate) fn callee_summaries(graph: &FunctionGraph) -> HashMap<u64, CalleeStack> {
    graph
        .warnings
        .iter()
        .flat_map(|warning| {
            crate::callee_effects::parse_warning(CALLEE_STACK_WARNING_PREFIX, warning)
        })
        .filter_map(|(target, words)| Some((target, CalleeStack::parse(&words)?)))
        .collect()
}

/// Attach the import a call or jump goes through: `call [slot]`, `jmp
/// [slot]`, or `call reg` / `jmp reg` where every path loads the register
/// from the slot (`mov reg, [slot]`) and nothing writes it since.
fn attribute_import_slots(graph: &mut FunctionGraph, imports: &crate::pe_metadata::PeImportIndex) {
    let is_slot = |address: u64| imports.contains_key(&address);
    // The register facts at each instruction, from the stack walk.
    let mut loaded: HashMap<u64, (u64, u64)> = HashMap::new();
    let _ = walk(
        graph,
        &mut |_, _, _| CallStep::Unknown,
        &mut |record, instruction, state| {
            if !matches!(record.flow.as_str(), "indirect_call" | "indirect_branch")
                || instruction.op0_kind() != OpKind::Register
            {
                return;
            }
            if let Some(index) = index_of(instruction.op0_register())
                && let Some((slot, load)) = state.slots[index]
                && is_slot(slot)
            {
                loaded.insert(record.address, (slot, load));
            } else {
                loaded.remove(&record.address);
            }
        },
        &is_slot,
    );
    for record in graph
        .blocks
        .iter_mut()
        .flat_map(|block| &mut block.instructions)
    {
        if record.pe_import.is_some()
            || !matches!(record.flow.as_str(), "indirect_call" | "indirect_branch")
        {
            continue;
        }
        let Some(instruction) = decode(record) else {
            continue;
        };
        let use_site = match absolute_slot(&instruction) {
            Some(slot) => Some(PeImportUse {
                slot_address: slot,
                load_address: record.address,
                setup_address: None,
            }),
            None => loaded
                .get(&record.address)
                .map(|&(slot, load)| PeImportUse {
                    slot_address: slot,
                    load_address: load,
                    setup_address: None,
                }),
        };
        if let Some(use_site) = use_site
            && let Some(target) = imports.get(&use_site.slot_address)
        {
            record.pe_import = Some(Box::new(PeImportTransfer {
                use_site,
                target: target.clone(),
            }));
        }
    }
}

/// The import slot a PE i386 transfer's annotation names, when the graph's
/// bytes show it as [`attribute_import_slots`] found it: `call` / `jmp
/// dword ptr [slot]` at the transfer itself, or `call reg` / `jmp reg`
/// with `mov reg, [slot]` at the annotation's load address. A stored
/// annotation that the bytes do not show gives `None`.
pub(crate) fn witnessed_import_slot(
    blocks: &[crate::analysis::Block],
    record: &InstructionRecord,
) -> Option<u64> {
    let annotation = record.pe_import.as_ref()?;
    let slot = annotation.use_site.slot_address;
    if annotation.target.slot_address != slot || annotation.use_site.setup_address.is_some() {
        return None;
    }
    let transfer = decode(record)?;
    if !matches!(transfer.code(), Code::Call_rm32 | Code::Jmp_rm32) {
        return None;
    }
    match transfer.op0_kind() {
        OpKind::Memory => (absolute_slot(&transfer) == Some(slot)
            && annotation.use_site.load_address == record.address)
            .then_some(slot),
        OpKind::Register => {
            let load = blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .find(|load| load.address == annotation.use_site.load_address)?;
            let mov = decode(load)?;
            (mov.mnemonic() == Mnemonic::Mov
                && mov.op0_kind() == OpKind::Register
                && mov.op0_register() == transfer.op0_register()
                && mov.op1_kind() == OpKind::Memory
                && absolute_operand(&mov) == Some(slot))
            .then_some(slot)
        }
        _ => None,
    }
}

/// The slot of `call dword ptr [slot]` / `jmp dword ptr [slot]` (an
/// absolute address with no segment override).
fn absolute_slot(instruction: &Instruction) -> Option<u64> {
    if !matches!(instruction.code(), Code::Call_rm32 | Code::Jmp_rm32)
        || instruction.op0_kind() != OpKind::Memory
    {
        return None;
    }
    absolute_operand(instruction)
}

fn absolute_operand(instruction: &Instruction) -> Option<u64> {
    (instruction.memory_base() == Register::None
        && instruction.memory_index() == Register::None
        && instruction.memory_size().size() == 4
        && matches!(instruction.segment_prefix(), Register::None | Register::DS)
        && instruction.memory_displ_size() == 4)
        .then(|| u64::from(instruction.memory_displacement32()))
}

fn decode(record: &InstructionRecord) -> Option<Instruction> {
    let mut bytes = [0; 15];
    let length = crate::ir::decode_hex_into(&record.bytes, &mut bytes)?;
    if length == 0 || length != record.size as usize {
        return None;
    }
    let instruction =
        Decoder::with_ip(32, &bytes[..length], record.address, DecoderOptions::NONE).decode();
    (!instruction.is_invalid() && instruction.len() == length).then_some(instruction)
}

/// The summary of the callee at `target`, `depth` levels into its own
/// direct callees.
pub(crate) fn summarize(image: &Image, key: u64, target: u64, depth: u32) -> CalleeStack {
    let cached = CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.0 != key {
            cache.0 = key;
            cache.1.clear();
        }
        cache.1.get(&(target, depth)).cloned()
    });
    if let Some(summary) = cached {
        return summary;
    }
    // A summary in progress answers as unknown to a recursive call.
    CACHE.with(|cache| {
        cache.borrow_mut().1.insert(
            (target, depth),
            CalleeStack {
                pops: Err("recursive".to_owned()),
                ..CalleeStack::default()
            },
        );
    });
    let summary = summarize_uncached(image, key, target, depth);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.1.len() >= MAX_CACHED {
            cache.1.clear();
        }
        cache.1.insert((target, depth), summary.clone());
    });
    summary
}

fn summarize_uncached(image: &Image, key: u64, target: u64, depth: u32) -> CalleeStack {
    let unknown = |reason: &str| CalleeStack {
        pops: Err(reason.to_owned()),
        ..CalleeStack::default()
    };
    if image
        .read_code(target, PROBE.len())
        .is_ok_and(|bytes| is_stack_probe(&bytes))
    {
        return CalleeStack {
            probe: true,
            pops: Ok(0),
            ..CalleeStack::default()
        };
    }
    if image
        .read_code(target, 16)
        .is_ok_and(|bytes| is_cookie_check(target, &bytes))
    {
        // `__security_check_cookie`: under the assumption that the cookie
        // is intact (as on x86-64), it returns at once with ECX read.
        return CalleeStack {
            pops: Ok(0),
            ecx: true,
            ..CalleeStack::default()
        };
    }
    let Ok(graph) = crate::analysis::analyze_function_with_profile(
        image,
        target,
        SUMMARY_LIMITS,
        AnalysisProfile::PreXbeKernelImports,
        None,
    ) else {
        return unknown("unanalyzed");
    };
    let imports = pe32_imports(image, key);
    let imports = imports.as_deref();
    let is_slot = |address: u64| imports.is_some_and(|imports| imports.contains_key(&address));
    let guard = pe32_guard_slot(image, key);
    let import_pops = |slot: u64| {
        if guard == Some(slot) {
            return Some(0);
        }
        let import = imports?.get(&slot)?;
        import_evidence(import).ok().map(|evidence| evidence.pops)
    };
    let mut nested: HashMap<u64, CalleeStack> = HashMap::new();
    let mut nested_of = |address: u64| -> CalleeStack {
        nested
            .entry(address)
            .or_insert_with(|| {
                if depth == 0 {
                    CalleeStack {
                        pops: Err("depth".to_owned()),
                        ..CalleeStack::default()
                    }
                } else {
                    summarize(image, key, address, depth - 1)
                }
            })
            .clone()
    };
    let mut summary = summarize_graph(&graph, &is_slot, &import_pops, &mut nested_of);
    if summary.pops.is_err() || summary.other.is_some() {
        summary.straight = straight_code(&graph);
    }
    summary
}

/// The bytes of a graph that is one block, entered at its start, with no
/// branch or call before the return that ends it.
fn straight_code(graph: &FunctionGraph) -> Option<Vec<u8>> {
    let [block] = graph.blocks.as_slice() else {
        return None;
    };
    if block.start != graph.entry
        || !block.successors.is_empty()
        || block.instructions.len() > inline::MAX_HELPER_INSTRUCTIONS
        || block.instructions.last()?.flow != "return"
    {
        return None;
    }
    let mut code = Vec::new();
    let mut next = graph.entry;
    for record in &block.instructions {
        if record.address != next || !matches!(record.flow.as_str(), "next" | "return") {
            return None;
        }
        code.extend(crate::ir::decode_hex(&record.bytes)?);
        next = record.address + u64::from(record.size);
    }
    (code.len() <= inline::MAX_HELPER_BYTES).then_some(code)
}

/// The summary of one traversed callee. `import_pops` gives the bytes an
/// import slot's callee pops, `nested_of` the summary of a direct callee.
pub(crate) fn summarize_graph(
    graph: &FunctionGraph,
    is_slot: &dyn Fn(u64) -> bool,
    import_pops: &dyn Fn(u64) -> Option<u16>,
    nested_of: &mut dyn FnMut(u64) -> CalleeStack,
) -> CalleeStack {
    let mut summary = CalleeStack::default();
    // Which nested callees take ECX or EDX, for the entry values a body
    // hands on.
    let mut forwarded: Vec<(u8, u64)> = Vec::new();
    let mut factory = InstructionInfoFactory::new();
    let report = walk(
        graph,
        &mut |_record, instruction, state| {
            if let Some(slot) = absolute_slot(instruction)
                && let Some(pops) = import_pops(slot)
            {
                return CallStep::Pops(i64::from(pops));
            }
            if instruction.op0_kind() == OpKind::Register
                && let Some(index) = index_of(instruction.op0_register())
                && let Some((slot, _)) = state.slots[index]
                && let Some(pops) = import_pops(slot)
            {
                return CallStep::Pops(i64::from(pops));
            }
            if instruction.op0_kind() == OpKind::NearBranch32 {
                let address = instruction.near_branch_target();
                if address == instruction.next_ip() {
                    // `call $+5`: a push of the next address.
                    return CallStep::Pops(-4);
                }
                let callee = nested_of(address);
                if callee.ecx || callee.edx {
                    let mask = u8::from(callee.ecx) << 1 | u8::from(callee.edx) << 2;
                    forwarded.push((mask & state.entry, address));
                }
                if callee.probe {
                    return CallStep::Unknown;
                }
                if let Ok(pops) = callee.pops {
                    return CallStep::Pops(i64::from(pops));
                }
            }
            CallStep::Unknown
        },
        &mut |record, instruction, state| {
            // Every path counts, one that never returns too: what an abort
            // reads is an input of the call.
            observe_body(&mut summary, &mut factory, record, instruction, state);
        },
        is_slot,
    );
    for (mask, _) in forwarded {
        summary.ecx |= mask & 0b010 != 0;
        summary.edx |= mask & 0b100 != 0;
    }
    let mut pops: Option<u16> = None;
    let mut problem: Option<&str> = None;
    if report.conflict {
        problem = Some("join");
    }
    for exit in &report.exits {
        let found = match exit.kind {
            ExitKind::Return(bytes) => Some(bytes),
            ExitKind::TailImport(slot) => {
                // The import reads arguments this body does not: how many
                // is not known here.
                summary.escapes = true;
                import_pops(slot)
            }
            ExitKind::TailDirect(address) => {
                // What the function jumped to reads is read by this one.
                let tail = nested_of(address);
                summary.stack_read = summary.stack_read.max(tail.stack_read);
                summary.escapes |= tail.escapes || tail.pops.is_err();
                summary.ecx |= tail.ecx;
                summary.edx |= tail.edx;
                if summary.other.is_none() {
                    summary.other = tail.other;
                }
                summary.others |= tail.others;
                tail.pops.ok()
            }
            ExitKind::Unresolved => None,
        };
        let Some(found) = found else {
            problem.get_or_insert("tail");
            continue;
        };
        match exit.esp {
            Some(0) => {}
            Some(_) => {
                problem.get_or_insert("unbalanced");
            }
            None => {
                problem.get_or_insert("depth-unknown");
            }
        }
        match pops {
            Some(known) if known != found => {
                problem.get_or_insert("mixed-returns");
            }
            _ => pops = Some(found),
        }
    }
    summary.pops = match (problem, pops) {
        (Some(problem), _) => Err(problem.to_owned()),
        (None, Some(pops)) => Ok(pops),
        (None, None) => Err("no-return".to_owned()),
    };
    summary
}

/// What one instruction of a summarized body reads.
fn observe_body(
    summary: &mut CalleeStack,
    factory: &mut InstructionInfoFactory,
    _record: &InstructionRecord,
    instruction: &Instruction,
    state: &State,
) {
    let info = factory.info(instruction);
    // Registers read before any write on some path.
    let skipped = reads_not_counted(instruction);
    for used in info.used_registers() {
        if !matches!(
            used.access(),
            OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) {
            continue;
        }
        let Some(index) = index_of(used.register()) else {
            continue;
        };
        if index == ESP || skipped == Some(index) || state.entry & (1 << index) == 0 {
            continue;
        }
        // Bytes the body wrote itself on every path.
        let read = byte_mask(used.register());
        if (read & !state.written_bytes[index]) == 0 {
            continue;
        }
        match index {
            1 => summary.ecx = true,
            2 => summary.edx = true,
            _ => {
                summary.others |= 1 << index;
                summary.other.get_or_insert(REGISTERS[index].1);
            }
        }
    }
    // Stack arguments read, and argument addresses used as values.
    for memory in info.used_memory() {
        let Some(offset) =
            frame_offset(state, memory.base(), memory.index(), memory.displacement())
        else {
            continue;
        };
        if offset < 4 {
            continue;
        }
        if matches!(
            memory.access(),
            OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) {
            let end = offset + memory.memory_size().size() as i64 - 4;
            let end = end.clamp(0, i64::from(MAX_STACK_WORDS) * 4) as u16;
            summary.stack_read = summary.stack_read.max(end);
        }
    }
    match instruction.mnemonic() {
        Mnemonic::Lea => {
            if let Some(offset) = frame_offset(
                state,
                instruction.memory_base(),
                instruction.memory_index(),
                u64::from(instruction.memory_displacement32()),
            ) && offset >= 4
            {
                summary.escapes = true;
            }
        }
        Mnemonic::Mov
            if instruction.op1_kind() == OpKind::Register
                && (instruction.op1_register() == Register::ESP
                    || instruction.op1_register() == Register::EBP && state.ebp.is_some())
                && !matches!(instruction.op0_register(), Register::ESP | Register::EBP) =>
        {
            summary.escapes = true;
        }
        Mnemonic::Push
            if instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == Register::ESP =>
        {
            summary.escapes = true;
        }
        _ => {}
    }
}

/// The register an instruction reads without depending on its value: a
/// push (a save, or `push ecx` to make room for a local), a zeroing
/// idiom, `mov edi, edi`.
fn reads_not_counted(instruction: &Instruction) -> Option<usize> {
    let same = instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && instruction.op0_register() == instruction.op1_register();
    match instruction.mnemonic() {
        Mnemonic::Push if instruction.op0_kind() == OpKind::Register => {
            index_of(instruction.op0_register())
        }
        Mnemonic::Xor | Mnemonic::Sub | Mnemonic::Sbb | Mnemonic::Mov if same => {
            index_of(instruction.op0_register())
        }
        _ => None,
    }
}

/// The entry-relative offset of `[base + index + displacement]` when its
/// base is the stack pointer or the frame pointer at a known depth.
fn frame_offset(state: &State, base: Register, index: Register, displacement: u64) -> Option<i64> {
    if index != Register::None {
        return None;
    }
    let displacement = i64::from(displacement as u32 as i32);
    match base {
        Register::ESP => state.esp.map(|esp| esp + displacement),
        Register::EBP => state.ebp.map(|ebp| ebp + displacement),
        _ => None,
    }
}

/// The MSVC stack probe, `_alloca_probe` / `__chkstk` (chkstk.asm): it
/// moves the stack pointer down by EAX bytes, touching each page, and
/// returns. Compared byte for byte, with an optional `bnd` prefix on the
/// branch and the return.
const PROBE: [u8; 40] = [
    0x51, // push ecx
    0x8d, 0x4c, 0x24, 0x04, // lea ecx, [esp+4]
    0x2b, 0xc8, // sub ecx, eax
    0x1b, 0xc0, // sbb eax, eax
    0xf7, 0xd0, // not eax
    0x23, 0xc8, // and ecx, eax
    0x8b, 0xc4, // mov eax, esp
    0x25, 0x00, 0xf0, 0xff, 0xff, // and eax, 0FFFFF000h
    0x3b, 0xc8, // cmp ecx, eax
    0x72, 0x0a, // jb cs30
    0x8b, 0xc1, // mov eax, ecx
    0x59, // pop ecx
    0x94, // xchg eax, esp
    0x8b, 0x00, // mov eax, [eax]
    0x89, 0x04, 0x24, // mov [esp], eax
    0xc3, // ret
    0x2d, 0x00, 0x10, 0x00, 0x00, // sub eax, 1000h
    0x85, // test [eax], eax (first byte)
];

/// MSVC's `__security_check_cookie`: `cmp ecx, [__security_cookie]`, a
/// `jne` to the failure report, and `ret` (each branch and the return
/// optionally with a `bnd` prefix).
fn is_cookie_check(address: u64, bytes: &[u8]) -> bool {
    let mut decoder = Decoder::with_ip(32, bytes, address, DecoderOptions::NONE);
    let compare = decoder.decode();
    let branch = decoder.decode();
    let ret = decoder.decode();
    compare.code() == Code::Cmp_r32_rm32
        && compare.op0_register() == Register::ECX
        && compare.op1_kind() == OpKind::Memory
        && absolute_operand(&compare).is_some()
        && matches!(branch.code(), Code::Jne_rel8_32 | Code::Jne_rel32_32)
        && ret.code() == Code::Retnd
}

fn is_stack_probe(bytes: &[u8]) -> bool {
    // The `bnd` forms add one F2 byte before the branch and the return,
    // and the branch then skips one byte more.
    let mut bnd = Vec::with_capacity(PROBE.len() + 2);
    bnd.extend_from_slice(&PROBE[..22]);
    bnd.extend_from_slice(&[0xf2, 0x72, 0x0b]);
    bnd.extend_from_slice(&PROBE[24..33]);
    bnd.extend_from_slice(&[0xf2, 0xc3]);
    bnd.extend_from_slice(&PROBE[34..]);
    bytes.starts_with(&PROBE) || bytes.starts_with(&bnd[..PROBE.len()])
}

// ---------------------------------------------------------------------------
// The stack walk
// ---------------------------------------------------------------------------

/// The state the walk follows at one instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    /// The stack pointer, relative to its value at entry.
    esp: Option<i64>,
    /// The frame pointer, when it holds an entry-relative stack address.
    ebp: Option<i64>,
    /// Registers that may still hold their value from entry (bit per
    /// [`REGISTERS`] entry).
    entry: u8,
    /// Bytes of each register written on every path, by [`byte_mask`]: a
    /// read of only those bytes reads no entry value. `mov cl, ...` marks
    /// the low byte, `mov ch, ...` the high one, `mov cx, ...` both.
    written_bytes: [u8; 8],
    /// The import slot each register was loaded from on every path, and
    /// the address of the load.
    slots: [Option<(u64, u64)>; 8],
}

impl State {
    fn entry() -> Self {
        Self {
            esp: Some(0),
            ebp: None,
            entry: 0xff,
            written_bytes: [0; 8],
            slots: [None; 8],
        }
    }

    /// The join of two states, and whether their stack pointers are both
    /// known and differ.
    fn join(&self, other: &Self) -> (Self, bool) {
        let conflict = matches!((self.esp, other.esp), (Some(a), Some(b)) if a != b);
        let same = |a: Option<i64>, b: Option<i64>| if a == b { a } else { None };
        let mut slots = [None; 8];
        let mut written_bytes = [0; 8];
        for index in 0..8 {
            if self.slots[index] == other.slots[index] {
                slots[index] = self.slots[index];
            }
            written_bytes[index] = self.written_bytes[index] & other.written_bytes[index];
        }
        (
            Self {
                esp: same(self.esp, other.esp),
                ebp: same(self.ebp, other.ebp),
                entry: self.entry | other.entry,
                written_bytes,
                slots,
            },
            conflict,
        )
    }
}

/// How a call changes the stack pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallStep {
    /// The stack pointer after the call is the one before it plus this
    /// (the bytes the callee pops; -4 for a call to the next instruction).
    Pops(i64),
    /// A frame helper: the stack pointer after the call is the one before
    /// it plus `esp`, the frame pointer that plus `ebp` (unknown for `None`).
    Frame { esp: i64, ebp: Option<i64> },
    /// The stack pointer after the call is not known to the walk.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitKind {
    Return(u16),
    TailImport(u64),
    TailDirect(u64),
    Unresolved,
}

#[derive(Debug, Clone, Copy)]
struct Exit {
    kind: ExitKind,
    esp: Option<i64>,
}

#[derive(Debug, Default)]
struct Report {
    exits: Vec<Exit>,
    /// Paths that join disagree about a known stack pointer.
    conflict: bool,
    /// Returns found, by address, with the stack pointer there.
    returns: BTreeMap<u64, Option<i64>>,
}

/// Follow the stack pointer, the frame pointer, entry values and loaded
/// import slots over the graph from its entry. `call_step` says what each
/// call does to the stack pointer; `visit` sees every instruction with the
/// state before it, the last time with the final one.
fn walk(
    graph: &FunctionGraph,
    call_step: &mut dyn FnMut(&InstructionRecord, &Instruction, &State) -> CallStep,
    visit: &mut dyn FnMut(&InstructionRecord, &Instruction, &State),
    is_slot: &dyn Fn(u64) -> bool,
) -> Report {
    let mut report = Report::default();
    let starts: HashMap<u64, usize> = graph
        .blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start, index))
        .collect();
    let Some(&entry) = starts.get(&graph.entry) else {
        report.conflict = true;
        return report;
    };
    let decoded: Vec<Vec<Option<Instruction>>> = graph
        .blocks
        .iter()
        .map(|block| block.instructions.iter().map(decode).collect())
        .collect();
    let mut factory = InstructionInfoFactory::new();
    let mut states: Vec<Option<State>> = vec![None; graph.blocks.len()];
    states[entry] = Some(State::entry());
    let mut work = vec![entry];
    let mut exits: BTreeMap<u64, Exit> = BTreeMap::new();
    // Each block's state can only lose information, a bounded number of
    // times; the bound guards the loop all the same.
    let mut budget = graph.blocks.len().saturating_mul(64).max(1024);
    while let Some(block_index) = work.pop() {
        if budget == 0 {
            report.conflict = true;
            break;
        }
        budget -= 1;
        let block = &graph.blocks[block_index];
        let Some(mut state) = states[block_index].clone() else {
            continue;
        };
        let mut last: Option<(&InstructionRecord, Instruction)> = None;
        for (record, instruction) in block.instructions.iter().zip(&decoded[block_index]) {
            let Some(instruction) = instruction else {
                // An instruction that does not decode: nothing is known
                // after it.
                state.esp = None;
                state.ebp = None;
                state.slots = [None; 8];
                last = None;
                continue;
            };
            visit(record, instruction, &state);
            let step = if matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                Some(call_step(record, instruction, &state))
            } else {
                None
            };
            if instruction.flow_control() == FlowControl::Return {
                let kind = match instruction.code() {
                    Code::Retnd => ExitKind::Return(0),
                    Code::Retnd_imm16 => ExitKind::Return(instruction.immediate16()),
                    _ => ExitKind::Unresolved,
                };
                exits.insert(
                    record.address,
                    Exit {
                        kind,
                        esp: state.esp,
                    },
                );
                report.returns.insert(record.address, state.esp);
            }
            transfer(
                &mut factory,
                &mut state,
                instruction,
                step,
                is_slot,
                record.address,
            );
            last = Some((record, *instruction));
        }
        // A jump that leaves the graph: a tail call.
        if let Some((record, instruction)) = &last
            && matches!(
                instruction.flow_control(),
                FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
            )
            && !block
                .successors
                .iter()
                .any(|successor| starts.contains_key(successor))
        {
            let kind = if let Some(slot) = absolute_slot(instruction) {
                ExitKind::TailImport(slot)
            } else if instruction.op0_kind() == OpKind::NearBranch32 {
                ExitKind::TailDirect(instruction.near_branch_target())
            } else if record.pe_import.is_some() {
                ExitKind::TailImport(
                    record
                        .pe_import
                        .as_ref()
                        .map_or(0, |import| import.use_site.slot_address),
                )
            } else {
                ExitKind::Unresolved
            };
            // The stack pointer before the jump: the jump does not move it.
            exits.insert(
                record.address,
                Exit {
                    kind,
                    esp: state.esp,
                },
            );
        }
        for successor in &block.successors {
            let Some(&next) = starts.get(successor) else {
                continue;
            };
            let joined = match &states[next] {
                None => Some(state.clone()),
                Some(existing) => {
                    let (joined, conflict) = existing.join(&state);
                    report.conflict |= conflict;
                    (joined != *existing).then_some(joined)
                }
            };
            if let Some(joined) = joined {
                states[next] = Some(joined);
                work.push(next);
            }
        }
    }
    report.exits = exits.into_values().collect();
    report
}

/// The state after one instruction.
fn transfer(
    factory: &mut InstructionInfoFactory,
    state: &mut State,
    instruction: &Instruction,
    step: Option<CallStep>,
    is_slot: &dyn Fn(u64) -> bool,
    address: u64,
) {
    let info = factory.info(instruction);
    // Entry values and loaded slots of the registers written.
    let mut written: u8 = 0;
    let mut partly: u8 = 0;
    for used in info.used_registers() {
        let Some(index) = index_of(used.register()) else {
            continue;
        };
        match used.access() {
            OpAccess::Write | OpAccess::ReadWrite => {
                if used.register().size() == 4 {
                    written |= 1 << index;
                } else {
                    partly |= 1 << index;
                    state.written_bytes[index] |= byte_mask(used.register());
                }
            }
            OpAccess::CondWrite | OpAccess::ReadCondWrite => partly |= 1 << index,
            _ => {}
        }
    }
    if let Some(index) = reads_not_counted(instruction)
        && instruction.mnemonic() == Mnemonic::Mov
    {
        // `mov edi, edi` changes nothing.
        written &= !(1 << index);
    }
    if step.is_some() {
        written |= VOLATILE;
    }
    state.entry &= !written;
    for index in 0..8 {
        if written & (1 << index) != 0 {
            // No byte of the entry value is left on this path. The mask
            // must say so too: paths join it with AND, and a partly
            // written path on the other side would otherwise restore a
            // byte that this path overwrote whole.
            state.written_bytes[index] = 0b1111;
        }
        if (written | partly) & (1 << index) != 0 {
            state.slots[index] = None;
        }
    }
    if instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Memory
        && let Some(index) = index_of(instruction.op0_register())
        && instruction.op0_register().size() == 4
        && let Some(slot) = absolute_operand(instruction)
        && is_slot(slot)
    {
        state.slots[index] = Some((slot, address));
    }

    // The stack and frame pointers.
    let esp_before = state.esp;
    let ebp_before = state.ebp;
    if let Some(step) = step {
        state.esp = match step {
            CallStep::Pops(pops) => esp_before.map(|esp| esp + pops),
            CallStep::Frame { esp, ebp } => {
                state.ebp = ebp.and_then(|ebp| esp_before.map(|before| before + ebp));
                esp_before.map(|before| before + esp)
            }
            CallStep::Unknown => None,
        };
        return;
    }
    match instruction.mnemonic() {
        Mnemonic::Leave => {
            state.esp = ebp_before.map(|ebp| ebp + 4);
            state.ebp = None;
            return;
        }
        Mnemonic::Enter => {
            if instruction.immediate8_2nd() == 0 {
                let frame = esp_before.map(|esp| esp - 4);
                state.ebp = frame;
                state.esp = frame.map(|frame| frame - i64::from(instruction.immediate16()));
            } else {
                state.esp = None;
                state.ebp = None;
            }
            return;
        }
        _ => {}
    }
    let destination = (instruction.op_count() > 0 && instruction.op0_kind() == OpKind::Register)
        .then(|| instruction.op0_register());
    let writes_esp = written & (1 << ESP) != 0 || partly & (1 << ESP) != 0;
    let writes_ebp = written & (1 << 5) != 0 || partly & (1 << 5) != 0;
    let explicit_esp = destination == Some(Register::ESP) && writes_esp;
    let explicit_ebp = destination == Some(Register::EBP) && writes_ebp;
    let source_register =
        (instruction.op1_kind() == OpKind::Register).then(|| instruction.op1_register());
    let immediate = match instruction.op1_kind() {
        OpKind::Immediate8to32 | OpKind::Immediate32 | OpKind::Immediate8 => {
            Some(i64::from(instruction.immediate(1) as i32))
        }
        _ => None,
    };
    let lea_base = |state_esp: Option<i64>, state_ebp: Option<i64>| {
        if instruction.mnemonic() != Mnemonic::Lea || instruction.memory_index() != Register::None {
            return None;
        }
        let displacement = i64::from(instruction.memory_displacement32() as i32);
        match instruction.memory_base() {
            Register::ESP => state_esp.map(|esp| esp + displacement),
            Register::EBP => state_ebp.map(|ebp| ebp + displacement),
            _ => None,
        }
    };
    if explicit_esp {
        state.esp = match (instruction.mnemonic(), source_register, immediate) {
            (Mnemonic::Add, None, Some(value)) => esp_before.map(|esp| esp + value),
            (Mnemonic::Sub, None, Some(value)) => esp_before.map(|esp| esp - value),
            (Mnemonic::Mov, Some(Register::EBP), _) => ebp_before,
            (Mnemonic::Lea, _, _) => lea_base(esp_before, ebp_before),
            _ => None,
        };
    } else if writes_esp {
        // Pushes, pops and the other implicit stack operations. A pop of
        // ESP itself replaces it.
        let increment = i64::from(instruction.stack_pointer_increment());
        state.esp = if increment != 0 && destination != Some(Register::ESP) {
            esp_before.map(|esp| esp + increment)
        } else {
            None
        };
    }
    if explicit_ebp {
        state.ebp = match (instruction.mnemonic(), source_register, immediate) {
            (Mnemonic::Mov, Some(Register::ESP), _) => esp_before,
            (Mnemonic::Lea, _, _) => lea_base(esp_before, ebp_before),
            (Mnemonic::Add, None, Some(value)) => ebp_before.map(|ebp| ebp + value),
            (Mnemonic::Sub, None, Some(value)) => ebp_before.map(|ebp| ebp - value),
            _ => None,
        };
    } else if writes_ebp {
        state.ebp = None;
    }
}

// ---------------------------------------------------------------------------
// Imports
// ---------------------------------------------------------------------------

/// What an import's name or prototype says about calls to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ImportEvidence {
    pub kind: I386Kind,
    pub pops: u16,
    pub words: Option<u8>,
    pub basis: I386Basis,
}

/// The convention of calls to an import, from an `@N` decoration of its
/// name or its declared prototype.
pub(crate) fn import_evidence(import: &PeImportTarget) -> Result<ImportEvidence, String> {
    let Some(name) = import.name.as_ref().map(|name| name.text.as_str()) else {
        return Err("an import by ordinal has no prototype".to_owned());
    };
    let name = name.strip_prefix("__imp_").unwrap_or(name);
    // `@name@N`: __fastcall, N bytes of arguments, the first two dwords
    // in ECX and EDX.
    if let Some(rest) = name.strip_prefix('@')
        && let Some((_, bytes)) = rest.rsplit_once('@')
        && let Ok(bytes) = bytes.parse::<u16>()
    {
        if bytes > 8 || bytes % 4 != 0 {
            return Err(format!(
                "fastcall import {name}: which of its {bytes} argument bytes are on the stack is not known"
            ));
        }
        return Ok(ImportEvidence {
            kind: I386Kind::Fastcall,
            pops: 0,
            words: Some(0),
            basis: I386Basis::Decoration,
        });
    }
    // `_name@N` / `name@N`: __stdcall.
    if let Some((_, bytes)) = name.rsplit_once('@')
        && !bytes.is_empty()
        && bytes.len() <= 5
        && bytes.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(bytes) = bytes.parse::<u16>()
        && bytes % 4 == 0
    {
        return Ok(ImportEvidence {
            kind: I386Kind::Stdcall,
            pops: bytes,
            words: u8::try_from(bytes / 4).ok(),
            basis: I386Basis::Decoration,
        });
    }
    use crate::decompile::abi::DeclaredConvention;
    let Some(lookup) = crate::decompile::protos::lookup(
        crate::decompile::protos::Family::Windows,
        Some(&import.library.text),
        name,
    ) else {
        return Err(format!("import {name} has no decoration or prototype"));
    };
    let prototype = lookup.prototype;
    if prototype.is_unprototyped() {
        return Err(format!("import {name} is declared without parameters"));
    }
    let bytes = prototype.stdcall_argument_bytes();
    match (prototype.convention(), prototype.is_variadic()) {
        (DeclaredConvention::C, true) => Ok(ImportEvidence {
            kind: I386Kind::Cdecl,
            pops: 0,
            words: None,
            basis: I386Basis::ImportPrototype,
        }),
        (DeclaredConvention::C, false) => Ok(ImportEvidence {
            kind: I386Kind::Cdecl,
            pops: 0,
            words: bytes.and_then(|bytes| u8::try_from(bytes / 4).ok()),
            basis: I386Basis::ImportPrototype,
        }),
        (DeclaredConvention::Stdcall, false) => match bytes {
            Some(bytes) => Ok(ImportEvidence {
                kind: I386Kind::Stdcall,
                pops: u16::try_from(bytes).map_err(|_| "too many argument bytes".to_owned())?,
                words: u8::try_from(bytes / 4).ok(),
                basis: I386Basis::ImportPrototype,
            }),
            None => Err(format!(
                "stdcall import {name}: a parameter's stack size is not known"
            )),
        },
        (convention, _) => Err(format!(
            "import {name} is declared {}, which is not modeled",
            convention.name()
        )),
    }
}

// ---------------------------------------------------------------------------
// Modeling calls (IR)
// ---------------------------------------------------------------------------

/// The opaque reason a call keeps when its convention is not fixed.
fn unmodeled(reason: impl Into<String>) -> Effect {
    Effect::Opaque {
        reason: format!("32-bit call stack effect is not known: {}", reason.into()),
    }
}

/// Model the calls of a lifted PE i386 function (see the module
/// documentation). `blocks` are the lifted blocks of `graph`, one
/// instruction per record.
pub(crate) fn model_calls(
    graph: &FunctionGraph,
    blocks: &mut [IrBlock],
    schema_version: u32,
) -> usize {
    if graph.format != "pe" || graph.blocks.len() != blocks.len() {
        return 0;
    }
    let callees = callee_summaries(graph);
    let mut decisions: HashMap<u64, Result<Decision, String>> = HashMap::new();
    // The constants the pushes right before each call left at the call's
    // stack pointer, by offset.
    let mut pushed: HashMap<u64, Vec<(i64, u32)>> = HashMap::new();
    for (block, lifted) in graph.blocks.iter().zip(blocks.iter()) {
        if block.instructions.len() != lifted.instructions.len() {
            return 0;
        }
        for (index, (record, instruction)) in block
            .instructions
            .iter()
            .zip(&lifted.instructions)
            .enumerate()
        {
            let target = match instruction.effects.as_slice() {
                [Effect::Call { target }, Effect::Opaque { .. }]
                    if instruction.status == LiftStatus::Partial =>
                {
                    target
                }
                _ => continue,
            };
            let next = instruction
                .address
                .wrapping_add(u64::from(instruction.size));
            if matches!(target, ControlTarget::Direct { address } if *address == next) {
                // A call to the next instruction pushes its address: it is
                // no call, and stays as it is.
                continue;
            }
            let cleanup = caller_cleanup(graph, block, index);
            let returns = index + 1 < block.instructions.len() || !block.successors.is_empty();
            // A frame helper no convention describes: its effect is
            // composed from its code instead.
            let straight = match target {
                ControlTarget::Direct { address } if record.pe_import.is_none() => callees
                    .get(address)
                    .filter(|callee| {
                        !callee.probe && (callee.pops.is_err() || callee.other.is_some())
                    })
                    .and_then(|callee| callee.straight.clone())
                    .map(|code| (*address, code)),
                _ => None,
            };
            let decision = match straight {
                Some((entry, code)) if returns => Ok(Decision::Inline(entry, code)),
                _ => decide(target, record, &callees, cleanup, returns).map(Decision::Call),
            };
            if matches!(decision, Ok(Decision::Inline(..))) {
                pushed.insert(record.address, pushes_before(block, index));
            }
            decisions.insert(record.address, decision);
        }
    }
    if decisions.is_empty() {
        return 0;
    }
    // Follow the stack with the modeled calls: every return must find the
    // stack pointer at the return address, and joins must agree. A frame
    // helper's call is composed with what the walk knows at it.
    let mut composed: HashMap<u64, Result<Vec<Effect>, String>> = HashMap::new();
    let report = walk(
        graph,
        &mut |record, instruction, state| match decisions.get(&record.address) {
            Some(Ok(Decision::Call(call))) if call.kind == I386Kind::StackProbe => {
                CallStep::Unknown
            }
            Some(Ok(Decision::Call(call))) => CallStep::Pops(i64::from(call.callee_pops)),
            Some(Ok(Decision::Inline(entry, code))) => {
                let site = inline::CallSite {
                    ebp: state.esp.zip(state.ebp).map(|(esp, ebp)| ebp - esp),
                    pushed: pushed.get(&record.address).cloned().unwrap_or_default(),
                };
                match inline::compose(
                    *entry,
                    code,
                    record.address,
                    record.size,
                    &site,
                    schema_version,
                ) {
                    Ok((effects, esp, ebp)) => {
                        composed.insert(record.address, Ok(effects));
                        CallStep::Frame { esp, ebp }
                    }
                    Err(reason) => {
                        composed.insert(record.address, Err(reason));
                        CallStep::Unknown
                    }
                }
            }
            None if instruction.op0_kind() == OpKind::NearBranch32
                && instruction.near_branch_target() == instruction.next_ip() =>
            {
                CallStep::Pops(-4)
            }
            _ => CallStep::Unknown,
        },
        &mut |_, _, _| {},
        &|_| false,
    );
    let unbalanced = report
        .returns
        .values()
        .any(|esp| matches!(esp, Some(esp) if *esp != 0));
    let failure = if report.conflict {
        Some("the stack depth disagrees where paths join under the modeled calls")
    } else if unbalanced {
        Some(
            "a return does not find the stack pointer at the return address under the modeled calls",
        )
    } else {
        None
    };
    let mut exact = 0;
    for lifted in blocks.iter_mut() {
        for instruction in &mut lifted.instructions {
            let Some(decision) = decisions.get(&instruction.address) else {
                continue;
            };
            let [Effect::Call { target }, Effect::Opaque { .. }] = instruction.effects.as_slice()
            else {
                continue;
            };
            let target = target.clone();
            instruction.effects = match (decision, failure) {
                (Ok(_), Some(failure)) => vec![Effect::Call { target }, unmodeled(failure)],
                (Err(reason), _) => vec![Effect::Call { target }, unmodeled(reason.clone())],
                (Ok(Decision::Call(call)), None) => modeled(target, *call),
                (Ok(Decision::Inline(entry, _)), None) => {
                    match composed.get(&instruction.address) {
                        Some(Ok(effects)) => {
                            instruction.status = LiftStatus::Exact;
                            exact += 1;
                            effects.clone()
                        }
                        Some(Err(reason)) => vec![
                            Effect::Call { target },
                            unmodeled(format!(
                                "the frame helper 0x{entry:x} cannot be composed: {reason}"
                            )),
                        ],
                        None => vec![
                            Effect::Call { target },
                            unmodeled(format!("the frame helper 0x{entry:x} is not reached")),
                        ],
                    }
                }
            };
        }
    }
    exact
}

/// How one call is modeled.
#[derive(Debug, Clone)]
enum Decision {
    Call(I386Call),
    /// A frame helper at this entry, with its code, composed exactly.
    Inline(u64, Vec<u8>),
}

/// The constants the `push imm` instructions right before the call at
/// `index` leave at the call's stack pointer, by offset from it.
fn pushes_before(block: &crate::analysis::Block, index: usize) -> Vec<(i64, u32)> {
    let mut pushed = Vec::new();
    let mut offset = 0;
    for record in block.instructions[..index].iter().rev() {
        let Some(instruction) = decode(record) else {
            break;
        };
        if !matches!(instruction.code(), Code::Pushd_imm32 | Code::Pushd_imm8) {
            break;
        }
        pushed.push((offset, instruction.immediate(0) as u32));
        offset += 4;
    }
    pushed
}

/// The effects of a modeled call.
fn modeled(target: ControlTarget, call: I386Call) -> Vec<Effect> {
    let mut effects = vec![Effect::AbiCall {
        target,
        convention: CallConvention::I386(call),
        link_address: None,
        go_evidence: None,
    }];
    let esp = || Location::Register {
        slice: RegisterSlice {
            root: "esp".into(),
            low_bit: 0,
            bits: 32,
        },
    };
    let read = |location: Location| Value::Read {
        location: Box::new(location),
    };
    if call.kind == I386Kind::StackProbe {
        let eax = Location::Register {
            slice: RegisterSlice {
                root: "eax".into(),
                low_bit: 0,
                bits: 32,
            },
        };
        effects.push(Effect::Write {
            destination: esp(),
            value: Value::Binary {
                op: BinaryOp::Subtract,
                left: Box::new(read(esp())),
                right: Box::new(read(eax)),
                bits: 32,
            },
            zero_extend_upper: false,
        });
    } else if call.callee_pops > 0 {
        effects.push(stack_pop(call.callee_pops));
    }
    effects
}

/// `esp = esp + bytes`: the bytes a callee removes from the stack.
pub(crate) fn stack_pop(bytes: u16) -> Effect {
    let esp = Location::Register {
        slice: RegisterSlice {
            root: "esp".into(),
            low_bit: 0,
            bits: 32,
        },
    };
    Effect::Write {
        destination: esp.clone(),
        value: Value::Binary {
            op: BinaryOp::Add,
            left: Box::new(Value::Read {
                location: Box::new(esp),
            }),
            right: Box::new(Value::Constant {
                value: u64::from(bytes),
                bits: 32,
            }),
            bits: 32,
        },
        zero_extend_upper: false,
    }
}

/// Whether an effect is one [`modeled`] adds after a call: the stack
/// pointer moved by a constant or, after a stack probe, down by EAX.
pub(crate) fn is_stack_adjustment(effect: &Effect) -> bool {
    let Effect::Write {
        destination: Location::Register { slice },
        value:
            Value::Binary {
                op,
                left,
                right,
                bits: 32,
            },
        zero_extend_upper: false,
    } = effect
    else {
        return false;
    };
    let is = |value: &Value, root: &str| {
        matches!(value, Value::Read { location } if matches!(location.as_ref(),
            Location::Register { slice } if slice.root == root && slice.low_bit == 0 && slice.bits == 32))
    };
    slice.root == "esp"
        && slice.low_bit == 0
        && slice.bits == 32
        && is(left, "esp")
        && match op {
            BinaryOp::Add => matches!(right.as_ref(), Value::Constant { bits: 32, .. }),
            BinaryOp::Subtract => is(right, "eax"),
            _ => false,
        }
}

/// The bytes the caller removes from the stack right after the call:
/// `add esp, N`, `lea esp, [esp+N]`, or one or two `pop` of a volatile
/// register. The next instruction is the one after the call in its block,
/// or the first of its only successor.
fn caller_cleanup(
    graph: &FunctionGraph,
    block: &crate::analysis::Block,
    index: usize,
) -> Option<u16> {
    let following: Vec<&InstructionRecord> = if index + 1 < block.instructions.len() {
        block.instructions[index + 1..].iter().take(2).collect()
    } else {
        match block.successors.as_slice() {
            [next] => graph
                .blocks
                .iter()
                .find(|other| other.start == *next)
                .map(|other| other.instructions.iter().take(2).collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    };
    let first = decode(following.first()?)?;
    let is_pop_volatile = |instruction: &Instruction| {
        instruction.code() == Code::Pop_r32
            && matches!(
                instruction.op0_register(),
                Register::ECX | Register::EDX | Register::EAX
            )
    };
    match (first.mnemonic(), first.op0_kind(), first.op0_register()) {
        (Mnemonic::Add, OpKind::Register, Register::ESP)
            if matches!(
                first.op1_kind(),
                OpKind::Immediate8to32 | OpKind::Immediate32
            ) =>
        {
            let bytes = first.immediate(1) as i32;
            (bytes > 0 && bytes % 4 == 0).then(|| bytes as u16)
        }
        (Mnemonic::Lea, OpKind::Register, Register::ESP)
            if first.memory_base() == Register::ESP && first.memory_index() == Register::None =>
        {
            let bytes = first.memory_displacement32() as i32;
            (bytes > 0 && bytes % 4 == 0).then(|| bytes as u16)
        }
        _ if is_pop_volatile(&first) => {
            // `pop ecx` removes one argument; a second pop right after a
            // second.
            let second = following.get(1).and_then(|record| decode(record));
            Some(if second.as_ref().is_some_and(is_pop_volatile) {
                8
            } else {
                4
            })
        }
        _ => None,
    }
}

/// The convention of one call, or why it is not fixed.
fn decide(
    target: &ControlTarget,
    record: &InstructionRecord,
    callees: &HashMap<u64, CalleeStack>,
    cleanup: Option<u16>,
    returns: bool,
) -> Result<I386Call, String> {
    let words = |bytes: u16| u8::try_from(bytes / 4).ok();
    // An import, from its name or prototype.
    if let Some(import) = &record.pe_import {
        let evidence = import_evidence(&import.target)?;
        if evidence.pops > 0 && cleanup.is_some_and(|bytes| bytes == evidence.pops) {
            return Err(format!(
                "the {} says the callee removes {} bytes, and the caller removes them too",
                evidence.basis.name(),
                evidence.pops
            ));
        }
        return Ok(I386Call {
            kind: evidence.kind,
            callee_pops: evidence.pops,
            stack_words: evidence.words,
            basis: evidence.basis,
        });
    }
    if let ControlTarget::Direct { address } = target {
        let Some(callee) = callees.get(address) else {
            return Err(format!("no evidence about the callee 0x{address:x}"));
        };
        if callee.probe {
            return Ok(I386Call {
                kind: I386Kind::StackProbe,
                callee_pops: 0,
                stack_words: Some(0),
                basis: I386Basis::CalleeCode,
            });
        }
        if let Some(other) = callee.other {
            return Err(format!(
                "the callee 0x{address:x} reads {other} at entry, outside the 32-bit conventions"
            ));
        }
        let kind_for = |pops: u16| match (callee.ecx, callee.edx) {
            (true, true) => I386Kind::Fastcall,
            (true, false) => I386Kind::Thiscall,
            (false, true) => I386Kind::Fastcall,
            (false, false) if pops > 0 => I386Kind::Stdcall,
            (false, false) => I386Kind::Cdecl,
        };
        match &callee.pops {
            Ok(pops) => {
                let kind = kind_for(*pops);
                // Stack words: what the callee pops, or for a caller-clean
                // callee what it reads.
                let stack_words = if *pops > 0 {
                    words(*pops)
                } else if !callee.escapes {
                    words(callee.stack_read.div_ceil(4) * 4)
                } else {
                    None
                };
                return Ok(I386Call {
                    kind,
                    callee_pops: *pops,
                    stack_words,
                    basis: I386Basis::CalleeCode,
                });
            }
            Err(reason) if reason == "no-return" || !returns => {
                // A callee that never returns: what it pops is never seen.
                return Ok(I386Call {
                    kind: kind_for(0),
                    callee_pops: 0,
                    stack_words: (!callee.escapes)
                        .then(|| words(callee.stack_read.div_ceil(4) * 4))
                        .flatten(),
                    basis: I386Basis::CalleeCode,
                });
            }
            Err(reason) => {
                if let Some(bytes) = cleanup
                    && !callee.ecx
                    && !callee.edx
                {
                    return Ok(I386Call {
                        kind: I386Kind::Cdecl,
                        callee_pops: 0,
                        stack_words: words(bytes),
                        basis: I386Basis::CallerCleanup,
                    });
                }
                return Err(format!(
                    "the callee 0x{address:x}'s returns are not understood ({reason})"
                ));
            }
        }
    }
    // The load configuration's guard check: the target in ECX, nothing on
    // the stack.
    if let Some(slot) = decode(record).as_ref().and_then(absolute_slot)
        && callees.get(&slot).is_some_and(|callee| callee.guard)
    {
        return Ok(I386Call {
            kind: I386Kind::Thiscall,
            callee_pops: 0,
            stack_words: Some(0),
            basis: I386Basis::GuardCheck,
        });
    }
    if !returns {
        return Ok(I386Call {
            kind: I386Kind::Cdecl,
            callee_pops: 0,
            stack_words: None,
            basis: I386Basis::CallerCleanup,
        });
    }
    match cleanup {
        Some(bytes) => Ok(I386Call {
            kind: I386Kind::Cdecl,
            callee_pops: 0,
            stack_words: words(bytes),
            basis: I386Basis::CallerCleanup,
        }),
        None => Err("an indirect call with no evidence of who removes its arguments".to_owned()),
    }
}

/// The `// assumes:` text for the conventions of a function's calls when
/// the first is a 32-bit x86 one: each convention with its number of calls
/// and what fixed it, `i386_stdcall 3 (callee ret 2, import prototype 1),
/// i386_cdecl 1 (caller cleanup 1)`. `None` for any other first call, whose
/// line stays as it was.
pub(crate) fn header_conventions(
    conventions: impl Iterator<Item = Option<CallConvention>>,
) -> Option<String> {
    let mut first = true;
    // Kind, then basis, in order of first appearance, with counts.
    let mut kinds: Vec<(I386Kind, usize, Vec<(I386Basis, usize)>)> = Vec::new();
    for convention in conventions {
        let call = match convention {
            Some(CallConvention::I386(call)) => call,
            _ if first => return None,
            _ => continue,
        };
        first = false;
        let position = match kinds.iter().position(|(kind, ..)| *kind == call.kind) {
            Some(position) => position,
            None => {
                kinds.push((call.kind, 0, Vec::new()));
                kinds.len() - 1
            }
        };
        let (_, count, bases) = &mut kinds[position];
        *count += 1;
        match bases.iter_mut().find(|(basis, _)| *basis == call.basis) {
            Some((_, count)) => *count += 1,
            None => bases.push((call.basis, 1)),
        }
    }
    if first {
        return None;
    }
    Some(
        kinds
            .iter()
            .map(|(kind, count, bases)| {
                let bases: Vec<String> = bases
                    .iter()
                    .map(|(basis, count)| format!("{} {count}", basis.name()))
                    .collect();
                format!("{} {count} ({})", kind.name(), bases.join(", "))
            })
            .collect::<Vec<_>>()
            .join(", "),
    )
}

/// The convention a PE i386 function's own interface is summarised under:
/// `__fastcall` or `__thiscall` when its entry reads ECX or EDX before
/// writing them, otherwise `__cdecl` or `__stdcall` after its own returns.
///
/// A function that reads ECX at entry takes it as `this` (`__thiscall`) or
/// as its first argument (`__fastcall`); one that reads EDX too takes both
/// as arguments. A body whose entry reads another register, which no 32-bit
/// convention passes, keeps the convention its returns show: the register
/// evidence is not enough to pick one, and guessing would put an argument
/// list on a function that does not have it. The frame pointer EBP is
/// excepted: a prologue helper may set it without this walk modelling the
/// helper's write.
pub(crate) fn own_convention(ir: &crate::ir::FunctionIr) -> CallConvention {
    let mut pops: Option<u16> = None;
    let mut mixed = false;
    for effect in ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .flat_map(|instruction| &instruction.effects)
    {
        if let Effect::Return { stack_pop_bytes } = effect {
            match pops {
                Some(known) if known != *stack_pop_bytes => mixed = true,
                _ => pops = Some(*stack_pop_bytes),
            }
        }
    }
    let pops = if mixed { 0 } else { pops.unwrap_or(0) };
    let by_returns = if pops > 0 {
        I386Kind::Stdcall
    } else {
        I386Kind::Cdecl
    };
    let (kind, basis) = match entry_registers(ir) {
        Some((true, true)) => (I386Kind::Fastcall, I386Basis::OwnEntry),
        Some((true, false)) => (I386Kind::Thiscall, I386Basis::OwnEntry),
        // EDX without ECX: the second register argument is read, as a
        // callee's summary reads it (see `decide`'s `kind_for`).
        Some((false, true)) => (I386Kind::Fastcall, I386Basis::OwnEntry),
        Some((false, false)) | None => (by_returns, I386Basis::OwnReturns),
    };
    CallConvention::I386(I386Call {
        kind,
        callee_pops: pops,
        stack_words: None,
        basis,
    })
}

/// The entry values of ECX and EDX that the function's own body reads,
/// followed exactly as a callee's interface is (see [`summarize_graph`]): a
/// push or zeroing idiom only saves a register, a write of some of the
/// register's bytes leaves the others an entry value, and a call clobbers
/// the volatile registers. `None` when the body reads another register at
/// entry, or an instruction does not decode: its interface is then not one
/// the model understands. EBP alone is no such register (see below).
fn entry_registers(ir: &crate::ir::FunctionIr) -> Option<(bool, bool)> {
    let graph = own_graph(ir)?;
    let summary = summarize_graph(&graph, &|_| false, &|_| None, &mut |_| CalleeStack {
        pops: Err("depth".to_owned()),
        ..CalleeStack::default()
    });
    // EBP is the frame pointer. A prologue helper (MSVC's __SEH_prolog4,
    // __EH_prolog3) sets it with a call the walk does not model, so a read
    // of EBP is no evidence against the register arguments. Any other
    // register read at entry is outside every 32-bit convention here.
    if (summary.others & !(1 << EBP)) != 0 {
        return None;
    }
    Some((summary.ecx, summary.edx))
}

/// The instructions of a lifted function as the graph the summary walk
/// reads: the same blocks, successors and bytes, with no imports (a call to
/// an import is opaque to the walk, as it is to an unknown callee).
fn own_graph(ir: &crate::ir::FunctionIr) -> Option<FunctionGraph> {
    let mut blocks = Vec::with_capacity(ir.blocks.len());
    for block in &ir.blocks {
        let mut instructions = Vec::with_capacity(block.instructions.len());
        for instruction in &block.instructions {
            let record = InstructionRecord {
                address: instruction.address,
                size: instruction.size,
                bytes: instruction.bytes.as_str().to_owned(),
                text: String::new(),
                flow: String::new(),
                successors: Vec::new(),
                thumb_it: None,
                jump_table: None,
                go_call: None,
                pe_import: instruction.pe_import.clone(),
                xbe_kernel_import: None,
            };
            // An instruction whose bytes do not decode may read any
            // register, so the walks cannot claim the body ignores one.
            decode(&record)?;
            instructions.push(record);
        }
        blocks.push(crate::analysis::Block {
            start: block.start,
            instructions,
            successors: block.successors.clone(),
        });
    }
    Some(FunctionGraph {
        schema_version: ir.source_schema_version,
        stage: "lifted".to_owned(),
        format: "pe".to_owned(),
        architecture: "i386".to_owned(),
        arm_mode: None,
        entry: ir.entry,
        limits: SUMMARY_LIMITS,
        status: ir.status,
        boundary_confidence: ir.boundary_confidence,
        instruction_count: blocks.iter().map(|block| block.instructions.len()).sum(),
        blocks,
        exception_cleanup: None,
        call_targets: Vec::new(),
        warnings: Vec::new(),
    })
}

#[cfg(test)]
#[path = "x86_32_abi_tests.rs"]
pub(crate) mod tests;

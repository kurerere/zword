use super::*;
use crate::analysis::{AnalysisStatus, Block, BoundaryConfidence};

/// The flow name the graph analysis gives an instruction.
fn flow(instruction: &Instruction) -> &'static str {
    match instruction.flow_control() {
        FlowControl::Next => "next",
        FlowControl::Call => "call",
        FlowControl::IndirectCall => "indirect_call",
        FlowControl::Return => "return",
        FlowControl::UnconditionalBranch => "branch",
        FlowControl::IndirectBranch => "indirect_branch",
        FlowControl::ConditionalBranch => "conditional_branch",
        _ => "interrupt",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One block of 32-bit code at `start`, decoded instruction by instruction.
pub(crate) fn block(start: u64, code: &[u8], successors: &[u64]) -> Block {
    let mut decoder = Decoder::with_ip(32, code, start, DecoderOptions::NONE);
    let mut instructions = Vec::new();
    while decoder.can_decode() {
        let position = decoder.position();
        let instruction = decoder.decode();
        assert!(
            !instruction.is_invalid(),
            "invalid code at 0x{:x}",
            instruction.ip()
        );
        let bytes = &code[position..position + instruction.len()];
        let mut targets = Vec::new();
        if matches!(
            instruction.flow_control(),
            FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
        ) && instruction.op0_kind() == OpKind::NearBranch32
        {
            targets.push(instruction.near_branch_target());
        }
        instructions.push(InstructionRecord {
            address: instruction.ip(),
            size: instruction.len() as u32,
            bytes: hex(bytes),
            text: instruction.to_string(),
            flow: flow(&instruction).to_owned(),
            successors: targets,
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        });
    }
    Block {
        start,
        instructions,
        successors: successors.to_vec(),
    }
}

/// A complete PE i386 graph of `blocks`, entered at the first.
pub(crate) fn graph(blocks: Vec<Block>) -> FunctionGraph {
    let instruction_count = blocks.iter().map(|block| block.instructions.len()).sum();
    FunctionGraph {
        schema_version: 1,
        stage: "reachable_disassembly".to_owned(),
        format: "pe".to_owned(),
        architecture: "i386".to_owned(),
        arm_mode: None,
        entry: blocks[0].start,
        limits: Limits {
            max_instructions: 512,
            max_blocks: 64,
        },
        status: AnalysisStatus::Complete,
        boundary_confidence: BoundaryConfidence::Verified,
        instruction_count,
        blocks,
        exception_cleanup: None,
        call_targets: Vec::new(),
        warnings: Vec::new(),
    }
}

fn summary_of(graph: &FunctionGraph, nested: &[(u64, CalleeStack)]) -> CalleeStack {
    summarize_graph(graph, &|_| false, &|_| None, &mut |address| {
        nested
            .iter()
            .find(|(known, _)| *known == address)
            .map(|(_, summary)| summary.clone())
            .unwrap_or_else(|| CalleeStack {
                pops: Err("depth".to_owned()),
                ..CalleeStack::default()
            })
    })
}

fn pops(bytes: u16) -> CalleeStack {
    CalleeStack {
        pops: Ok(bytes),
        ..CalleeStack::default()
    }
}

#[test]
fn a_frame_pointer_callee_pops_what_its_return_says() {
    // push ebp; mov ebp, esp; mov eax, [ebp+8]; add eax, [ebp+0Ch];
    // pop ebp; ret 8
    let callee = graph(vec![block(
        0x401000,
        &[
            0x55, 0x8b, 0xec, 0x8b, 0x45, 0x08, 0x03, 0x45, 0x0c, 0x5d, 0xc2, 0x08, 0x00,
        ],
        &[],
    )]);
    let summary = summary_of(&callee, &[]);
    assert_eq!(summary.pops, Ok(8));
    assert_eq!(summary.stack_read, 8);
    assert!(!summary.ecx && !summary.edx && summary.other.is_none() && !summary.escapes);
    // The words round-trip through the graph warning.
    assert_eq!(CalleeStack::parse(&summary.words()), Some(summary));
}

#[test]
fn ecx_and_edx_read_at_entry_are_register_arguments() {
    // mov eax, [ecx+4]; ret 4
    let thiscall = graph(vec![block(
        0x401000,
        &[0x8b, 0x41, 0x04, 0xc2, 0x04, 0x00],
        &[],
    )]);
    let summary = summary_of(&thiscall, &[]);
    assert_eq!(summary.pops, Ok(4));
    assert!(summary.ecx && !summary.edx);
    // lea eax, [ecx+edx]; ret
    let fastcall = graph(vec![block(0x401000, &[0x8d, 0x04, 0x11, 0xc3], &[])]);
    let summary = summary_of(&fastcall, &[]);
    assert_eq!(summary.pops, Ok(0));
    assert!(summary.ecx && summary.edx);
    // push ecx (room for a local); mov eax, [esp+8]; mov [esp], eax;
    // pop eax; ret: ECX's value is never used.
    let local = graph(vec![block(
        0x401000,
        &[0x51, 0x8b, 0x44, 0x24, 0x08, 0x89, 0x04, 0x24, 0x58, 0xc3],
        &[],
    )]);
    let summary = summary_of(&local, &[]);
    assert_eq!(summary.pops, Ok(0));
    assert!(!summary.ecx);
    assert_eq!(summary.stack_read, 4);
    // xor ecx, ecx; mov eax, esi; ret: ESI is read at entry.
    let custom = graph(vec![block(0x401000, &[0x33, 0xc9, 0x8b, 0xc6, 0xc3], &[])]);
    let summary = summary_of(&custom, &[]);
    assert!(!summary.ecx);
    assert_eq!(summary.other, Some("esi"));
}

#[test]
fn an_unbalanced_or_unknown_stack_leaves_the_pops_unknown() {
    // sub esp, 4; ret
    let unbalanced = graph(vec![block(0x401000, &[0x83, 0xec, 0x04, 0xc3], &[])]);
    assert_eq!(
        summary_of(&unbalanced, &[]).pops,
        Err("unbalanced".to_owned())
    );
    // push 2; push 1; call 0x402000; ret: the nested callee decides.
    let code = [0x6a, 0x02, 0x6a, 0x01, 0xe8, 0xf7, 0x0f, 0x00, 0x00, 0xc3];
    let caller = graph(vec![block(0x401000, &code, &[])]);
    assert_eq!(
        caller.blocks[0].instructions[2].text, "call 00402000h",
        "the fixture calls 0x402000"
    );
    assert_eq!(summary_of(&caller, &[(0x402000, pops(8))]).pops, Ok(0));
    assert_eq!(
        summary_of(&caller, &[(0x402000, pops(0))]).pops,
        Err("unbalanced".to_owned())
    );
    assert_eq!(
        summary_of(&caller, &[]).pops,
        Err("depth-unknown".to_owned())
    );
    // A frame pointer restores the stack whatever the nested call did:
    // push ebp; mov ebp, esp; push 1; call 0x402000; mov esp, ebp;
    // pop ebp; ret 4
    let code = [
        0x55, 0x8b, 0xec, 0x6a, 0x01, 0xe8, 0xf6, 0x0f, 0x00, 0x00, 0x8b, 0xe5, 0x5d, 0xc2, 0x04,
        0x00,
    ];
    let framed = graph(vec![block(0x401000, &code, &[])]);
    assert_eq!(summary_of(&framed, &[]).pops, Ok(4));
    // Returns that disagree.
    // test ecx, ecx; jz L; ret 4; L: ret 8
    let mixed = graph(vec![
        block(0x401000, &[0x85, 0xc9, 0x74, 0x03], &[0x401004, 0x401007]),
        block(0x401004, &[0xc2, 0x04, 0x00], &[]),
        block(0x401007, &[0xc2, 0x08, 0x00], &[]),
    ]);
    assert_eq!(
        summary_of(&mixed, &[]).pops,
        Err("mixed-returns".to_owned())
    );
}

#[test]
fn the_stack_probe_is_recognised_byte_for_byte() {
    assert!(is_stack_probe(&PROBE));
    let mut bnd = PROBE[..22].to_vec();
    bnd.extend_from_slice(&[0xf2, 0x72, 0x0b]);
    bnd.extend_from_slice(&PROBE[24..33]);
    bnd.extend_from_slice(&[0xf2, 0xc3]);
    bnd.extend_from_slice(&PROBE[34..]);
    assert!(is_stack_probe(&bnd));
    let mut changed = PROBE;
    changed[3] = 0x08; // lea ecx, [esp+8]
    assert!(!is_stack_probe(&changed));
}

fn import(library: &str, name: &str) -> PeImportTarget {
    use crate::pe_metadata::{PeImportTable, PeString};
    let string = |text: &str| PeString {
        text: text.to_owned(),
        file_offset: 0,
    };
    PeImportTarget {
        slot_address: 0x402000,
        iat_file_offset: 0,
        descriptor_file_offset: 0,
        lookup_file_offset: 0,
        library: string(library),
        name: Some(string(name)),
        ordinal: None,
        table: PeImportTable::Ordinary,
    }
}

#[test]
fn imports_take_their_convention_from_decoration_or_prototype() {
    let evidence = |library: &str, name: &str| import_evidence(&import(library, name));
    let decorated = evidence("thing.dll", "_Frobnicate@12").unwrap();
    assert_eq!(
        (
            decorated.kind,
            decorated.pops,
            decorated.words,
            decorated.basis
        ),
        (I386Kind::Stdcall, 12, Some(3), I386Basis::Decoration)
    );
    let fast = evidence("thing.dll", "@Twiddle@8").unwrap();
    assert_eq!((fast.kind, fast.pops), (I386Kind::Fastcall, 0));
    assert!(evidence("thing.dll", "@Twiddle@16").is_err());
    let create = evidence("KERNEL32.dll", "CreateFileW").unwrap();
    assert_eq!(
        (create.kind, create.pops, create.words, create.basis),
        (I386Kind::Stdcall, 28, Some(7), I386Basis::ImportPrototype)
    );
    let memset = evidence("msvcrt.dll", "memset").unwrap();
    assert_eq!(
        (memset.kind, memset.pops, memset.words),
        (I386Kind::Cdecl, 0, Some(3))
    );
    let printf = evidence("USER32.dll", "wsprintfW").unwrap();
    assert_eq!(
        (printf.kind, printf.pops, printf.words),
        (I386Kind::Cdecl, 0, None)
    );
    assert!(evidence("thing.dll", "NoSuchFunctionAnywhere").is_err());
}

fn effects_of(blocks: &[IrBlock], address: u64) -> Vec<Effect> {
    blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| instruction.address == address)
        .map(|instruction| instruction.effects.clone())
        .unwrap()
}

fn warn(graph: &mut FunctionGraph, target: u64, summary: &CalleeStack) {
    let mut summaries = BTreeMap::new();
    summaries.insert(target, summary.words());
    graph.warnings.extend(crate::callee_effects::warnings(
        CALLEE_STACK_WARNING_PREFIX,
        &summaries,
    ));
}

#[test]
fn calls_are_modeled_from_callee_evidence_and_checked_against_the_returns() {
    // push 2; push 1; call 0x402000; ret
    let code = [0x6a, 0x02, 0x6a, 0x01, 0xe8, 0xf7, 0x0f, 0x00, 0x00, 0xc3];
    let mut caller = graph(vec![block(0x401000, &code, &[])]);
    warn(&mut caller, 0x402000, &pops(8));
    let ir = crate::ir::lift_function_for_schema(&caller, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    let effects = effects_of(&ir.blocks, 0x401004);
    let [
        Effect::AbiCall {
            convention: CallConvention::I386(call),
            ..
        },
        pop,
    ] = effects.as_slice()
    else {
        panic!("unexpected effects: {effects:?}");
    };
    assert_eq!(
        *call,
        I386Call {
            kind: I386Kind::Stdcall,
            callee_pops: 8,
            stack_words: Some(2),
            basis: I386Basis::CalleeCode,
        }
    );
    assert_eq!(*pop, stack_pop(8));
    assert!(crate::callee_effects::kept_call(&effects).is_some());

    // The same caller with a callee that removes nothing returns with
    // the stack four bytes short: no call of it is modeled.
    let mut wrong = graph(vec![block(0x401000, &code, &[])]);
    warn(&mut wrong, 0x402000, &pops(0));
    let ir = crate::ir::lift_function_for_schema(&wrong, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    let effects = effects_of(&ir.blocks, 0x401004);
    assert!(
        matches!(effects.as_slice(), [Effect::Call { .. }, Effect::Opaque { reason }]
            if reason.contains("does not find the stack pointer")),
        "{effects:?}"
    );

    // No evidence about the callee: the call keeps its opaque effect.
    let bare = graph(vec![block(0x401000, &code, &[])]);
    let ir = crate::ir::lift_function_for_schema(&bare, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    assert!(matches!(
        effects_of(&ir.blocks, 0x401004).as_slice(),
        [Effect::Call { .. }, Effect::Opaque { reason }] if reason.contains("no evidence")
    ));
    // Earlier schemas are unchanged.
    let ir = crate::ir::lift_function_for_schema(
        &caller,
        crate::ir::X86_PACKED_CONVERT_IR_SCHEMA_VERSION,
    );
    assert!(matches!(
        effects_of(&ir.blocks, 0x401004).as_slice(),
        [Effect::Call { .. }, Effect::Opaque { reason }]
            if reason == "32-bit call stack and ABI effects are not modeled"
    ));
}

#[test]
fn an_indirect_call_the_caller_cleans_up_after_is_cdecl() {
    // push 1; call eax; add esp, 4; ret
    let code = [0x6a, 0x01, 0xff, 0xd0, 0x83, 0xc4, 0x04, 0xc3];
    let caller = graph(vec![block(0x401000, &code, &[])]);
    let ir = crate::ir::lift_function_for_schema(&caller, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    let effects = effects_of(&ir.blocks, 0x401002);
    assert!(
        matches!(
            effects.as_slice(),
            [Effect::AbiCall {
                target: ControlTarget::Indirect { .. },
                convention: CallConvention::I386(I386Call {
                    kind: I386Kind::Cdecl,
                    callee_pops: 0,
                    stack_words: Some(1),
                    basis: I386Basis::CallerCleanup,
                }),
                ..
            }]
        ),
        "{effects:?}"
    );
    // Without the cleanup nothing says who removes the argument.
    let code = [0x6a, 0x01, 0xff, 0xd0, 0xc3];
    let caller = graph(vec![block(0x401000, &code, &[])]);
    let ir = crate::ir::lift_function_for_schema(&caller, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    assert!(matches!(
        effects_of(&ir.blocks, 0x401002).as_slice(),
        [Effect::Call { .. }, Effect::Opaque { reason }] if reason.contains("indirect call")
    ));
}

#[test]
fn the_header_names_each_convention_with_its_basis() {
    let call = |kind, basis| {
        Some(CallConvention::I386(I386Call {
            kind,
            callee_pops: 0,
            stack_words: None,
            basis,
        }))
    };
    let text = header_conventions(
        [
            call(I386Kind::Stdcall, I386Basis::CalleeCode),
            call(I386Kind::Cdecl, I386Basis::CallerCleanup),
            call(I386Kind::Stdcall, I386Basis::ImportPrototype),
            call(I386Kind::Stdcall, I386Basis::CalleeCode),
        ]
        .into_iter(),
    );
    assert_eq!(
        text.as_deref(),
        Some("i386_stdcall 3 (callee ret 2, import prototype 1), i386_cdecl 1 (caller cleanup 1)")
    );
    assert_eq!(
        header_conventions([Some(CallConvention::MicrosoftX64)].into_iter()),
        None
    );
}

#[test]
fn a_modeled_caller_decompiles_with_its_arguments_and_a_known_stack() {
    use crate::decompile::pipeline::{Context, run};
    // push ebp; mov ebp, esp; push 2; push 1; call 0x402000 (stdcall);
    // push eax; call 0x402100 (cdecl); add esp, 4; pop ebp; ret
    let code = [
        0x55, 0x8b, 0xec, // push ebp; mov ebp, esp
        0x6a, 0x02, 0x6a, 0x01, // push 2; push 1
        0xe8, 0xf4, 0x0f, 0x00, 0x00, // call 0x402000
        0x50, // push eax
        0xe8, 0xee, 0x10, 0x00, 0x00, // call 0x402100
        0x83, 0xc4, 0x04, // add esp, 4
        0x5d, // pop ebp
        0xc3, // ret
    ];
    let mut caller = graph(vec![block(0x401000, &code, &[])]);
    assert_eq!(caller.blocks[0].instructions[4].text, "call 00402000h");
    assert_eq!(caller.blocks[0].instructions[6].text, "call 00402100h");
    warn(&mut caller, 0x402000, &pops(8));
    warn(
        &mut caller,
        0x402100,
        &CalleeStack {
            pops: Ok(0),
            stack_read: 4,
            ..CalleeStack::default()
        },
    );
    let output = run(&caller, &Context::current());
    // A caller with a direct call selects row 84, which models its calls
    // as row 79 does and also names PE32 import thunks (none here).
    assert_eq!(
        crate::decompile::profile::base_profile_id(output.profile.id),
        crate::decompile::profile::PE_I386_IMPORT_THUNKS_PROFILE
    );
    let text: Vec<&str> = output
        .decompilation
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect();
    let text = text.join("\n");
    assert!(text.contains("v1 = sub_402000(1, 2);"), "{text}");
    assert!(text.contains("return sub_402100(v1);"), "{text}");
    assert!(!text.contains("unknown_esp"), "{text}");
    assert!(
        text.contains("i386_stdcall 1 (callee ret 1), i386_cdecl 1 (callee ret 1)"),
        "{text}"
    );
    assert_eq!(
        output.decompilation.status,
        crate::decompile::DecompilationStatus::Complete,
        "{text}\n{:?}",
        output.decompilation.unknowns
    );
}

/// The convention `own_convention` reads from one hand-built body.
fn own(code: &[u8]) -> I386Call {
    let graph = graph(vec![block(0x401000, code, &[])]);
    let ir = crate::ir::lift_function_for_schema(&graph, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    match own_convention(&ir) {
        CallConvention::I386(call) => call,
        other => panic!("unexpected convention: {other:?}"),
    }
}

/// The parameter names of a decompiled function's header line, in order.
fn parameter_names(header: &str) -> Vec<String> {
    let inside = header
        .split_once('(')
        .expect("a header has an argument list")
        .1
        .split_once(')')
        .expect("a header closes its argument list")
        .0;
    if inside.is_empty() {
        return Vec::new();
    }
    inside
        .split(", ")
        .map(|param| {
            param
                .rsplit(' ')
                .next()
                .expect("a parameter has a name")
                .to_owned()
        })
        .collect()
}

#[test]
fn entry_register_reads_pick_the_functions_own_convention() {
    // mov eax, [ecx+4]; add eax, edx; add eax, [esp+4]; ret 4:
    // both register arguments and one stack argument.
    let fastcall = own(&[
        0x8b, 0x41, 0x04, 0x03, 0xc2, 0x03, 0x44, 0x24, 0x04, 0xc2, 0x04, 0x00,
    ]);
    assert_eq!(
        (fastcall.kind, fastcall.callee_pops, fastcall.basis),
        (I386Kind::Fastcall, 4, I386Basis::OwnEntry)
    );
    // mov eax, [ecx+4]; add eax, [esp+4]; ret 4: ECX alone is `this`.
    let thiscall = own(&[0x8b, 0x41, 0x04, 0x03, 0x44, 0x24, 0x04, 0xc2, 0x04, 0x00]);
    assert_eq!(
        (thiscall.kind, thiscall.callee_pops, thiscall.basis),
        (I386Kind::Thiscall, 4, I386Basis::OwnEntry)
    );
    // mov eax, [esp+4]; add eax, [esp+8]; ret: no register argument.
    let cdecl = own(&[0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc3]);
    assert_eq!(
        (cdecl.kind, cdecl.callee_pops, cdecl.basis),
        (I386Kind::Cdecl, 0, I386Basis::OwnReturns)
    );
    // The same body with `ret 8` is __stdcall.
    let stdcall = own(&[
        0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc2, 0x08, 0x00,
    ]);
    assert_eq!(
        (stdcall.kind, stdcall.callee_pops, stdcall.basis),
        (I386Kind::Stdcall, 8, I386Basis::OwnReturns)
    );
    // mov eax, edx; ret: the second register argument without the first.
    let edx_only = own(&[0x8b, 0xc2, 0xc3]);
    assert_eq!(
        (edx_only.kind, edx_only.basis),
        (I386Kind::Fastcall, I386Basis::OwnEntry)
    );
}

#[test]
fn a_register_read_in_a_later_block_is_still_an_argument() {
    // cmp dword ptr [esp+4], 0; jz L1; mov eax, ecx; ret; L1: mov eax, edx; ret
    let body = graph(vec![
        block(
            0x401000,
            &[0x83, 0x7c, 0x24, 0x04, 0x00, 0x74, 0x03],
            &[0x401007, 0x40100a],
        ),
        block(0x401007, &[0x8b, 0xc1, 0xc3], &[]),
        block(0x40100a, &[0x8b, 0xc2, 0xc3], &[]),
    ]);
    let ir = crate::ir::lift_function_for_schema(&body, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    let CallConvention::I386(call) = own_convention(&ir) else {
        panic!("a PE i386 function is summarised under the i386 convention");
    };
    assert_eq!(
        (call.kind, call.callee_pops, call.basis),
        (I386Kind::Fastcall, 0, I386Basis::OwnEntry)
    );
}

#[test]
fn a_byte_written_on_every_path_is_no_entry_value_where_paths_join() {
    // cmp dword ptr [esp+4], 0; je L; call 0x402000; jmp M;
    // L: mov cl, 1; M: movzx eax, cl; ret. The call clobbers ECX on one
    // path and the other writes CL: no path reads the entry byte.
    let body = graph(vec![
        block(
            0x401000,
            &[0x83, 0x7c, 0x24, 0x04, 0x00, 0x74, 0x07],
            &[0x401007, 0x40100e],
        ),
        block(
            0x401007,
            &[0xe8, 0xf4, 0x0f, 0x00, 0x00, 0xeb, 0x02],
            &[0x401010],
        ),
        block(0x40100e, &[0xb1, 0x01], &[0x401010]),
        block(0x401010, &[0x0f, 0xb6, 0xc1, 0xc3], &[]),
    ]);
    assert_eq!(body.blocks[1].instructions[0].text, "call 00402000h");
    let ir = crate::ir::lift_function_for_schema(&body, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    let CallConvention::I386(call) = own_convention(&ir) else {
        panic!("a PE i386 function is summarised under the i386 convention");
    };
    assert_eq!(
        (call.kind, call.basis),
        (I386Kind::Cdecl, I386Basis::OwnReturns)
    );
}

#[test]
fn a_frame_pointer_the_body_does_not_set_does_not_veto_the_arguments() {
    // mov eax, [ecx+4]; call 0x402000; mov eax, [ebp-4]; ret: ECX is read
    // before the call, and EBP is the frame a prologue helper set.
    let code = [
        0x8b, 0x41, 0x04, // mov eax, [ecx+4]
        0xe8, 0xf8, 0x0f, 0x00, 0x00, // call 0x402000
        0x8b, 0x45, 0xfc, // mov eax, [ebp-4]
        0xc3, // ret
    ];
    let body = graph(vec![block(0x401000, &code, &[])]);
    assert_eq!(body.blocks[0].instructions[1].text, "call 00402000h");
    let ir = crate::ir::lift_function_for_schema(&body, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    let CallConvention::I386(call) = own_convention(&ir) else {
        panic!("a PE i386 function is summarised under the i386 convention");
    };
    assert_eq!(
        (call.kind, call.basis),
        (I386Kind::Thiscall, I386Basis::OwnEntry)
    );
}

#[test]
fn an_entry_register_written_first_or_saved_for_a_local_is_no_argument() {
    // mov ecx, 5; mov eax, ecx; ret: the body writes ECX before reading it.
    assert_eq!(
        own(&[0xb9, 0x05, 0x00, 0x00, 0x00, 0x8b, 0xc1, 0xc3]).kind,
        I386Kind::Cdecl
    );
    // push ecx (room for a local); mov eax, [esp+8]; mov [esp], eax;
    // pop eax; ret: ECX's value is never used.
    assert_eq!(
        own(&[0x51, 0x8b, 0x44, 0x24, 0x08, 0x89, 0x04, 0x24, 0x58, 0xc3]).kind,
        I386Kind::Cdecl
    );
    // call 0x402000; mov eax, ecx; ret: the call clobbers the volatile ECX.
    let code = [0xe8, 0xfb, 0x0f, 0x00, 0x00, 0x8b, 0xc1, 0xc3];
    let caller = graph(vec![block(0x401000, &code, &[])]);
    assert_eq!(caller.blocks[0].instructions[0].text, "call 00402000h");
    let ir = crate::ir::lift_function_for_schema(&caller, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    let CallConvention::I386(call) = own_convention(&ir) else {
        panic!("a PE i386 function is summarised under the i386 convention");
    };
    assert_eq!(
        (call.kind, call.basis),
        (I386Kind::Cdecl, I386Basis::OwnReturns)
    );
}

#[test]
fn a_partial_write_leaves_a_wider_entry_read_an_argument() {
    // mov cl, 1; mov eax, ecx; ret: the high bytes are still the entry value.
    assert_eq!(
        own(&[0xb1, 0x01, 0x8b, 0xc1, 0xc3]).kind,
        I386Kind::Thiscall
    );
    // mov cl, 1; mov al, cl; ret: the read is the byte the body wrote.
    assert_eq!(own(&[0xb1, 0x01, 0x8a, 0xc1, 0xc3]).kind, I386Kind::Cdecl);
    // mov cx, 1; mov dl, ch; ret: the CH read is the half CX wrote.
    assert_eq!(
        own(&[0x66, 0xb9, 0x01, 0x00, 0x88, 0xea, 0xc3]).kind,
        I386Kind::Cdecl
    );
    // mov ch, 1; mov cl, 2; mov ax, cx; ret: both bytes of CX were written.
    assert_eq!(
        own(&[0xb5, 0x01, 0xb1, 0x02, 0x66, 0x89, 0xc8, 0xc3]).kind,
        I386Kind::Cdecl
    );
}

#[test]
fn an_unconventional_entry_register_keeps_the_returns_convention() {
    // mov eax, esi; ret 8: no 32-bit convention passes ESI, so the returns
    // decide rather than a guess.
    let other = own(&[0x8b, 0xc6, 0xc2, 0x08, 0x00]);
    assert_eq!(
        (other.kind, other.callee_pops, other.basis),
        (I386Kind::Stdcall, 8, I386Basis::OwnReturns)
    );
    // add eax, 1; ret: EAX too is read at entry, outside the conventions.
    let eax = own(&[0x83, 0xc0, 0x01, 0xc3]);
    assert_eq!(
        (eax.kind, eax.basis),
        (I386Kind::Cdecl, I386Basis::OwnReturns)
    );
    // mov eax, [ebp-4]; mov edx, esi; mov eax, ecx; ret: ESI is read after
    // EBP, so one recorded register is not enough to see the veto.
    let order = own(&[0x8b, 0x45, 0xfc, 0x8b, 0xd6, 0x8b, 0xc1, 0xc3]);
    assert_eq!(
        (order.kind, order.basis),
        (I386Kind::Cdecl, I386Basis::OwnReturns)
    );
}

#[test]
fn a_fastcall_function_decompiles_with_its_register_arguments() {
    use crate::decompile::pipeline::{Context, run};
    // mov eax, [ecx+4]; add eax, edx; add eax, [esp+4]; ret 4
    let code = [
        0x8b, 0x41, 0x04, 0x03, 0xc2, 0x03, 0x44, 0x24, 0x04, 0xc2, 0x04, 0x00,
    ];
    let output = run(
        &graph(vec![block(0x401000, &code, &[])]),
        &Context::current(),
    );
    assert_eq!(
        crate::decompile::profile::base_profile_id(output.profile.id),
        crate::decompile::profile::I386_ABI_PROFILE
    );
    let text = output
        .decompilation
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let header = output
        .decompilation
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .find(|text| text.contains("sub_401000("))
        .unwrap_or_else(|| panic!("no function header in the text:\n{text}"));
    assert_eq!(parameter_names(header), ["ecx", "edx", "stack_4"]);
    assert_eq!(
        output.decompilation.status,
        crate::decompile::DecompilationStatus::Complete,
        "{text}\n{:?}",
        output.decompilation.unknowns
    );
}

#[test]
fn thiscall_and_cdecl_functions_decompile_with_their_arguments() {
    use crate::decompile::pipeline::{Context, run};
    let decompile = |code: &[u8]| {
        let output = run(
            &graph(vec![block(0x401000, code, &[])]),
            &Context::current(),
        );
        let text = output
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            output.decompilation.status,
            crate::decompile::DecompilationStatus::Complete,
            "{text}\n{:?}",
            output.decompilation.unknowns
        );
        let header = output
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .find(|text| text.contains("sub_401000("))
            .unwrap_or_else(|| panic!("no function header in the text:\n{text}"))
            .to_owned();
        (header, text)
    };
    // mov eax, [ecx+4]; add eax, [esp+4]; ret 4: `this` and one stack word.
    let (header, text) = decompile(&[0x8b, 0x41, 0x04, 0x03, 0x44, 0x24, 0x04, 0xc2, 0x04, 0x00]);
    assert_eq!(parameter_names(&header), ["ecx", "stack_4"], "{text}");
    // mov eax, [esp+4]; add eax, [esp+8]; ret: two stack words, no register.
    let (header, text) = decompile(&[0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc3]);
    assert_eq!(parameter_names(&header), ["stack_4", "stack_8"], "{text}");
    // mov eax, edx; ret: the second register argument, the first unused.
    let (header, text) = decompile(&[0x8b, 0xc2, 0xc3]);
    assert_eq!(parameter_names(&header), ["ecx", "edx"], "{text}");
}

/// An import slot of a PE32 index, named `name` in KERNEL32.dll.
fn import_target(slot: u64, name: &str) -> PeImportTarget {
    use crate::pe_metadata::{PeImportTable, PeString};
    PeImportTarget {
        slot_address: slot,
        iat_file_offset: 0x660,
        descriptor_file_offset: 0x600,
        lookup_file_offset: 0x640,
        library: PeString {
            text: "KERNEL32.dll".to_owned(),
            file_offset: 0x6b0,
        },
        name: Some(PeString {
            text: name.to_owned(),
            file_offset: 0x682,
        }),
        ordinal: None,
        table: PeImportTable::Ordinary,
    }
}

#[test]
fn a_stored_i386_import_annotation_is_witnessed_by_its_bytes() {
    // mov esi, [0x402060]; call esi; call [0x402064]; jmp [0x402064]
    let code = [
        0x8b, 0x35, 0x60, 0x20, 0x40, 0x00, 0xff, 0xd6, 0xff, 0x15, 0x64, 0x20, 0x40, 0x00, 0xff,
        0x25, 0x64, 0x20, 0x40, 0x00,
    ];
    let mut graph = graph(vec![block(0x401000, &code, &[])]);
    let mut imports = crate::pe_metadata::PeImportIndex::new();
    imports.insert(0x402060, import_target(0x402060, "CreateFileA"));
    imports.insert(0x402064, import_target(0x402064, "CloseHandle"));
    attribute_import_slots(&mut graph, &imports);
    let slots: Vec<Option<u64>> = graph.blocks[0]
        .instructions
        .iter()
        .map(|record| witnessed_import_slot(&graph.blocks, record))
        .collect();
    // The load itself is no transfer; the register call names the slot it
    // was loaded from, and the memory forms name their operand.
    assert_eq!(
        slots,
        [None, Some(0x402060), Some(0x402064), Some(0x402064)]
    );
    // An annotation the bytes do not show is refused: another slot, or a
    // load address that is not the load.
    let mut other = graph.clone();
    let record = &mut other.blocks[0].instructions[2];
    let annotation = record.pe_import.as_mut().unwrap();
    annotation.use_site.slot_address = 0x402060;
    annotation.target.slot_address = 0x402060;
    let record = other.blocks[0].instructions[2].clone();
    assert_eq!(witnessed_import_slot(&other.blocks, &record), None);
    let mut moved = graph.clone();
    let record = &mut moved.blocks[0].instructions[1];
    record.pe_import.as_mut().unwrap().use_site.load_address = 0x401008;
    let record = moved.blocks[0].instructions[1].clone();
    assert_eq!(witnessed_import_slot(&moved.blocks, &record), None);
}

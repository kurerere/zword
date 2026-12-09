use super::*;

fn writes(effects: &[Effect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Write {
                destination: Location::Register { slice },
                ..
            } => Some(format!("{}:{}", slice.root, slice.bits)),
            _ => None,
        })
        .collect()
}

#[test]
fn structure_loads_write_every_register_whole_and_wrap_at_v31() {
    // ld2 {v0.8b, v1.8b}, [x0]; ld4 {v30.4s, v31.4s, v0.4s, v1.4s}, [x2], #64
    let (status, effects) = lift(0x0c40_8000).unwrap();
    assert_eq!(status, LiftStatus::Exact);
    assert_eq!(writes(&effects), ["v0:128", "v1:128"]);
    let (_, effects) = lift(0x4cdf_085e).unwrap();
    assert_eq!(
        writes(&effects),
        ["v30:128", "v31:128", "v0:128", "v1:128", "x2:64"]
    );
}

#[test]
fn structure_stores_are_one_memory_effect_of_whole_chunks() {
    // st2 {v0.8h, v1.8h}, [x1]: two chunks; st4 {v0.8b - v3.8b}, [x1]: two;
    // st4 {v4.16b - v7.16b}, [x1], x3: four, then the register post-index.
    for (word, chunks, post) in [
        (0x4c00_8420_u32, 2, false),
        (0x0c00_0020, 2, false),
        (0x0c00_8020, 1, false),
        (0x4c83_0024, 4, true),
    ] {
        let (_, effects) = lift(word).unwrap();
        let Effect::StoreMemoryLanes {
            register_bits,
            values,
            ..
        } = &effects[0]
        else {
            panic!("{word:08x}: {effects:?}");
        };
        assert_eq!((*register_bits, values.len()), (128, chunks), "{word:08x}");
        assert_eq!(effects.len(), 1 + usize::from(post), "{word:08x}");
    }
}

#[test]
fn reserved_single_lane_and_three_register_forms_stay_opaque() {
    for word in [
        0x0c40_8c00, // ld2 {v0.1d, v1.1d}: reserved
        0x0c40_4000, // ld3 {v0.8b - v2.8b}
        0x4c00_4000, // st3
        0x0d40_4400, // ld1 {v0.h}[..] with size<0> set: reserved
        0x0d00_c000, // a replicating store: reserved
        0x4c40_7000, // ld1 {v0.16b}: schema 28 lifts it, not this module
        0x0c41_8000, // a nonzero Rm in the no-offset class
    ] {
        assert!(lift(word).is_none(), "{word:08x}");
        assert!(!candidate(word), "{word:08x}");
    }
}

#[test]
fn signed_register_offset_loads_need_a_valid_extend_option() {
    // ldrsb x0, [x0, x1]; ldrsh w2, [x3, w4, sxtw #1]
    for word in [0x38a1_6800_u32, 0x78e4_d862] {
        let (status, effects) = lift(word).unwrap();
        assert_eq!(status, LiftStatus::Exact, "{word:08x}");
        assert_eq!(effects.len(), 1, "{word:08x}");
    }
    // option 000 (UXTB) is reserved for loads.
    let (status, _) = lift(0x38a1_0800).unwrap();
    assert_eq!(status, LiftStatus::Opaque);
}

#[test]
fn row_80_is_selected_only_for_graphs_with_a_schema_60_lift() {
    use crate::decompile::profile::{
        AARCH64_PE_GAPS_PROFILE, aarch64_pe_gaps, base_profile_id, current, for_graph,
        pe_catch_continuation,
    };
    let mut graph = crate::decompile::macho_cleanup::tests::fixture();
    graph.architecture = "aarch64".to_owned();
    graph.format = "pe".to_owned();
    graph.exception_cleanup = None;
    graph.call_targets.clear();
    graph.blocks.truncate(1);
    let instructions = &mut graph.blocks[0].instructions;
    instructions.truncate(1);
    instructions[0].size = 4;
    instructions[0].flow = "next".to_owned();
    instructions[0].bytes = "0080400c".to_owned(); // ld2 {v0.8b, v1.8b}, [x0]
    let row = aarch64_pe_gaps();
    assert_eq!((row.id, row.ir_schema), (AARCH64_PE_GAPS_PROFILE, 60));
    assert_eq!(for_graph(row, &graph), row);
    assert_eq!(base_profile_id(for_graph(current(), &graph).id), 83);
    // The dispatcher before v121 keeps its selection.
    assert_ne!(
        base_profile_id(for_graph(pe_catch_continuation(), &graph).id),
        AARCH64_PE_GAPS_PROFILE
    );
    // Mach-O graphs and graphs without such an instruction keep row 73's.
    for (format, bytes) in [
        ("macho", "0080400c"),
        ("pe", "1f2003d5"),
        ("elf", "0040400c"),
    ] {
        graph.format = format.to_owned();
        graph.blocks[0].instructions[0].bytes = bytes.to_owned();
        assert_eq!(
            for_graph(row, &graph),
            for_graph(pe_catch_continuation(), &graph),
            "{format} {bytes}"
        );
        assert_ne!(
            base_profile_id(for_graph(row, &graph).id),
            AARCH64_PE_GAPS_PROFILE
        );
    }
}

//! Continuations of a PE32+ x86-64 function that only an exception reaches:
//! the address a C++ catch funclet hands back to the runtime (FH3, FH4) and
//! the body of a C `__except` (`__C_specific_handler`).
//!
//! The graph analysis reads the handler data and decodes those
//! continuations as detached blocks (`analysis::pe_seh`). It does not join
//! them to the ordinary control flow, because the state at such an entry is
//! not the state of any ordinary predecessor: the runtime unwinds to the
//! function's frame and resumes there after code of the handler ran. A
//! function with one is partial for that reason alone under every profile
//! before semantic row 73.
//!
//! Row 73 renders each continuation as a routine of its own after the
//! ordinary body: the detached blocks and every ordinary block reachable
//! from them, decompiled from the continuation address with nothing known
//! about the registers or memory at that point. A register the code reads
//! before writing it is a live-in of that routine and prints by its name
//! (as a parameter if the convention passes arguments in it); a frame slot
//! it reads prints as a load. Nothing of the
//! ordinary body's state is carried over, so the text of the body is not
//! changed and the routine claims nothing about what the try region or the
//! handler left behind. A routine ends where another continuation's code
//! starts; that address stays an edge out of it, since the other
//! continuation is a routine of its own. Code that the analysis attached
//! to an ordinary branch only because a call before it does not return
//! (a catch body or an `__except` body after the call) therefore stays
//! under the continuation that owns it.
//!
//! What is observed and what is inferred is said in the comment lines in
//! front of each routine. Observed: the handler record (address, file
//! offset, bytes), the funclet address, the guarded instruction ranges and
//! the continuation address. Inferred: that the runtime resumes there in
//! this function's frame. For FH4 that rests on one assumption the text
//! states and nothing here checks: the funclet returns an index into its
//! record's continuation addresses, not another address.
//!
//! A C scope record whose filter is a function, not the constant 1, keeps
//! the function partial with a reason that names the filter: the filter
//! decides whether the handler runs, and it can make the runtime resume
//! the guarded code with a changed context, which no text here shows. The
//! routine is rendered all the same.
//!
//! Anything else the handler data adds stays a reason the function is
//! partial, as before: metadata that does not decode, a catch without a
//! recorded continuation, an FH3 FuncInfo outside the narrow decoded shape,
//! a `__finally` or cleanup callback inside the owner, a callback that is
//! not accounted for. A continuation this module cannot cut out of the
//! graph, or whose routine is itself partial, is a reason too.

use std::collections::{BTreeMap, BTreeSet};

use crate::analysis::{
    AnalysisStatus, Block, CONTINUATION_ENTRY_WARNING, DETACHED_WARNING_PREFIX, ExceptionCleanup,
    FunctionGraph,
};

use super::SourceLine;

/// Continuations rendered for one function. One with more is partial.
const MAX_SECTIONS: usize = 64;
/// Instructions of all routines together, as a multiple of the function's
/// own instruction count, and the least such bound. The routines repeat the
/// ordinary blocks they reach.
const SECTION_INSTRUCTION_FACTOR: usize = 4;
const MIN_SECTION_INSTRUCTIONS: usize = 8192;
/// Guarded ranges and records named in one comment line.
const MAX_LISTED: usize = 8;

/// The exception evidence of a PE32+ x86-64 graph whose handler data names
/// a continuation inside the function.
fn cleanup(graph: &FunctionGraph) -> Option<&ExceptionCleanup> {
    if graph.format != "pe" || graph.architecture != "x86_64" {
        return None;
    }
    let cleanup = graph.exception_cleanup.as_deref()?;
    let evidence = &cleanup.evidence;
    (evidence.pe_scope_table.is_some()
        && evidence.go_recovery.is_none()
        && evidence.lsda_address.is_none()
        && evidence.macho_lsda_type_table.is_none())
    .then_some(cleanup)
}

/// The continuation addresses the handler data names, in address order.
fn addresses(cleanup: &ExceptionCleanup) -> BTreeSet<u64> {
    let evidence = &cleanup.evidence;
    evidence
        .call_sites
        .iter()
        .filter_map(|row| row.landing_pad)
        .chain(
            evidence
                .pe_scope_table
                .iter()
                .flat_map(|scope| &scope.fh4)
                .flat_map(|fh4| &fh4.catch_continuations)
                .map(|catch| catch.continuation_address),
        )
        .collect()
}

/// Whether the graph is a PE32+ x86-64 function that the graph analysis
/// left partial because a continuation inside it is entered only by an
/// exception. Such a graph selects semantic row 73.
pub(crate) fn has_continuations(graph: &FunctionGraph) -> bool {
    graph
        .warnings
        .iter()
        .any(|warning| warning == CONTINUATION_ENTRY_WARNING)
        && cleanup(graph).is_some_and(|cleanup| !addresses(cleanup).is_empty())
}

/// The graph's warnings as they apply once the continuations are rendered:
/// without the warning that their entry state is unmodeled, and with each
/// warning of their detached traversal under its own text, so that an
/// indirect call or a call that does not return inside a continuation is
/// accounted for where it is shown, as it is in the ordinary body.
pub(super) fn warnings(graph: &FunctionGraph) -> Vec<String> {
    let mut warnings: Vec<String> = graph
        .warnings
        .iter()
        .filter(|warning| *warning != CONTINUATION_ENTRY_WARNING)
        .map(|warning| {
            warning
                .strip_prefix(DETACHED_WARNING_PREFIX)
                .unwrap_or(warning)
                .to_owned()
        })
        .collect();
    // The evidence of an FH4 owner is always partial (its funclets are not
    // traversed). For any other kind a partial status says the detached
    // traversal was: if no warning says why, that is a gap of its own.
    let silent = cleanup(graph).is_some_and(|cleanup| {
        cleanup.evidence.status != AnalysisStatus::Complete
            && cleanup
                .evidence
                .pe_scope_table
                .as_ref()
                .is_some_and(|scope| scope.fh4.is_none())
    }) && !graph.warnings.iter().any(|warning| {
        warning != CONTINUATION_ENTRY_WARNING
            && warning.starts_with("Windows exception continuation")
    });
    if silent {
        warnings.push("Windows exception continuation traversal is partial".to_owned());
    }
    warnings
}

/// One continuation: the comment lines that say what names it, and the
/// graph of the routine that starts there or the reason there is none.
pub(super) struct Section {
    pub address: u64,
    pub notes: Vec<String>,
    pub graph: Result<FunctionGraph, String>,
    /// What the handler data leaves open about this continuation although
    /// its routine is rendered: each is a reason the function is partial.
    pub open: Vec<String>,
}

/// The filter word of a C scope record (`BeginAddress`, `EndAddress`,
/// `HandlerAddress`, `JumpTarget`, four little-endian words) from its
/// recorded bytes: 1 is the constant `EXCEPTION_EXECUTE_HANDLER`, any other
/// value the RVA of a filter function.
fn scope_filter(bytes: &str) -> Option<u32> {
    let word = bytes.get(16..24).filter(|_| bytes.len() == 32)?;
    let mut value = 0u32;
    for index in (0..4).rev() {
        value = value << 8
            | u32::from(u8::from_str_radix(word.get(2 * index..2 * index + 2)?, 16).ok()?);
    }
    Some(value)
}

/// A C `__except` body runs when its record's filter says so. A filter that
/// is a function is not analyzed here: it may pass the exception on, and it
/// may hand the runtime a changed context to resume the guarded code with,
/// which the body's text does not show. Only the constant filter 1 leaves
/// nothing open.
fn open_filters(cleanup: &ExceptionCleanup, address: u64) -> Vec<String> {
    let evidence = &cleanup.evidence;
    if evidence
        .pe_scope_table
        .as_ref()
        .is_none_or(|scope| scope.kind != "c_scope")
    {
        return Vec::new();
    }
    let mut open = BTreeSet::new();
    for row in &evidence.call_sites {
        if row.landing_pad != Some(address) {
            continue;
        }
        match scope_filter(&row.bytes) {
            Some(1) => {}
            Some(filter) => {
                open.insert(format!(
                    "the exception filter at RVA 0x{filter:x} of a C scope record is not analyzed: it decides whether the handler runs and can resume the guarded code with a changed context"
                ));
            }
            None => {
                open.insert("the bytes of a C scope record do not give its filter".to_owned());
            }
        }
    }
    open.into_iter().collect()
}

/// The continuations of `graph`, in address order. Empty unless
/// `has_continuations`.
pub(super) fn sections(graph: &FunctionGraph) -> Vec<Section> {
    if !has_continuations(graph) {
        return Vec::new();
    }
    let Some(cleanup) = cleanup(graph) else {
        return Vec::new();
    };
    let warnings = warnings(graph);
    let continuations = addresses(cleanup);
    let budget = graph
        .instruction_count
        .saturating_mul(SECTION_INSTRUCTION_FACTOR)
        .max(MIN_SECTION_INSTRUCTIONS);
    let mut spent = 0usize;
    continuations
        .iter()
        .copied()
        .enumerate()
        .map(|(index, address)| {
            let graph = if index >= MAX_SECTIONS {
                Err(format!(
                    "the function has more than {MAX_SECTIONS} exception continuations"
                ))
            } else {
                routine(graph, cleanup, address, &continuations, &warnings).and_then(|routine| {
                    spent = spent.saturating_add(routine.instruction_count);
                    if spent > budget {
                        Err(format!(
                            "the exception continuations together repeat more than {budget} instructions"
                        ))
                    } else {
                        Ok(routine)
                    }
                })
            };
            let mut open = open_filters(cleanup, address);
            if let Ok(routine) = &graph {
                // A piece that ends at another continuation leaves the edge
                // out instead of absorbing its code. The transfer is not
                // modeled, and the function says so.
                let mut edges = BTreeSet::new();
                for block in &routine.blocks {
                    for &successor in &block.successors {
                        if successor != address && continuations.contains(&successor) {
                            edges.insert(successor);
                        }
                    }
                }
                open.extend(edges.into_iter().map(|edge| format!(
                    "the recovered control flow at exception continuation 0x{address:x} reaches exception continuation 0x{edge:x}; its code is analyzed as a separate routine, and the transfer is not modeled"
                )));
            }
            let mut notes = notes(cleanup, address);
            notes.extend(open.iter().map(|reason| format!("// not analyzed: {reason}")));
            Section {
                address,
                notes,
                graph,
                open,
            }
        })
        .collect()
}

/// The routine that starts at `address`: the block there, or the rest of
/// the block that holds it, and every block of the function reachable from
/// it, ordinary or detached, cut wherever another chosen piece starts so
/// that no instruction is in two blocks.
///
/// The code of another continuation is not reachable from this routine as
/// ordinary control flow: each continuation is a routine of its own, and a
/// piece of this one that would run into another's address ends there and
/// leaves the edge out. This keeps a catch body or an `__except` body that
/// the analysis decoded through a call that does not return (or placed
/// after an unrelated branch) under its own continuation, not under this
/// routine's branch.
fn routine(
    graph: &FunctionGraph,
    cleanup: &ExceptionCleanup,
    address: u64,
    continuations: &BTreeSet<u64>,
    warnings: &[String],
) -> Result<FunctionGraph, String> {
    // Every decoded instruction of the function: its block and position.
    let mut by_instruction = BTreeMap::new();
    let mut by_start = BTreeMap::new();
    for block in graph.blocks.iter().chain(&cleanup.blocks) {
        if by_start.insert(block.start, block).is_some() {
            return Err(format!("two decoded blocks start at 0x{:x}", block.start));
        }
        for (index, instruction) in block.instructions.iter().enumerate() {
            if by_instruction
                .insert(instruction.address, (block, index))
                .is_some()
            {
                return Err(format!(
                    "the instruction at 0x{:x} is in two decoded blocks",
                    instruction.address
                ));
            }
        }
    }
    if !by_instruction.contains_key(&address) {
        return Err(format!("no decoded instruction starts at 0x{address:x}"));
    }
    // The addresses where a piece of this routine ends because another
    // continuation's code starts there.
    let others: BTreeSet<u64> = continuations
        .iter()
        .copied()
        .filter(|other| *other != address && by_instruction.contains_key(other))
        .collect();

    // The starts of the pieces: the continuation and what it reaches. A
    // successor that is not a decoded instruction stays an edge out of the
    // routine, which the pipeline reports where it is; so does a successor
    // that is another continuation's entry.
    let mut starts = BTreeSet::from([address]);
    let mut pending = vec![address];
    while let Some(start) = pending.pop() {
        let Some(&(block, first)) = by_instruction.get(&start) else {
            continue;
        };
        // The first piece boundary after this start: another continuation's
        // entry, or a start this traversal already found. A piece that ends
        // at one does not continue into the rest of the block.
        let boundary = block
            .instructions
            .iter()
            .skip(first + 1)
            .find(|instruction| {
                starts.contains(&instruction.address) || others.contains(&instruction.address)
            })
            .map(|instruction| instruction.address);
        if let Some(boundary) = boundary {
            if boundary == graph.entry && address != graph.entry {
                return Err("the continuation reaches the function's entry again".into());
            }
            // A start of this routine is already queued; another
            // continuation's entry is left an edge out.
            continue;
        }
        for &successor in &block.successors {
            if successor == graph.entry && address != graph.entry {
                return Err("the continuation reaches the function's entry again".into());
            }
            if others.contains(&successor) {
                continue;
            }
            if by_instruction.contains_key(&successor) && starts.insert(successor) {
                if starts.len() > graph.limits.max_blocks {
                    return Err("the continuation reaches more blocks than the graph limit".into());
                }
                pending.push(successor);
            }
        }
    }

    let mut blocks = Vec::with_capacity(starts.len());
    let mut instruction_count = 0usize;
    for &start in &starts {
        let (block, first) = by_instruction[&start];
        let rest = &block.instructions[first..];
        // Up to the next chosen start or another continuation's entry
        // inside this block, if any.
        let cut = rest
            .iter()
            .skip(1)
            .position(|instruction| {
                starts.contains(&instruction.address) || others.contains(&instruction.address)
            })
            .map(|position| position + 1);
        let (instructions, successors) = match cut {
            Some(end) => (rest[..end].to_vec(), vec![rest[end].address]),
            None => (rest.to_vec(), block.successors.clone()),
        };
        instruction_count += instructions.len();
        blocks.push(Block {
            start,
            instructions,
            successors,
        });
    }
    if instruction_count > graph.limits.max_instructions {
        return Err("the continuation reaches more instructions than the graph limit".into());
    }

    let mut call_targets: Vec<u64> = graph
        .call_targets
        .iter()
        .chain(&cleanup.evidence.call_targets)
        .copied()
        .collect();
    call_targets.sort_unstable();
    call_targets.dedup();
    Ok(FunctionGraph {
        schema_version: graph.schema_version,
        stage: graph.stage.clone(),
        format: graph.format.clone(),
        architecture: graph.architecture.clone(),
        arm_mode: None,
        entry: address,
        limits: graph.limits,
        status: graph.status,
        boundary_confidence: graph.boundary_confidence,
        instruction_count,
        blocks,
        exception_cleanup: None,
        call_targets,
        warnings: warnings.to_vec(),
    })
}

fn listed<T>(items: &[T], show: impl Fn(&T) -> String) -> String {
    let mut text = items
        .iter()
        .take(MAX_LISTED)
        .map(show)
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > MAX_LISTED {
        text.push_str(&format!(" and {} more", items.len() - MAX_LISTED));
    }
    text
}

/// The comment lines in front of a continuation's routine.
fn notes(cleanup: &ExceptionCleanup, address: u64) -> Vec<String> {
    let evidence = &cleanup.evidence;
    let Some(scope) = evidence.pe_scope_table.as_ref() else {
        return Vec::new();
    };
    let mut notes = vec![format!(
        "// exception continuation 0x{address:x}: code of this function that only an exception reaches, shown as a routine of its own"
    )];
    let catches: Vec<_> = scope
        .fh4
        .iter()
        .flat_map(|fh4| &fh4.catch_continuations)
        .filter(|catch| catch.continuation_address == address)
        .collect();
    for catch in catches.iter().take(MAX_LISTED) {
        let guarded = if catch.protected_ranges.is_empty() {
            "no guarded range is established".to_owned()
        } else {
            format!(
                "try region at {}",
                listed(&catch.protected_ranges, |range| format!(
                    "0x{:x}..0x{:x}",
                    range.start, range.end
                ))
            )
        };
        notes.push(format!(
            "// observed: FH4 handler record at 0x{:x} (file offset 0x{:x}, bytes {}) of FuncInfo 0x{:x} names catch funclet 0x{:x}, a function of its own, and this continuation; {guarded}",
            catch.record.address,
            catch.record.file_offset,
            catch.record.bytes,
            scope.fh4.as_ref().map_or(0, |fh4| fh4.function_info_address),
            catch.catch_function_address,
        ));
    }
    if catches.len() > MAX_LISTED {
        notes.push(format!(
            "// observed: {} more FH4 handler records name this continuation",
            catches.len() - MAX_LISTED
        ));
    }
    let rows: Vec<_> = evidence
        .call_sites
        .iter()
        .filter(|row| row.landing_pad == Some(address))
        .collect();
    if !rows.is_empty() {
        let what = match scope.kind.as_str() {
            "c_scope" => "C scope table",
            "fh3_catch" => "FH3 catch",
            _ => "handler data",
        };
        notes.push(format!(
            "// observed: {what} at 0x{:x} of the language handler 0x{:x} names this target for {}",
            scope.language_data_address,
            scope.language_handler_address,
            listed(&rows, |row| format!(
                "0x{:x}..0x{:x} (record at file offset 0x{:x}, bytes {})",
                row.protected_start, row.protected_end, row.file_offset, row.bytes
            ))
        ));
    }
    if !catches.is_empty() {
        notes.push(
            "// inferred: when the catch funclet returns, the runtime resumes this function here, in its own frame; assumed and not checked: the funclet returns an index into the record's continuation addresses, not another address".to_owned(),
        );
    }
    if !rows.is_empty() {
        notes.push(match scope.kind.as_str() {
            "c_scope" => "// inferred: when the record's filter selects the handler, the runtime unwinds to this function's frame and resumes here; rax then holds the exception code (documented behaviour of __C_specific_handler, not checked here)".to_owned(),
            _ => "// inferred: when the catch funclet of the record returns this address, the runtime resumes this function here, in its own frame".to_owned(),
        });
    }
    notes.push(
        "// inferred: the routine starts with nothing known. Its rsp is this function's stack pointer as the unwinder restores it, not the entry value the body above calls rsp; a register it reads before writing is what the unwinder or the handler left, shown by its name (as a parameter if the convention passes arguments in it); a frame slot it reads is shown as a load, or as a stack parameter stack_<offset> of the routine: this function's frame lies above that rsp".to_owned(),
    );
    notes
}

/// The name the pipeline gives the routine and the name the text shows.
pub(super) fn routine_names(address: u64) -> (String, String) {
    (
        format!("sub_{address:x}"),
        format!("exception_continuation_{address:x}"),
    )
}

pub(super) fn comment(text: String) -> SourceLine {
    SourceLine {
        text,
        source: None,
        call_sites: Vec::new(),
        stack_accesses: Vec::new(),
        tokens: Vec::new(),
    }
}

#[cfg(test)]
#[path = "pe_catch_tests.rs"]
mod tests;

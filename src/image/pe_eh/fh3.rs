//! Bounded x64 FH3 catch-continuation recovery. The parent has already
//! resolved the PE exception handler to the named __CxxFrameHandler3
//! import. The table layout is the one emitted by LLVM's
//! WinException::emitCXXFrameHandler3Table.

use std::ops::Range;

use super::{ScopeEvidence, ScopeTarget};

const FH3_MAGIC: u32 = 0x1993_0522;
const STD_CATCH_ALL: u32 = 0x40;
const CATCH_PREFIX: [u8; 13] = [
    0x48, 0x89, 0x54, 0x24, 0x10, // mov [rsp+16], rdx
    0x55, // push rbp
    0x48, 0x83, 0xec, 0x20, // sub rsp,32
    0x48, 0x8b, 0xea, // mov rbp,rdx
];
const CATCH_SUFFIX: [u8; 6] = [0x48, 0x83, 0xc4, 0x20, 0x5d, 0xc3];
const LEA_SIZE: usize = 7;
const CATCH_SIZE: usize = CATCH_PREFIX.len() + LEA_SIZE + CATCH_SUFFIX.len();
const CATCH_UNWIND_PREFIX: [u8; 8] = [
    0x19, 0x0a, 0x02, 0, // version 1, both handler flags, two codes
    0x0a, 0x32, // allocate 32 bytes at prologue offset 10
    0x06, 0x50, // push RBP at prologue offset 6
];

fn evidence<'a>(
    read: &impl Fn(u64, u64) -> Option<(u64, &'a [u8])>,
    base: u64,
    rva: u64,
    size: u64,
    why: &'static str,
) -> Result<(&'a [u8], ScopeEvidence), &'static str> {
    let (file_offset, bytes) = read(rva, size).ok_or(why)?;
    if bytes.len() as u64 != size {
        return Err(why);
    }
    Ok((
        bytes,
        ScopeEvidence {
            address: base.checked_add(rva).ok_or(why)?,
            file_offset,
            bytes: bytes.to_vec(),
        },
    ))
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("checked four-byte span"))
}

fn words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    std::array::from_fn(|index| word(&bytes[index * 4..(index + 1) * 4]))
}

/// Model one catch-all around an exact direct call, with no object or
/// cleanup, and a bounded funclet whose only return value is a code
/// address inside the parent. Other FH3 shapes stay explicitly partial.
/// `runtime_row` returns the mapped RVA, file offset and original bytes
/// of an exact record from the parent's validated exception directory.
pub(super) fn parse_scope<'a>(
    data_rva: u64,
    base: u64,
    owner: Range<u64>,
    read_xdata: impl Fn(u64, u64) -> Option<(u64, &'a [u8])>,
    read_code: impl Fn(u64, u64) -> Option<(u64, &'a [u8])>,
    runtime_row: impl Fn(u64) -> Option<(u64, u64, [u8; 12])>,
) -> Result<(Vec<ScopeTarget>, Vec<ScopeEvidence>), &'static str> {
    if data_rva % 4 != 0 {
        return Err("misaligned FH3 handler data");
    }
    let handler_rva = data_rva.checked_sub(4).ok_or("invalid FH3 handler field")?;
    let (handler_data, handler_data_evidence) = evidence(
        &read_xdata,
        base,
        handler_rva,
        8,
        "FH3 handler data is truncated",
    )?;
    let [handler, info_rva] = words(handler_data);
    let (info, info_evidence) = evidence(
        &read_xdata,
        base,
        info_rva.into(),
        40,
        "FH3 FuncInfo is truncated",
    )?;
    let [
        magic,
        states,
        unwind_rva,
        tries,
        try_rva,
        ips,
        ip_rva,
        unwind_help,
        types,
        flags,
    ] = words(info);
    if magic != FH3_MAGIC
        || (states, tries, ips, types) != (2, 1, 1, 0)
        || !matches!(flags, 1 | 5)
        || [info_rva, unwind_rva, try_rva, ip_rva]
            .iter()
            .any(|rva| *rva == 0 || rva % 4 != 0)
    {
        return Err("unsupported FH3 FuncInfo shape");
    }
    let (unwind, unwind_evidence) = evidence(
        &read_xdata,
        base,
        unwind_rva.into(),
        16,
        "FH3 unwind map is truncated",
    )?;
    if words::<4>(unwind) != [u32::MAX, 0, u32::MAX, 0] {
        return Err("unsupported FH3 cleanup action or unwind state");
    }
    let (t, try_evidence) = evidence(
        &read_xdata,
        base,
        try_rva.into(),
        20,
        "FH3 try map is truncated",
    )?;
    let [try_low, try_high, catch_high, catches, catches_rva] = words(t);
    if (try_low, try_high, catch_high, catches) != (0, 0, 1, 1)
        || catches_rva == 0
        || catches_rva % 4 != 0
    {
        return Err("unsupported FH3 try-state interval");
    }
    let (catch, handler_evidence) = evidence(
        &read_xdata,
        base,
        catches_rva.into(),
        20,
        "FH3 HandlerType is truncated",
    )?;
    let [attributes, type_rva, object, catch_rva, parent_frame] = words(catch);
    if (attributes, type_rva, object) != (STD_CATCH_ALL, 0, 0)
        || !(8..=0x78).contains(&parent_frame)
        || parent_frame % 8 != 0
        || unwind_help % 8 != 0
        || unwind_help
            .checked_add(8)
            .is_none_or(|end| end > parent_frame)
    {
        return Err("unsupported FH3 catch type or parent frame");
    }
    let (parent_prolog, parent_prolog_evidence) = evidence(
        &read_code,
        base,
        owner.start,
        4,
        "FH3 parent prologue is truncated",
    )?;
    if parent_prolog != [0x48, 0x83, 0xec, parent_frame as u8] {
        return Err("FH3 parent stack allocation does not match HandlerType");
    }

    let (ip, ip_evidence) = evidence(
        &read_xdata,
        base,
        ip_rva.into(),
        8,
        "FH3 IP-to-state map is truncated",
    )?;
    let [protected, state] = words(ip);
    let protected = u64::from(protected);
    let after_call = protected
        .checked_add(5)
        .ok_or("invalid FH3 protected call")?;
    let after_skip = protected
        .checked_add(7)
        .ok_or("invalid FH3 normal continuation")?;
    if state != try_low || protected < owner.start.saturating_add(4) || after_skip >= owner.end {
        return Err("FH3 protected call lies outside its owner");
    }
    let (call, call_evidence) = evidence(
        &read_code,
        base,
        protected,
        7,
        "FH3 protected call or skip is truncated",
    )?;
    if call[0] != 0xe8 || call[5] != 0xeb || call[6] as i8 <= 0 {
        return Err("unsupported FH3 protected call and normal skip");
    }
    after_call
        .checked_add_signed(i64::from(word(&call[1..5]) as i32))
        .filter(|&rva| read_code(rva, 1).is_some())
        .ok_or("FH3 protected direct call does not target mapped code")?;
    let join = after_skip
        .checked_add_signed(i64::from(call[6] as i8))
        .filter(|&join| join < owner.end && read_code(join, 1).is_some())
        .ok_or("FH3 normal skip does not rejoin the owner")?;
    let catch_rva = u64::from(catch_rva);
    let (runtime_rva, runtime_offset, runtime) =
        runtime_row(catch_rva).ok_or("FH3 catch has no exact runtime row")?;
    let [catch_start, catch_end, catch_unwind] = words(&runtime);
    let end = u64::from(catch_end);
    let body_size = end
        .checked_sub(catch_rva)
        .ok_or("invalid FH3 catch runtime interval")?;
    if u64::from(catch_start) != catch_rva
        || (catch_rva < owner.end && owner.start < end)
        || !matches!(usize::try_from(body_size).ok(), Some(n) if n == CATCH_SIZE || n == CATCH_SIZE + 1)
    {
        return Err("unsupported FH3 catch runtime interval");
    }
    let (catch_unwind_data, catch_unwind_evidence) = evidence(
        &read_xdata,
        base,
        catch_unwind.into(),
        16,
        "FH3 catch unwind info is truncated",
    )?;
    if catch_unwind_data[..8] != CATCH_UNWIND_PREFIX
        || words::<2>(&catch_unwind_data[8..]) != [handler, info_rva]
    {
        return Err("unsupported FH3 catch unwind info");
    }
    let (body, body_evidence) = evidence(
        &read_code,
        base,
        catch_rva,
        body_size,
        "FH3 catch code is truncated",
    )?;
    let lea_offset = CATCH_PREFIX.len();
    let suffix_offset = lea_offset + LEA_SIZE;
    if !body.starts_with(&CATCH_PREFIX)
        || body[lea_offset..lea_offset + 3] != [0x48, 0x8d, 0x05]
        || body[suffix_offset..CATCH_SIZE] != CATCH_SUFFIX
        || !matches!(&body[CATCH_SIZE..], [] | [0xcc])
    {
        return Err("unsupported FH3 catch continuation funclet");
    }
    let lea = &body[lea_offset..suffix_offset];
    let continuation = catch_rva
        .checked_add(suffix_offset as u64)
        .and_then(|next| next.checked_add_signed(i64::from(word(&lea[3..]) as i32)))
        .filter(|&rva| rva == after_skip && rva < join && read_code(rva, 1).is_some())
        .ok_or("FH3 catch continuation does not match the owner's exceptional entry")?;
    let va = |rva| base.checked_add(rva).ok_or("FH3 address overflow");
    let target = ScopeTarget {
        protected_start: va(protected)?,
        protected_end: va(after_call)?,
        target: va(continuation)?,
        file_offset: body_evidence
            .file_offset
            .checked_add(lea_offset as u64)
            .ok_or("FH3 catch evidence offset overflow")?,
        bytes: lea.to_vec(),
    };
    let runtime_evidence = ScopeEvidence {
        address: va(runtime_rva)?,
        file_offset: runtime_offset,
        bytes: runtime.to_vec(),
    };
    Ok((
        vec![target],
        vec![
            handler_data_evidence,
            info_evidence,
            unwind_evidence,
            try_evidence,
            handler_evidence,
            ip_evidence,
            parent_prolog_evidence,
            call_evidence,
            runtime_evidence,
            catch_unwind_evidence,
            body_evidence,
        ],
    ))
}

/// The callbacks an FH3 FuncInfo names, without the narrow shape above.
#[derive(Debug)]
pub(crate) struct Fh3Data {
    /// Non-null unwind map actions: cleanup funclets the runtime calls.
    pub unwind_actions: Vec<u64>,
    /// `HandlerType.dispOfHandler` of every catch: catch funclets. Each
    /// returns the address its parent continues at, which is not decoded.
    pub catch_functions: Vec<u64>,
    /// The narrow shape of [`parse_scope`] matched: the owner's scope
    /// targets are this FuncInfo's catch continuations.
    pub continuations_decoded: bool,
    /// The handler data, the FuncInfo, and the unwind map, try map and
    /// HandlerType arrays the callbacks were read from, in that order.
    pub witnesses: Vec<ScopeEvidence>,
}

const MAX_STATES: u32 = 1024;
const MAX_TRIES: u32 = 32;
const MAX_CATCHES: u32 = 32;
const MAX_CALLBACKS: usize = 120;
const WITNESS_CHUNK: u64 = 256;

/// The original bytes of a table as witnesses of at most 256 bytes each.
fn table_evidence<'a>(
    read: &impl Fn(u64, u64) -> Option<(u64, &'a [u8])>,
    base: u64,
    rva: u64,
    size: u64,
    why: &'static str,
    out: &mut Vec<ScopeEvidence>,
) -> Result<(), &'static str> {
    let mut at = 0;
    while at < size {
        let length = (size - at).min(WITNESS_CHUNK);
        out.push(evidence(read, base, rva + at, length, why)?.1);
        at += length;
    }
    Ok(())
}

/// Read the documented x64 FuncInfo (`magicNumber`, `maxState`,
/// `dispUnwindMap`, `nTryBlocks`, `dispTryBlockMap`, ...) behind the RVA at
/// `data_rva`, its `UnwindMapEntry` rows and, per `TryBlockMapEntry`, its
/// `HandlerType` rows. Every callback must be mapped original code.
pub(super) fn parse_general<'a>(
    data_rva: u64,
    base: u64,
    read_data: impl Fn(u64, u64) -> Option<(u64, &'a [u8])>,
    is_code: impl Fn(u64) -> bool,
) -> Result<Fh3Data, &'static str> {
    if data_rva % 4 != 0 {
        return Err("misaligned FH3 handler data");
    }
    let (pointer, pointer_evidence) = evidence(
        &read_data,
        base,
        data_rva,
        4,
        "FH3 handler data is truncated",
    )?;
    let info_rva = u64::from(word(pointer));
    if info_rva == 0 || info_rva % 4 != 0 {
        return Err("invalid FH3 FuncInfo address");
    }
    let (info, info_evidence) =
        evidence(&read_data, base, info_rva, 28, "FH3 FuncInfo is truncated")?;
    let [magic, states, unwind_rva, tries, try_rva, _, _] = words(info);
    if !(0x1993_0520..=FH3_MAGIC).contains(&magic) {
        return Err("FH3 FuncInfo has an unknown magic number");
    }
    if states > MAX_STATES || tries > MAX_TRIES {
        return Err("FH3 FuncInfo exceeds its row limits");
    }
    let mut out = Fh3Data {
        unwind_actions: Vec::new(),
        catch_functions: Vec::new(),
        continuations_decoded: false,
        witnesses: vec![pointer_evidence, info_evidence],
    };
    let callback = |rva: u32| {
        let rva = u64::from(rva);
        is_code(rva)
            .then(|| base.checked_add(rva))
            .flatten()
            .ok_or("FH3 callback has no original code mapping")
    };
    if states != 0 {
        if unwind_rva == 0 || unwind_rva % 4 != 0 {
            return Err("invalid FH3 unwind map address");
        }
        table_evidence(
            &read_data,
            base,
            unwind_rva.into(),
            8 * u64::from(states),
            "FH3 unwind map is truncated",
            &mut out.witnesses,
        )?;
        for index in 0..u64::from(states) {
            let (row, _) = evidence(
                &read_data,
                base,
                u64::from(unwind_rva) + 8 * index,
                8,
                "FH3 unwind map is truncated",
            )?;
            let [to_state, action] = words(row);
            if to_state != u32::MAX && to_state >= states {
                return Err("invalid FH3 unwind state");
            }
            if action == 0 {
                continue;
            }
            if out.unwind_actions.len() == MAX_CALLBACKS {
                return Err("FH3 FuncInfo exceeds its callback limit");
            }
            out.unwind_actions.push(callback(action)?);
        }
    }
    if tries == 0 {
        return Ok(out);
    }
    if try_rva == 0 || try_rva % 4 != 0 {
        return Err("invalid FH3 try map address");
    }
    table_evidence(
        &read_data,
        base,
        try_rva.into(),
        20 * u64::from(tries),
        "FH3 try map is truncated",
        &mut out.witnesses,
    )?;
    for index in 0..u64::from(tries) {
        let (row, _) = evidence(
            &read_data,
            base,
            u64::from(try_rva) + 20 * index,
            20,
            "FH3 try map is truncated",
        )?;
        let [low, high, catch_high, catches, catches_rva] = words(row);
        if low > high
            || high > catch_high
            || catch_high >= states
            || catches == 0
            || catches > MAX_CATCHES
            || catches_rva == 0
            || catches_rva % 4 != 0
        {
            return Err("invalid FH3 try-state interval");
        }
        table_evidence(
            &read_data,
            base,
            catches_rva.into(),
            20 * u64::from(catches),
            "FH3 HandlerType is truncated",
            &mut out.witnesses,
        )?;
        for catch in 0..u64::from(catches) {
            let (handler, _) = evidence(
                &read_data,
                base,
                u64::from(catches_rva) + 20 * catch,
                20,
                "FH3 HandlerType is truncated",
            )?;
            if out.unwind_actions.len() + out.catch_functions.len() == MAX_CALLBACKS {
                return Err("FH3 FuncInfo exceeds its callback limit");
            }
            out.catch_functions.push(callback(words::<5>(handler)[3])?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x0001_4000_0000;
    const CATCH: usize = 0x400;
    const PROTECTED: usize = 0x314;
    const CONTINUATION: usize = PROTECTED + 7;

    fn fixture() -> Vec<u8> {
        let mut data = vec![0; 0x450];
        let mut at = |offset: usize, values: &[u32]| {
            for (i, value) in values.iter().enumerate() {
                data[offset + 4 * i..offset + 4 * i + 4].copy_from_slice(&value.to_le_bytes());
            }
        };
        at(0x100, &[0x900, 0x180]);
        at(
            0x180,
            &[FH3_MAGIC, 2, 0x1c0, 1, 0x1d0, 1, 0x1f8, 0x20, 0, 5],
        );
        at(0x1c0, &[u32::MAX, 0, u32::MAX, 0]);
        at(0x1d0, &[0, 0, 1, 1, 0x1e4]);
        at(0x1e4, &[STD_CATCH_ALL, 0, 0, CATCH as u32, 0x38]);
        at(0x1f8, &[PROTECTED as u32, 0]);
        at(0x228, &[0x900, 0x180]);
        at(
            0x250,
            &[CATCH as u32, (CATCH + CATCH_SIZE + 1) as u32, 0x220],
        );
        data[0x220..0x228].copy_from_slice(&CATCH_UNWIND_PREFIX);
        data[0x300..0x304].copy_from_slice(&[0x48, 0x83, 0xec, 0x38]);
        data[PROTECTED..PROTECTED + 7].copy_from_slice(&[0xe8, 0x77, 0, 0, 0, 0xeb, 2]);
        data[CATCH..CATCH + CATCH_PREFIX.len()].copy_from_slice(&CATCH_PREFIX);
        let lea = CATCH + CATCH_PREFIX.len();
        data[lea..lea + 3].copy_from_slice(&[0x48, 0x8d, 0x05]);
        data[lea + 3..lea + LEA_SIZE]
            .copy_from_slice(&(CONTINUATION as i32 - (lea + LEA_SIZE) as i32).to_le_bytes());
        data[lea + LEA_SIZE..CATCH + CATCH_SIZE].copy_from_slice(&CATCH_SUFFIX);
        data[CATCH + CATCH_SIZE] = 0xcc;
        data
    }

    fn parse(data: &[u8]) -> Result<(Vec<ScopeTarget>, Vec<ScopeEvidence>), &'static str> {
        let read = |rva: u64, len: u64| {
            Some((
                rva + 0x1000,
                data.get(rva as usize..rva as usize + len as usize)?,
            ))
        };
        let read_xdata = |rva: u64, len: u64| {
            if rva < 0x25c && rva.saturating_add(len) > 0x250 {
                return None;
            }
            read(rva, len)
        };
        assert!(read_xdata(0x250, 12).is_none());
        parse_scope(0x104, BASE, 0x300..0x338, read_xdata, read, |rva| {
            (rva == CATCH as u64).then(|| (0x250, 0x1250, data[0x250..0x25c].try_into().unwrap()))
        })
    }

    #[test]
    fn derives_protected_call_and_byte_backed_catch_continuation() {
        let data = fixture();
        let (targets, evidence) = parse(&data).unwrap();
        let [target] = targets.as_slice() else {
            panic!("expected one verified catch continuation");
        };
        assert_eq!(target.protected_start, BASE + PROTECTED as u64);
        assert_eq!(target.protected_end, BASE + PROTECTED as u64 + 5);
        assert_eq!(target.target, BASE + CONTINUATION as u64);
        assert_eq!(
            target.file_offset,
            (CATCH + CATCH_PREFIX.len()) as u64 + 0x1000
        );
        assert_eq!(
            target.bytes,
            data[CATCH + CATCH_PREFIX.len()..CATCH + CATCH_PREFIX.len() + LEA_SIZE]
        );
        assert!(
            evidence
                .iter()
                .any(|row| row.address == BASE + 0x250 && row.file_offset == 0x1250)
        );
        assert!(evidence.iter().all(|row| {
            let offset = (row.file_offset - 0x1000) as usize;
            row.address == BASE + offset as u64
                && data[offset..offset + row.bytes.len()] == row.bytes
        }));
    }

    #[test]
    fn rejects_changed_types_cleanup_state_and_continuation_behavior() {
        for offset in [
            0x180,
            0x1c4,
            0x1d4,
            0x1e8,
            0x1fc,
            0x228,
            0x258,
            PROTECTED + 6,
            CATCH + 16,
            CATCH + 25,
        ] {
            let mut data = fixture();
            data[offset] ^= 0x80;
            assert!(
                parse(&data).is_err(),
                "invalid byte at {offset:#x} was accepted"
            );
        }
    }

    #[test]
    fn a_synthetic_funcinfo_maps_cleanup_and_catch_callbacks() {
        const POINTER: u64 = 0x100;
        const INFO: u64 = 0x160;
        const UNWIND: u64 = 0x1a0;
        const TRIES: u64 = 0x210;
        const HANDLERS: u64 = 0x260;
        const CLEANUP: [u32; 2] = [0x1100, 0x1200];
        const CATCH: u32 = 0x1500;
        let mut data = vec![0; 0x300];
        for (rva, words) in [
            (POINTER, &[INFO as u32][..]),
            (INFO, &[FH3_MAGIC, 4, UNWIND as u32, 1, TRIES as u32, 0, 0]),
            (UNWIND, &[u32::MAX, 0, 0, 0, 1, CLEANUP[0], 2, CLEANUP[1]]),
            (TRIES, &[0, 2, 3, 1, HANDLERS as u32]),
            (HANDLERS, &[0, 0, 0, CATCH, 0]),
        ] {
            let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            data[rva as usize..][..bytes.len()].copy_from_slice(&bytes);
        }
        let read = |rva: u64, size: u64| {
            Some((0x480 + rva, data.get(rva as usize..(rva + size) as usize)?))
        };
        let is_code = |rva: u64| CLEANUP.map(u64::from).contains(&rva) || rva == u64::from(CATCH);
        let parsed = parse_general(POINTER, BASE, read, is_code).unwrap();
        assert!(!parsed.continuations_decoded);
        assert_eq!(
            parsed.unwind_actions,
            CLEANUP.map(|rva| BASE + u64::from(rva))
        );
        assert_eq!(parsed.catch_functions, [BASE + u64::from(CATCH)]);
        assert_eq!(parsed.witnesses.len(), 5);
        for (witness, (rva, size)) in parsed.witnesses.iter().zip([
            (POINTER, 4),
            (INFO, 28),
            (UNWIND, 32),
            (TRIES, 20),
            (HANDLERS, 20),
        ]) {
            let (offset, bytes) = read(rva, size).unwrap();
            assert_eq!(witness.address, BASE + rva);
            assert_eq!(witness.file_offset, offset);
            assert_eq!(witness.bytes, bytes);
        }
        assert_eq!(
            parse_general(POINTER, BASE, read, |rva| CLEANUP
                .map(u64::from)
                .contains(&rva))
            .unwrap_err(),
            "FH3 callback has no original code mapping"
        );
        let short = |rva: u64, size: u64| {
            if rva == UNWIND && size > 24 {
                return None;
            }
            read(rva, size)
        };
        assert_eq!(
            parse_general(POINTER, BASE, short, is_code).unwrap_err(),
            "FH3 unwind map is truncated"
        );
    }

    /// Hostile tables: every word of a valid FuncInfo, unwind map, try map
    /// and HandlerType array replaced by values that point outside the
    /// image, at the table itself or at a neighbour, or that overflow a
    /// count. The reader must refuse or return a bounded result.
    #[test]
    fn hostile_tables_are_refused_or_bounded() {
        const POINTER: u64 = 0x100;
        const INFO: u64 = 0x160;
        const UNWIND: u64 = 0x1a0;
        const TRIES: u64 = 0x210;
        const HANDLERS: u64 = 0x260;
        let mut valid = vec![0; 0x300];
        for (rva, words) in [
            (POINTER, &[INFO as u32][..]),
            (INFO, &[FH3_MAGIC, 4, UNWIND as u32, 1, TRIES as u32, 0, 0]),
            // States 2 and 3 name each other: a cycle nothing follows.
            (UNWIND, &[u32::MAX, 0, 0, 0, 3, 0x1100, 2, 0x1200]),
            (TRIES, &[0, 2, 3, 1, HANDLERS as u32]),
            (HANDLERS, &[0, 0, 0, 0x1500, 0]),
        ] {
            let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            valid[rva as usize..][..bytes.len()].copy_from_slice(&bytes);
        }
        let run = |data: &[u8], everything_is_code: bool| {
            let read = |rva: u64, size: u64| {
                let end = rva.checked_add(size)?;
                Some((0x480 + rva, data.get(rva as usize..end as usize)?))
            };
            let is_code = |rva: u64| everything_is_code || (0x1000..0x2000).contains(&rva);
            let parsed = parse_general(POINTER, BASE, read, is_code);
            if let Ok(parsed) = &parsed {
                assert!(
                    parsed.unwind_actions.len() + parsed.catch_functions.len() <= MAX_CALLBACKS
                );
                // The pointer, the FuncInfo and at most 256-byte pieces of
                // an unwind map of 1024 rows, a try map of 32 rows and 32
                // HandlerType arrays of 32 rows.
                assert!(parsed.witnesses.len() <= 2 + 32 + 3 + 32 * 3);
                assert!(
                    parsed
                        .witnesses
                        .iter()
                        .all(|piece| piece.bytes.len() <= WITNESS_CHUNK as usize)
                );
                assert!(
                    parsed
                        .unwind_actions
                        .iter()
                        .chain(&parsed.catch_functions)
                        .all(|address| everything_is_code
                            || (BASE + 0x1000..BASE + 0x2000).contains(address))
                );
            }
            parsed
        };
        let accepted = run(&valid, false).unwrap();
        assert_eq!(accepted.unwind_actions, [BASE + 0x1100, BASE + 0x1200]);
        assert_eq!(accepted.catch_functions, [BASE + 0x1500]);

        let hostile = [
            0,
            1,
            2,
            4,
            33,
            1025,
            POINTER as u32,
            INFO as u32,
            UNWIND as u32,
            TRIES as u32,
            HANDLERS as u32,
            0x2fc,
            0x300,
            0x1100,
            0x7fff_fffc,
            0x8000_0000,
            0xffff_fff0,
            0xffff_fffc,
            u32::MAX,
        ];
        let mut refused = 0;
        for offset in (POINTER as usize..0x280).step_by(4) {
            for value in hostile {
                for everything_is_code in [false, true] {
                    let mut data = valid.clone();
                    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                    refused += usize::from(run(&data, everything_is_code).is_err());
                }
            }
        }
        assert!(refused > 0);

        // Counts at and past their limits, with tables that run off the
        // mapped bytes.
        let field = |data: &mut [u8], rva: u64, index: usize, value: u32| {
            let at = rva as usize + 4 * index;
            data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        for (states, expected) in [
            (MAX_STATES + 1, "FH3 FuncInfo exceeds its row limits"),
            (u32::MAX, "FH3 FuncInfo exceeds its row limits"),
            (MAX_STATES, "FH3 unwind map is truncated"),
        ] {
            let mut data = valid.clone();
            field(&mut data, INFO, 1, states);
            assert_eq!(run(&data, true).unwrap_err(), expected);
        }
        for (tries, expected) in [
            (MAX_TRIES + 1, "FH3 FuncInfo exceeds its row limits"),
            (u32::MAX, "FH3 FuncInfo exceeds its row limits"),
            (MAX_TRIES, "FH3 try map is truncated"),
        ] {
            let mut data = valid.clone();
            field(&mut data, INFO, 3, tries);
            assert_eq!(run(&data, true).unwrap_err(), expected);
        }
        for catches in [0, MAX_CATCHES + 1, u32::MAX] {
            let mut data = valid.clone();
            field(&mut data, TRIES, 3, catches);
            assert_eq!(
                run(&data, true).unwrap_err(),
                "invalid FH3 try-state interval"
            );
        }
        // An unwind map at the top of the address space: the row addresses
        // do not wrap round to mapped bytes.
        let mut data = valid.clone();
        field(&mut data, INFO, 2, 0xffff_fffc);
        assert_eq!(run(&data, true).unwrap_err(), "FH3 unwind map is truncated");
        // A try map that is its own HandlerType array, and one that is the
        // FuncInfo: read as rows, refused or bounded.
        for target in [TRIES, INFO, POINTER] {
            let mut data = valid.clone();
            field(&mut data, TRIES, 4, target as u32);
            let _ = run(&data, true);
            let mut data = valid.clone();
            field(&mut data, INFO, 4, target as u32);
            let _ = run(&data, true);
        }
        // A row limit's worth of callbacks is the most one FuncInfo gives.
        let mut big = vec![0; 0x4000];
        let words = |data: &mut [u8], rva: usize, words: &[u32]| {
            for (index, word) in words.iter().enumerate() {
                data[rva + 4 * index..rva + 4 * index + 4].copy_from_slice(&word.to_le_bytes());
            }
        };
        words(&mut big, POINTER as usize, &[INFO as u32]);
        words(
            &mut big,
            INFO as usize,
            &[FH3_MAGIC, 200, 0x400, 0, 0, 0, 0],
        );
        for state in 0..200 {
            words(&mut big, 0x400 + 8 * state, &[u32::MAX, 0x1100]);
        }
        assert_eq!(
            run(&big, false).unwrap_err(),
            "FH3 FuncInfo exceeds its callback limit"
        );
    }
}

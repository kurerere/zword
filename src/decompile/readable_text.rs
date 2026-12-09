//! The readable-text layer (semantic profiles with
//! `PassSet::READABLE_TEXT`, the twin at id offset 0x1000000 over library
//! types; docs/pseudocode-semantics.md "Readable text").
//!
//! Each rewrite here prints the same values and the same operations as the
//! profile below it, in shorter C. Nothing changes a value, a call or a
//! status; what is inferred is labelled in the reply's `library_types`
//! metadata, and what the text cannot show exactly keeps its old form.
//!
//! - **Parameters** (`library_types`): an entry value that a phi joins to a
//!   typed group takes the group's type when the text can show it with that
//!   type (the same rules as any member: width, pointer arithmetic, field
//!   accesses). Two groups that disagree on it leave it untyped and are
//!   reported as a conflict, as today.
//! - **Return type** (`library_types`): when every return shows a value, no
//!   return leaves the function another way, and every returned value that
//!   is not a constant is of one printed type (a typed group, or the result
//!   of a tail call whose prototype gives one), the definition is printed
//!   with that type instead of `uint64_t`. A pointer type admits only the
//!   constant 0 and constants printed as strings or data names.
//! - **Byte pointers** (`library_types`): a pointer to a one-byte integer
//!   (`char *`, `unsigned char *`) may take part in an addition of an
//!   integer or the subtraction of one: C scales that arithmetic by one,
//!   which is the text's byte arithmetic.
//! - **Stack buffers** (`library_types`): a frame address passed to a
//!   function of [`BUFFER_CALLS`] as a buffer whose size argument is a
//!   constant is a `uint8_t buf_<offset>[size]` array, declared after the
//!   header with the frame address it stands for. Every frame address
//!   inside it prints as `buf_<offset>` or `(buf_<offset> + k)` when each
//!   is read only as the address of loads and stores that fit inside it or
//!   as an argument; otherwise the buffer is not declared.
//! - **Implicit conversions** (`emit_text`): the zero extension of an
//!   unsigned value assigned to a variable of the wider unsigned type,
//!   stored at that width or returned as the whole return register is
//!   printed without its cast (C converts it the same way); a string or
//!   data name given to a pointer-typed variable or returned as a pointer
//!   loses its `(uint64_t)` cast.
//! - **Idioms** (`emit_text`): `(zext(x) ^ 2^(M-1)) - 2^(M-1)` and
//!   `asr(x << (N-M), N-M)` are the sign extension of the low M bits of x,
//!   printed `(uintN_t)(intM_t)x`; an insertion into the constant 0 is the
//!   inserted field alone.

use std::rc::Rc;

use super::hir::{Function, Op, ValueId};
use super::library_types::{LibType, ProtoSource, TypeConflict};
use crate::ir::BinaryOp;

/// Functions that take a buffer and its size: the name, the buffer's
/// parameter, the size's parameter, and the bytes of one counted element.
/// The documented contract is that the buffer holds that many elements.
pub const BUFFER_CALLS: &[(&str, usize, usize, u64)] = &[
    ("ReadFile", 1, 2, 1),
    ("WriteFile", 1, 2, 1),
    ("memset", 0, 2, 1),
    ("memcpy", 0, 2, 1),
    ("memmove", 0, 2, 1),
    ("bzero", 0, 1, 1),
    ("explicit_bzero", 0, 1, 1),
    ("read", 1, 2, 1),
    ("write", 1, 2, 1),
    ("pread", 1, 2, 1),
    ("pread64", 1, 2, 1),
    ("recv", 1, 2, 1),
    ("send", 1, 2, 1),
    ("fgets", 0, 1, 1),
    ("getcwd", 0, 1, 1),
    ("readlink", 1, 2, 1),
    ("gethostname", 0, 1, 1),
    ("snprintf", 0, 1, 1),
    ("vsnprintf", 0, 1, 1),
    ("strncpy", 0, 2, 1),
    ("GetModuleFileNameA", 1, 2, 1),
    ("GetModuleFileNameW", 1, 2, 2),
    ("GetSystemDirectoryW", 0, 1, 2),
    ("GetWindowsDirectoryW", 0, 1, 2),
    ("GetWindowTextW", 1, 2, 2),
    ("LoadStringW", 2, 3, 2),
];

/// Largest buffer declared, in bytes.
pub const MAX_BUFFER_BYTES: u64 = 0x10000;
/// Buffers declared per function.
pub const MAX_BUFFERS: usize = 16;

/// The row of [`BUFFER_CALLS`] for a callee's name.
pub fn buffer_call(name: &str) -> Option<(usize, usize, u64)> {
    BUFFER_CALLS
        .iter()
        .find(|(known, ..)| *known == name)
        .map(|&(_, buffer, size, unit)| (buffer, size, unit))
}

/// The return type the layer gives the function.
#[derive(Debug, Clone)]
pub struct ReturnTyping {
    pub ty: Rc<LibType>,
    /// The typed groups whose values are returned; each must print typed.
    pub groups: Vec<usize>,
    pub source: ProtoSource,
    pub via: Vec<String>,
    pub role: String,
}

/// A frame array: `size` bytes from `offset` (below the entry stack
/// pointer).
#[derive(Debug, Clone)]
pub struct StackBuffer {
    pub offset: i64,
    pub size: u64,
    /// The callee and the argument that gave it.
    pub via: String,
    pub role: String,
    /// Every frame address inside it, with its offset in it.
    pub values: Vec<(ValueId, i64)>,
}

impl StackBuffer {
    /// `buf_<offset>`, the offset below the entry stack pointer in hex.
    pub fn name(&self) -> String {
        format!("buf_{:x}", self.offset.unsigned_abs())
    }
}

/// What the layer adds to one function's typing.
#[derive(Debug, Clone, Default)]
pub struct Readable {
    /// Entry values joined to a typed group.
    pub joined: Vec<ValueId>,
    pub returns: Option<ReturnTyping>,
    /// Returned values two declarations type differently.
    pub return_conflict: Option<TypeConflict>,
    pub buffers: Vec<StackBuffer>,
    /// The use-types layer: frame addresses given to a prototype's
    /// structure pointer parameter, by entry offset, with the bytes of
    /// the structure (`library_types::stack_aggregates`).
    pub aggregates: Vec<(i64, u64)>,
}

/// The value whose low `from` bits an exact sign-extension idiom of `id`
/// extends, and `from`: `(zext(x) ^ 2^(from-1)) - 2^(from-1)` (or `+` the
/// negated constant) with `zext` an unsigned extension of an M-bit `x`, and
/// `asr(x << k, k)` with `from = N - k`. Only 8, 16 and 32 bits are taken,
/// at a result width of 32 or 64 bits. The value returned is the one to
/// print under `(intM_t)`: `zext(x)` itself when the text names it (its
/// low bits are `x`), else `x`; and `x` for the shift form.
pub fn sign_extension(
    function: &Function,
    id: ValueId,
    named: impl Fn(ValueId) -> bool,
) -> Option<(ValueId, u16)> {
    let value = function.value(id);
    let bits = value.bits;
    if !matches!(bits, 32 | 64) {
        return None;
    }
    let mask = if bits == 64 {
        u128::from(u64::MAX)
    } else {
        u128::from(u32::MAX)
    };
    let constant = |id: ValueId| match function.value(id).op {
        Op::Const(constant) => Some(constant.get() & mask),
        _ => None,
    };
    match value.op {
        Op::Bin(op @ (BinaryOp::Subtract | BinaryOp::Add), left, right) => {
            let subtracted = constant(right)?;
            let Op::Bin(BinaryOp::Xor, a, b) = function.value(left).op else {
                return None;
            };
            if named(left) {
                return None;
            }
            let (extended, flipped) = match (constant(a), constant(b)) {
                (None, Some(flipped)) => (a, flipped),
                (Some(flipped), None) => (b, flipped),
                _ => return None,
            };
            let Op::Ext { signed: false, v } = function.value(extended).op else {
                return None;
            };
            let from = function.value(v).bits;
            if !matches!(from, 8 | 16 | 32) || from >= bits {
                return None;
            }
            let half = 1u128 << (from - 1);
            let negated = (mask - half + 1) & mask;
            let exact = flipped == half
                && match op {
                    BinaryOp::Subtract => subtracted == half,
                    _ => subtracted == negated,
                };
            if !exact {
                return None;
            }
            Some((if named(extended) { extended } else { v }, from))
        }
        Op::Bin(
            right_op @ (BinaryOp::ShiftArithmeticRight | BinaryOp::X86ShiftArithmeticRight),
            shifted,
            count,
        ) => {
            // An x86 shift masks its count to the width first.
            let effective = |op: BinaryOp, count: u128| match op {
                BinaryOp::X86ShiftArithmeticRight | BinaryOp::X86ShiftLeft => {
                    Some(count & u128::from(bits - 1))
                }
                _ => (count < u128::from(bits)).then_some(count),
            };
            let count = effective(right_op, constant(count)?)?;
            let Op::Bin(left_op @ (BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft), x, inner) =
                function.value(shifted).op
            else {
                return None;
            };
            if named(shifted)
                || effective(left_op, constant(inner)?)? != count
                || function.value(x).bits != bits
            {
                return None;
            }
            let from = bits.checked_sub(u16::try_from(count).ok()?)?;
            matches!(from, 8 | 16 | 32).then_some((x, from))
        }
        _ => None,
    }
}

//! The Microsoft x64 stack probe as a call with a known contract (the
//! use-types layer).
//!
//! MSVC allocates a frame of a page or more as `mov eax, N; call __chkstk;
//! sub rsp, rax`. Under the convention alone the call replaces RAX, so the
//! stack pointer after the subtraction is the entry stack pointer less an
//! unknown, and every access to the frame is an access to memory through
//! that unknown address.
//!
//! The probe is not a function of the convention. Its contract
//! (`chkstk.asm` of the C runtime, and the "x64 prolog and epilog"
//! documentation) is: the size arrives in RAX; every page between the
//! stack pointer and the stack pointer less the size is touched, so the
//! guard page moves; and every register, RAX and the stack pointer
//! included, is returned as it was. R10 and R11 are saved and restored by
//! the probe itself. A callee is taken for the probe only when
//! `CalleeSource::msvc_x64_helper` says its code is that routine
//! (`crate::libid::is_msvc_x64_stack_probe`, the whole body).
//!
//! With that, the call keeps the integer registers the convention would
//! leave unknown. `sub rsp, rax` then subtracts what the function put in
//! RAX: a constant in an ordinary prologue, which makes the frame a fixed
//! frame like any other, or a computed size (`_alloca`, a variable-length
//! array), which stays an allocation of a size that is not constant.
//!
//! The vector registers are also returned unchanged, but the text does not
//! rest on that: they stay as the convention leaves them.

use crate::ir::{CallConvention, FunctionIr};

use super::calls::{CalleeSource, MsvcX64Helper};

/// The integer registers the Microsoft x64 convention does not preserve,
/// all of which the probe hands back.
const KEPT: [&str; 7] = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"];

/// Give every direct call of `ir` to a recognised stack probe the probe's
/// contract. Returns how many calls changed.
pub(super) fn keep_registers(ir: &mut FunctionIr, callees: &dyn CalleeSource) -> u32 {
    crate::callee_effects::keep_registers_across(
        ir,
        CallConvention::MicrosoftX64,
        &KEPT,
        |address| callees.msvc_x64_helper(address) == Some(MsvcX64Helper::StackProbe),
    )
}

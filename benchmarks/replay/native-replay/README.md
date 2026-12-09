# Native behaviour replay on the real corpus

Gate metric 5 for zword and Borer: does a tool's decompiled text of a function behave like the function's own machine code? Both tools are measured the same way, on the eight real binaries of `../borer-compare/corpus.json`, against the original code as the oracle.

Run it through the gate (`run_gate.sh m5_replay summarize`, after `manifest m1_sweep inventory`) or alone with the gate's environment:

```sh
python3 benchmarks/replay/native-replay/replay.py --sample 100    # REPLAY_SAMPLE, BENCH_ONLY, BENCH_CPU, BENCH_SEED as for the gate
```

Results: `$BENCH_OUT/raw/m5-native/<binary>.json` (every sampled function, every tool, every input's outcome) and `summary.json`.

Through the gate, `m5_replay.py` samples 100 functions per binary (`REPLAY_SAMPLE`) and runs the replay twice: under `BENCH_SEED` into `raw/m5-native/` (the rows of the gate summary) and under every seed of `M5_EXTRA_SEEDS` (default `BENCH_SEED + 1`) into `raw/m5-native-seed<seed>/`. `raw/m5-native/seeds.json` lists each seed's counts per binary and tool, their spread (largest minus smallest) and the totals per seed. A seed changes both the sample and the input vectors; report both seeds and the spread, not one seed's result alone.

## Needed

Linux x86-64 (WSL works), `clang` and `ld.lld` (18 was used), `gcc` for `libgcc.a` on x86-64, GNU `objdump` (binutils) for the argument-width evidence on x86-64 (without it no argument is compared at a narrower width than before), `qemu-aarch64` user mode (`QEMU_AARCH64`, default `~/zword-bench/tools/qemu-aarch64`) for the AArch64 ELF and Mach-O binaries, Python 3 standard library. Nothing is downloaded. The budget of a run is counted in instructions, which needs a CPU and kernel on which `perf_event_open` counts user-mode instructions (the fast gate's speed guard needs the same); without one the replay runs with a CPU-time budget and every result says so.

## What runs

1. **Sample.** `sample.py` draws a seeded uniform sample (`native-replay:<BENCH_SEED>:<binary>`) from the function entries both tools list (the gate's inventory), keeping entries in mapped executable memory that are not import thunks. Each eligible entry is ranked by the SHA-256 of `<seed>:<address>` and the lowest ranks are taken (`common.stable_sample`), so an entry that leaves or joins the listings moves at most one sampled function. (Until batch 9 the draw was `random.Random(seed).sample`, which picks by position: 52 entries fewer on BootabilityBrain drew a sample with 4 of 200 functions in common.) The sample depends on the image and the listings only; no tool text is read before it is fixed.
2. **Image.** `image.py` lays out the PE, ELF or Mach-O file at its own addresses (pages below Linux's lowest mappable address, 0x10000, cannot be mapped: tar's first 64 KiB), applies relocations and chained fixups, signs arm64e authenticated pointers in the harness process, and points every import slot at its own trap address. Names come from the file: exports, symbol tables, PE `.pdata` and Mach-O `LC_FUNCTION_STARTS` for function starts, thunks, PLT entries and stubs for the import they forward to.
3. **Original run.** `harness/harness.c` is a freestanding program (no libc) for x86-64 and AArch64. It maps the image, four 16 KiB input buffers between guard pages, a fake entry stack, a TEB/PEB block (PE, `gs`), a TLS block (ELF, `fs`) and a goroutine block (Go, `x28`), all at fixed addresses, seeds every general register from the input vector, zeroes the vector registers and jumps to the function. The function's extent (which entries count as *other* functions) comes from the image alone: `.pdata`, symbol sizes, `.eh_frame` FDEs, Go's pclntab and Mach-O function starts; where the format gives none (a PE leaf function) the function ends at the next start the format lists or, sooner, at the next entry both tools list. No single tool's size for the function decides what the original run traps. AArch64 code runs under qemu-aarch64. Every other known function entry holds a breakpoint, and every import slot points into a page of breakpoints: a call stops there, is recorded (target and argument registers, stack arguments too), returns the vector's chosen value and continues. Exceptions to that: a callee known not to return (by name: `abort`, `exit`, `__stack_chk_fail`, Go `runtime.panic*`, ...) ends the run; MSVC's `__security_check_cookie` keeps `rax` and is not compared (see below), and so is the Microsoft x64 stack probe `__chkstk`, recognised by its whole body in either of its two forms (`image.stack_probe`): its caller subtracts the `rax` it handed the probe from `rsp`, so a trap that replaced `rax` would run the original on a stack of the wrong size, and the probe itself only touches stack pages below the function's stack pointer; a trampoline that only jumps through `rax` (the control-flow guard dispatch) is not a callee, the call goes where `rax` points. The function's return to a dedicated trap ends the run. Every input is run twice (see "Reproducible original runs").
4. **Text runs.** `translate.py` turns each tool's text into a C file for that tool's shim (`include/zword.h`, `shims/borer.h`); clang compiles it at `-O0` and links it into the same harness. It runs on the same inputs in the same memory, on a stack of its own that is fresh in every run, so a local the text never sets reads as zero. Calls by name go to recorders that return the same chosen value; calls through pointers go through the image's calling convention, so a breakpoint records them like the original's.
5. **Compare.** On every input on which the original code completed, the text must complete too, with the same calls in the same order to the same callees with the same arguments (as many as the text passes), the same return value at the width the text declares (an integer result in `rax`/`x0`, a `float` or `double` one bit for bit in the low bits of `xmm0`/`d0`), and the same bytes written to the input buffers, the image's writable memory and the thread blocks. Inputs on which the original faults or loops are skipped for both tools; a function on which the original never completes is *not replayable* and passes for neither. An input on which two executions of the original differ is set aside for both tools (see "Reproducible original runs").

### Inputs

Eight vectors per function: pointer arguments to the buffers, small integers, zeros, random 64-bit values and mixes; buffers zeroed, filled with small integers, with pointers into the buffers (and into a trap that stands for "some function", so calls through pointers loaded from the inputs are observable), with text, or random. Two vectors also point every zero word of the image's writable memory into the buffers ("controlled globals"), so code guarded by a global pointer takes its other path. Recorded calls return 0, 1 or a buffer pointer depending on the vector.

### Comparing values

A call argument agrees when both are the same buffer offset, both point into a stack, both point to the same zero-terminated string (8- or 16-bit; of at least two characters, each printable ASCII, a tab, a line feed or a carriage return, so `"O%s\n"` and `L"\r\n"` are strings for both tools; before batch 6 a string with a control character was compared by its first 32 bytes, which differ after the terminating zero between a literal and the original's copy), both point to the same first 32 bytes, or are equal; or when the text's value fits 16 or 32 bits, zero- or sign-extended, and the original register holds the same low 16 or 32 bits (a callee reads only its parameter's width; the rest of the register is whatever the caller left there, and a C `int` argument such as `-1` reaches the recorder sign-extended). When the original passes a pointer (into a buffer, a stack or readable memory) only the 32-bit rule applies, so a NULL does not agree with an image base whose low 16 bits are zero. Calls to MSVC's stack-cookie check and to the Microsoft x64 stack probe are left out of both runs' call sequences (the probe changes no register and no memory a function can read, so printing or omitting it is not a difference in behaviour either). For the cookie check: with the cookie intact, as it is in every run, the check returns with no effect, so printing or omitting it is not a difference in behaviour. A Go string literal agrees with the original's bytes, which carry no terminating zero. A call to a name several functions share (Mach-O `OUTLINED_FUNCTION_n`) agrees with a call to any of them.

### Narrow arguments (`agreed_at_width`)

A `bool` or `char` argument is passed in the low byte of a register; the bits above it are whatever the caller left there (shell32 `0x18029285c`: `mov dl, dil` before `call 0x180290f60`, whose first use of `rdx` is `movzx edi, dl` at `0x180290f8c`; `rdx` still held a stack address). The 16- and 32-bit rules above never accept 8 bits, and do not accept 16 bits for a pointer, without evidence. With instruction evidence (`evidence.py`, x86-64 only) an argument register is compared at 8 or 16 bits:

- **caller:** the last write of the register before the call is an 8- or 16-bit write (`mov dl, dil`, `mov r8b, 1`, `setne dl`) on the only path to it. The harness reports where each recorded call came from (`C <event> <return address> <tail>` lines), and `objdump` decodes the caller from the last known entry before that address. The walk back goes through reads, conditional branches and read-modify-writes of the same width; a branch target, a call, an unconditional transfer, a wider write or an instruction it does not know ends it with no evidence;
- **callee:** its first use of the register, in straight code from its entry, reads only 8 or 16 bits (`movzx edi, dl`, `test dl, dl`, `cmp dl, 1`).

The width is the narrowest the evidence gives. A callee whose first use reads more (`mov [rsp+10h], rdx`, `mov rax, rdx`, `[rdx+8]`, `cqo`) decides the full width whatever the caller wrote. The text's value must fit the width (zero- or sign-extended) and equal the register's low bits. Every such argument is listed in the tool's `agreed_at_width` (call, callee, argument, call site, bits, register, `caller_write` and `callee_read` addresses, vectors), and each binary's `tools.<tool>.agreed_at_width` lists the functions, apart from full agreement, for audit. Stack arguments and AArch64 (no narrow register writes; `uxtb`/`tst` reads are not recognised) are compared as before.

### Tail jumps into known entries (`followed_tail_entry`)

The original run traps every other known entry, and a tail jump (`jmp` with the entry's own stack and return address; the harness's `C` line marks it) is recorded as a call and ends the run. zword prints the body of a tail jump's target as part of the function (shell32 `0x1805dcca0` adds 0x50 to `rdx` and jumps to `0x1801f12fc`, which adds 0xd0 and jumps to `0x180016908`; zword prints `sub_180016908(rdx + 0x120)`). The two sides then executed different code.

For a text that does not name the jumped-to entry anywhere (no `sub_<hex>`/`FUN_<hex>` name and no call name that resolves to it), the original runs again with that entry no longer trapped, so it executes the entry's body as the text claims; tail jumps from there are followed the same way, up to `MAX_TAIL_HOPS` (4). Only known function entries the run traps are followed: never an import, an address inside a function, or an entry known not to return. A text that names the entry is compared with the run that traps it, as before. The followed run is an original run like any other (executed twice, inputs set aside by the same rule, the safety scan covering the followed body); the tool's result names the entries (`followed_tail_entry`) and the followed run's statuses (`followed_original`), and each binary lists them under `tools.<tool>.followed_tail_entry`. When the followed run completes on no input, the text is compared with the trapping run and the result says so (`tail_entry_not_followed`). The rule applies to every tool's text alike.

### Safety

The code under test is foreign machine code. After loading its inputs the harness drops to user `nobody`, and on x86-64 installs a seccomp filter that allows only `read`, `write`, `exit` and `sigreturn`; a system call is a fault. qemu-user cannot install a guest filter, so an AArch64 function with an `svc`, `hvc` or `smc` instruction in its range is not run.

## Reproducible original runs

The original run is the oracle for every tool, so it has to say the same thing every time. Until batch 9 it did not. Two fast gate runs of the same Mach-O engine gave different original runs for three functions of BootabilityBrain, and zword's passing count read 594 in one and 593 in the other. The record is in `../../results/replaydet-batch9`: the cause for each function, the counts on the whole corpus before and after, and the proof runs.

### The conditions of every run

Each source that was found is removed where it arises. Original runs and text runs have the same conditions.

| What | Until batch 9 | Now |
| --- | --- | --- |
| AArch64 pointer-authentication keys | qemu-user drew new keys in every process. A signed pointer that a function stores or passes differed from run to run, and a pointer with no signature passed authentication in about 1 run of 128 | every qemu process gets `-seed 20261119` (`QEMU_SEED`), so the original run and every text run have one set of keys |
| x86-64 time-stamp counter | `rdtsc` read the clock | `rdtsc` and `rdtscp` trap (`PR_SET_TSC`) and the harness returns a fixed sequence: 0x12345678000 first, 0x10000 more on each later read, in the original run and in a text run alike |
| Budget of a run | 2 s of CPU time, then 30 s of wall time | 8,000,000,000 user-mode instructions of the process (`INSTRUCTION_BUDGET`), counted by the kernel for the launcher `harness/launch.c`. 20 s of CPU time and 120 s of wall time remain as backstops |
| A text's locals | on the harness's own stack, below the frames its loader had used: a local the text never sets held an address or a size of one of the image's regions | the text runs on a stack of its own at a fixed address, fresh in every run: a local it never sets reads as zero |
| The harness's own buffers | wherever the host put them | an arena at a fixed address |
| Address-space randomization | on | off for the harness and for qemu (the launcher sets `ADDR_NO_RANDOMIZE`) |
| Environment and standard input | inherited | empty, none |

The budget counts instructions because a count does not depend on the host's speed or load. A run that reaches it ends as `timeout instructions`, at the same point every time. Under qemu the count is qemu's own instructions; for the same guest run they agree to a few hundred in 700 million.

The value lies between two runs of one function, tar `0x47da0`, so the budget ends the runs the 2 s limit ended and no others:

- zword's text of it needs 3.7e9 instructions on one input and completes. Every other completed run of the corpus sample, original or text, needs at most 0.21e9.
- The original code completes on input 6 only after 18.5e9 instructions (2.9 s of CPU time on the benchmark host). The 2 s limit ended that run; a faster host would not have.

Every result records the most instructions a completed run needed (`original_runs.max_completed_instructions`).

The count needs a CPU and kernel on which `perf_event_open` counts user-mode instructions. The replay finds out by running a loop under a small budget. Without a counter the budget is 2 s of CPU time, as before, and every result says so (`original_runs.budget` is `cpu-time`, with the reason in `budget_note`).

### What cannot be controlled decides nothing

Every original run is executed twice: once like every text run, and once with address-space randomization on. Both executions must observe the same status, calls, arguments, return registers and memory effects. They must also not end at a limit that depends on the host's load (CPU time or wall time).

An input that fails this is **set aside**:

- It is recorded in the function's `native_set_aside` with its reason (`status`, `calls`, `arguments`, `return`, `memory` or `time_limit`) and the values of both executions.
- It is not among `native_defined_vectors`, so no tool's text is compared on it.
- The statuses of the first execution stay in `native` as observed.
- A function with no input left, of which at least one completed, passes for no tool. Its failure is `original_not_reproducible`, beside `not_replayable` (the original never completes). Neither says anything about a tool's text, and neither is a failure example.
- Each binary's result counts, in `set_aside`: the functions with an input set aside, the inputs, how many of them completed, the functions left without an input, the inputs per reason, and up to eight examples. The gate summary has one row per seed and binary.

On the corpus sample of 1,600 functions nothing is set aside under the conditions above. The rule is what holds when a sample brings a function that reads a clock the harness does not control (an AArch64 counter register under qemu, `rdrand`), or on a host where `PR_SET_TSC` is not available.

Text runs are not executed twice. They run under the same conditions as the first execution.

### Cost

The second execution adds 3 to 16 s per binary and seed, 160 s over the sixteen replay jobs of a fast gate. Against that:

- The harness now copies and compares the image a word at a time, which halves a run under qemu (33 ms to 16 ms on BootabilityBrain). The AArch64 jobs are shorter than before (BootabilityBrain 73 s to 62 s). The x86-64 jobs are longer (shell32 49 s to 56 s).
- A run that loops ends after 0.3 to 1.1 s instead of 2 s. A `lock cmpxchg` spin, which retires few instructions per second, ends after 6.8 s. notepad `0x140001a14` has one on two inputs, and that job takes 52 s instead of 26 s.

A fast gate on eight CPUs with a warm cache takes 130 s where the harness before it took 116 s.

### The cache of competitor results

A stored competitor result is a comparison with one original run. Its key (`competitor_result`) holds what the original run observed on every compared input (`original_sha256`), the statuses of all inputs and the inputs set aside. Until batch 9 it held the statuses only, because the records were not reproducible. A result stored against one record was then served against another with the same statuses. On BootabilityBrain that happened in every run for the functions that pass or store signed pointers. A text whose run ended at the CPU-time or wall limit is never stored; one that ended at the instruction budget is.

## Dialect rules

Both tools' texts need some rewriting to be C; the rules are mechanical and apply to every function of a tool alike (see `translate.py`):

| rule | zword | Borer |
| --- | --- | --- |
| comments and annotation lines dropped | yes | yes (`//`, `#` lines; the `// signature:` and `// layout` lines are read first) |
| function header | as printed | built from `// signature:`; Windows SDK, `size_t` and other known types kept, unknown pointee types become `void *` |
| parameter meaning | by name: register or `stack_<off>` at entry | by position in the image's convention |
| register names the text reads | entry values (zword's own rule) | entry values; a declared but unset local named after a register, `retaddr`, `arg_N` or `home_N` starts with that entry value |
| names with `::`, `.`, `/`, `?`, `@`, `~` | spelled as identifiers (a destructor callee `T::~T(...)` included) | spelled as identifiers (not inside strings) |
| memory names | addresses as printed | `gN_<hex>` and `T name; // @ 0xADDR` name the memory there |
| fields | n/a | `p->field_0xNN` reads offset NN with the `// layout` type (64 bits otherwise); `p->vtable[N](args)` calls slot N of `*p` with `p` first; other `p->name(...)` stops |
| unknowns | `unknown_*`, `undefined_*` and `__result_<reg>()` (a call's result after its first) stop when read; so does entry state the recorder does not capture (AArch64 `dit`) | `FLAGS_UNKNOWN` stops when read |
| unresolved control | `__opaque`, `__unknown_continuation`, `__jump_indirect`, ... stop; a value operation outside `zword.h` stops too, including one under an architecture prefix whose operands are positional (`__aarch64_aese(a, b)`; operands written `reg=value` make it a machine effect) | `goto *e;` stops; `/* asm: */` comments are compiled as the comments they are |
| unknown arguments | `f(?)` (no argument known) and `f(x, ...)` (none known after `x`) pass no argument there; as for a call printed with fewer arguments than it has, none is compared | n/a |
| registers set for a call | `reg=value` dropped from the arguments; a call to a `jmp rax` trampoline with `rax=` is a call to that value; a stack-cookie check with `rax=` yields that value | n/a |
| further results | `f(args, &x1=v)` (Go's register convention) is what `f` left in `x1`: the argument the text passed in `x1`'s position in Go's register order (arm64 x0..x15, amd64 rax, rbx, rcx, rdi, rsi, r8..r11), or as `x1=value`; a run stops when it passed none | `f__rdx(args)` is what `f` left in `rdx` (an argument register under the recorder); a run stops when it passed none |
| callee bodies | n/a | `static inline` callee definitions are dropped; the call is recorded like the original's |
| names used as values | `sub_<hex>` is its address | functions and imports are their addresses; data symbols name their memory |

Constants Borer leaves undeclared (`E_OUTOFMEMORY`, `SEEK_CUR`, `STATUS_CANCELLED`, `PAGE_READONLY`, `F_OK`, ...) are defined in `shims/borer.h` with their documented SDK and POSIX values. Borer's own intrinsics (`atomic_and32`, `xadd32`, `cmpxchg64`, `cpuid_ebx`, `xgetbv`) are implemented there; zword's `__x86_system_cpuid` likewise runs the real instruction.

The library type names zword prints (`DWORD`, `HWND`, `LRESULT`, `size_t`, `FILE`, `EFI_GUID`, ...) are defined in `shims/zword_types.h`, which `src/decompile/library_types/type_shim.rs` generates from zword's prototype tables (`ZWORD_WRITE_TYPE_SHIM=1 cargo test --lib type_shim`; the test fails when the checked-in file is stale). Every definition uses the fixed-width types of `zword.h`, at the widths zword's own model gives: LLP64 for PE text (the unit defines `ZW_LLP64`), LP64 otherwise, so they hold under the harness's Linux target. `-DZW_TYPES_CHECK` adds static assertions of every name's size and signedness. In PE text a bare C `long` / `unsigned long` is rewritten to `int32_t` / `uint32_t`, its LLP64 width.

### Rules that apply to both tools alike

Each rule below removes a difference that is in how a text is spelled or compiled, not in what it claims the function does. Each applies to both tools' texts by the same test; where only one tool uses the construct today, the rule says so.

| rule | why | effect today |
| --- | --- | --- |
| A callee's identity goes through jump thunks: an import thunk or PLT/stub is its import (as before), and a function whose whole body is one direct jump (`jmp rel`, `b imm26`, after an optional `endbr64`) is its destination, up to 4 hops. Applied to the original's recorded targets and to both texts' names. | calling a thunk and calling what it jumps to are the same call | both |
| Ordinal imports compare with `-` and `_` alike (`api-ms-win-...#165` = `api_ms_win_..._ordinal_165`). | the import table spells the library with hyphens, C identifiers cannot | both |
| An MSVC-decorated import (`?GetValue@Element@DirectUI@@...`) is named by its qualified name (`DirectUI::Element::GetValue`, spelled as an identifier), as both tools print it. | before, every overload of `GetValue` was the same callee and no text name matched | both |
| A decorated constructor or destructor import (`??0CritSecLock@DirectUI@@...`, `??1CritSecLock@DirectUI@@...`) is named `DirectUI::CritSecLock::CritSecLock` and `DirectUI::CritSecLock::~CritSecLock`. Other special names (`??4`, `??_G`, ...) keep their decorated spelling. | before, the original's import was `__0CritSecLock` and no text name matched (four sampled shell32 functions failed on this alone) | both |
| An ordinal import keeps its library's whole name: `Windows.Storage.dll#866` is `windows_storage#866`, the name a text spells `Windows_Storage_ordinal_866`. | before, the original's side kept the part before the first dot (`windows#866`) | both |
| `<module>_ordinal_<n>`, where `<module>` is the image's own export directory name, is the image's export with that ordinal (shell32's `SHELL32_EnumCommonTasks` jumps to its unnamed export 876). | it is a function of the image, not an import | both |
| Every name the symbol tables give an address names it. A linker that folds identical code leaves one address with several names (BootabilityBrain's `0x135b54` is `_OUTLINED_FUNCTION_0`, `_1`, `_2` and `_4`). | before, only the first name of an address was known, and a text that printed another one named "some other function". Mach-O symbols in the pages below the lowest mappable address (BootabilityBrain's first 64 KiB, where calls are recorded but nothing runs) were filed as data and named no function | both |
| A symbol name is known in two spellings: every other character as one `_` (`sanitize`), and every run of other characters as one `_` with none left at the end (`merged`: `_objc_msgSend$isKindOfClass:` is `objc_msgSend_isKindOfClass`, `+[C m].cold.1` is `_C_m_cold_1`). | zword prints the second; before, a selector stub with a `:` in its selector and every Objective-C method name were unresolved | both |
| A name of at least 96 characters that is no symbol's whole name but the beginning of longer ones stands for any function whose name begins with it. | a tool may cut a long name short (zword prints at most 160 bytes); the text then claims no more than that | both |
| A call named after a control-flow guard pointer (`_guard_dispatch_icall`, `_guard_check_icall`, from the PE load configuration) is a call to the function the pointer holds, so a `jmp rax` dispatch with `rax=` carried is a call to that value. | the guard pointer is not a symbol | zword prints these names |
| PE: Borer's `long` is 32 bits (LLP64), `long long` stays 64. | the harness compiles for x86-64 Linux (LP64) | Borer |
| `static inline` definitions of names that are no function or import of the image (Borer's `umax`, `umin`, `align_up`, ...) are compiled; definitions of image functions printed beside the caller are still dropped and the call recorded. | they are the tool's helpers, like zword's in `zword.h`; before, their calls were recorded as calls the original never makes | Borer |
| SEH `__try`/`__except`/`__finally` compile: the guarded block runs, a handler runs only for an exception (none is raised in a text run), a termination handler always runs. | Microsoft C syntax | Borer |
| An imported variable used by name (`stderr` through a GOT entry) is the cell the harness gives the import, as the original reads it through the slot. | | Borer |
| `return;` in a function declared to return a value claims no result on that path: that run's result is not compared. | the text claims nothing about the register there (zword prints `return;` when the return register holds its entry value or an unknown on that path, see docs/pseudocode-semantics.md); a `void` function's result is never compared | both |
| Call arguments a text marks as uncertain (zword's `/*?*/`) are passed and compared like any other argument; the translation notes them. | dropping trailing ones (the earlier rule) left a wrong extra argument unscored for zword only, since Borer marks none; a wrong extra argument is now `mismatch_args` for either tool (`test_a_wrong_extra_argument_is_a_mismatch_for_either_tool`) | both |
| A recursive call compiles through an unprototyped pointer to the text's own function. | a call with fewer arguments than the header is not C | both |
| A C keyword followed by `(` is never a call: `return (*v)(args)` is a return of an indirect call (translated as `return zr_icall(...)`), not a call to `return`, and `sizeof (x)`, `if (c)`, `while (c)` name no callee. A call kept as written keeps its spacing. Tested for both tools in `test_c_keywords_are_never_calls_for_either_tool`. | before, a text's `return (*v)(args)` could become a call to `return` (`returnzr_icall(...)`) and fail to compile | both |

### Ghidra as a third tool

With `GHIDRA_TEXTS` set to a directory holding `<binary>.json.gz` (the output of `../ghidra-compare/ghidra_scripts/ZwBench.java list` for the sampled entries, written by `../ghidra-compare/compare.py ghidra_texts`) and `<binary>.inventory.json.gz`, `replay.py` replays Ghidra 12.2's decompiled C beside zword and Borer in the same run, under every rule above.

**Ghidra's original run.** zword and Borer are replayed exactly under the gate's rules; Ghidra's additions never reach their runs:

- For Ghidra, Ghidra's function listing joins zword's and Borer's in the set of known entries the original run traps, and its `FUN_<hex>` and `func_0x<hex>` names join `sub_<hex>` as function mentions. When that adds a trapped entry for a function, Ghidra's text is compared against its own original run (`native-ghidra-<k>.run`, recorded as `ghidra_original`); otherwise the three tools share one original run. (ghidra-compare-1, at batch 4, added Ghidra's listing to every tool's original run; on python3.12 seed 20261120 that cost zword one function and Borer one. From ghidra-compare-2 on, zword's and Borer's original run is the gate's.)
- Metric 4 counts Ghidra's `FUN_`, `thunk_FUN_` and `func_0x` names as address-derived placeholders, and its p-code helpers (`CONCAT44`, `SUB84`, ...) and user-defined p-code operations (the sidecar's `userops`) as operations (`m4_quality.c_calls_ghidra`, rule 2). zword's and Borer's vocabulary is unchanged.

**The sidecar.** Ghidra's C is compiled against `shims/ghidra.h`, which `shims/make_ghidra_h.py` generates. The translation (`translate.ghidra_unit`) reads a sidecar. The sidecar holds what the same decompilation says about the names in its text, taken from Ghidra's HighFunction and C tokens, never from the harness:

- parameter and return storage;
- the address and access type of each global name;
- the target of each call name;
- the user-defined p-code operations;
- C definitions of the data types used, written with Ghidra's exact layouts (packed and aligned, gaps as `field_0x<offset>`, bitfields at their bit positions, a `_Static_assert` on every struct size).
  Review rerun fixes in `ZwBench.java`: a second bitfield in the same byte was reported as overlapping (tar's `re_pattern_buffer`); field names Ghidra writes with their dimension (`e_res[4]` in `IMAGE_DOS_HEADER`) got the dimension twice; and a typedef alias of a typedef reached through a pointer cycle was printed before its base (`ASN1_ITEM_EXP`). Typedef chains ending at a struct or union now come right after the struct tags.

| rule | why |
| --- | --- |
| Ghidra's helpers have the exact p-code semantics at the widths their names give. These are `CONCATxy`, `SUBxy`, `ZEXTxy`, `SEXTxy`, `CARRYn`, `SCARRYn`, `SBORROWn`, `POPCOUNT`, `LZCOUNT`, `NAN`, `ABS`, `SQRT`, `ROUND`, `TRUNC`, `FLOOR` and `CEIL`. Odd sizes are `_BitInt` | as zword's helpers in `zword.h` and Borer's in `borer.h` |
| Built-in names mean what Ghidra's data organization says. `long` and `ulong` are 32-bit on PE (the LLP64 rule Borer already has). `int` and `uint` are 8 bytes in a Go program. `char` signedness and `wchar_t` follow the data organization | Ghidra prints the program's sizes under these names |
| A program type that prints exactly like a built-in or a function (Go's `int`, tar's `stat`) is spelled `zgt_<name>`, decided per token by the type Ghidra attached to it (`c_resolved` in the sidecar) | otherwise the text is ambiguous |
| Names with `.`, `::`, `(*T)`, Go result parameters `~rN`, and switch labels `switchD_x::caseD_y` are spelled as identifiers | as for zword and Borer |
| A parameter's place is its storage in the sidecar: a register, or a stack offset from the entry stack pointer. A vector-register parameter is 0, since the harness zeroes vector registers | zword's place is by name and Borer's by position; Ghidra states it |
| `in_<reg>` and `unaff_<reg>` start with that register's entry value, `in_FS_OFFSET` and `in_GS_OFFSET` with the thread base, and `unaff_retaddr` with the return address. `in_stack_<off>` and `stack0x<off>` are the caller's frame at entry, and `local_res<off>` starts with that frame slot. `in_register_<off>` is that part of a general register (Ghidra's register-space offset: AArch64 `x0` at 0x4000, x86-64 `rax` at 0, `r8` at 0x80) at entry. `register0x<off>` naming the stack pointer (x86-64 0x20, AArch64 0x8; Go's stack-bound check) is a variable starting with the entry stack pointer. Flags and other unseeded registers stop the run when read | the same rule as Borer's register-named locals and zword's entry values |
| `extraout_<reg>` is what the last call left in that register: its result for `rax`/`x0`, its argument for an argument register (a recorded callee leaves those as the caller set them, as for Borer's `f__rdx`). It stops when the last call did not pass that register. `extraout_var` is the rest of the return register above the callee's result | the harness's recorder semantics |
| `undefined1 X [N]` assigned as a whole, Ghidra's `auVarN`, a function returning `undefined1 [N]`, and the casts `(undefined1 (*) [N])` and `(undefined1 [N])` are N-byte integers (N up to 16, on x86-64 also 32 and 64) | Ghidra's p-code treats these values as integers |
| A piece access `v._O_S_` is S bytes of `v` at byte offset O | Ghidra's notation |
| (Review rerun.) Values of 24 to 64 bytes (`undefined1 [24]` results of Go functions, AVX values) are `zg_u192` .. `zg_u512`: `_BitInt` on x86-64, N-byte structs on AArch64 (clang's `_BitInt` stops at 128 bits there). `CONCATxy`, `SUBxy`, `ZEXTxy` and `SEXTxy` with a side wider than 16 bytes work on the bytes, little-endian, with the same semantics. A name the 16-byte set already defined keeps its meaning | before, these texts did not compile |
| (Review rerun.) `*p` for `undefined1 (*p) [N]`, read or written as a whole (`*p = (undefined1 [16])0x0;`, `x = *p;`), is the N-byte value at `p`; `*p + 8`, where the array decays to its bytes, is unchanged. `**(undefined1 (**) [N])x = v;` stores the N-byte value. An `undefined1 auVarN [k]` (k up to 16, or the wide sizes) assigned as a whole is a k-byte integer even when it is also indexed; `auVarN[i]` is then its byte i | Ghidra's p-code treats these as integers; before, an array assignment did not compile |
| (Review rerun.) `_name`, Ghidra's mark for an access wider than the variable `name` at its storage (`_local_res8 = CONCAT44(...)`), is the 8 bytes there; such a variable gets 16 bytes of storage | before, an undeclared identifier |
| (Review rerun.) Address-derived labels holding characters C names cannot (`PTR_u_ms-windows-store:_1400295a0`) are spelled as identifiers and resolve to their address | as for other address-derived names |
| (Review rerun.) `POPCOUNT(v)` counts only the bits of `v`'s own width (a negative `int` counted 128 bits' worth of sign extension before) | exact p-code semantics |
| The name of a global is the memory at its sidecar address, typed as the access is. An undeclared address-derived name (`DAT_`, `LAB_`, `FUN_`, `PTR_`, `s_`, `UNK_` + hex) is that address. A function used as a value is its address; a name that is also called stays a callee | the same as Borer's `gN_<hex>` and names used as values |
| A call name resolves to the target the sidecar gives: an image function by its address, or an import by its original or ordinal name. Calls are recorded as for the other tools | a name is Ghidra's claim of identity, the same as zword's `sub_<hex>` |
| Each argument of a call by name is marshalled by its own type (`zg_callm`). A scalar becomes the same 64-bit word C's conversion gives the other tools' arguments. A struct or union passed by value (Go interfaces and slices) becomes its bytes in 64-bit words, low word first, one recorded argument per word | Ghidra passes aggregates by value, which a single 64-bit word cannot hold; the conventions pass small aggregates in consecutive registers. For Go's per-field register assignment of structs with fields smaller than 8 bytes, this is an approximation that can only fail Ghidra |
| `halt_baddata()`, `halt_unimplemented()`, `goto <EXTERNAL>_name`, and user operations without C semantics stop when reached. `LOCK`, `UNLOCK` and the barriers do nothing in one thread. Exclusive monitors succeed. `cpuid_*_info` runs the real instruction, as Borer's and zword's cpuid helpers do. The AArch64 pointer-authentication operations (`AuthIA`, `pacia`, `xpac`, ...) run the real instructions under the same keys as the original run | Ghidra's own marks for code it could not express |

Addresses: Ghidra loads a position-independent ELF at 0x100000. The texts and sidecars are moved to the file's addresses before replay; `delta` in each record says by how much.

Not changed, and why, as they bear on Ghidra:
- The 8-bit width is accepted for an argument only with instruction evidence (see "Narrow arguments"). A `bool` that Ghidra passes, in a register whose upper bits hold a pointer, disagrees when neither the caller's write nor the callee's first use shows the narrow width.
- A 16-bit argument still does not agree with a register that holds a pointer (FindResourceExW's `WORD`).
- A string literal the harness does not take as a string (tar's `"R%zu\n"`) is compared by its first 32 bytes, which differ after the terminating zero.
- A result that is the address of a text-run string or local still differs from the original's address.

These apply to every tool alike.

Not changed, and why: Borer's `f__rdx(...)` with fewer arguments than the `rdx` slot still stops (what the callee left in `rdx` is not in the text); a float parameter type stays the tool's claim (the harness passes 0.0); a text's 64-bit argument where the original passes a zero-extended 32-bit value still disagrees (the callee may read 64 bits); `memcpy`/`strcpy` a text prints for an inline copy is still recorded as a call (the harness would have to execute such library calls in both runs; not done).

### Any other tool's text (peer comparison)

`replay.replay_texts` runs the same sample, image, vectors, patches and comparison for any set of tools' texts (used by `../peer-compare`). zword and Borer keep the dialect rules above. Every other tool gets `translate.generic_unit`, one rule set for all of them:

| rule | effect |
| --- | --- |
| The first definition-shaped line (`T name(params)`, optional `{`) is the header and becomes Borer's `// signature:` line; the body is what its braces enclose | a text without one is `translate_error` |
| Ghidra-style register inputs `in_<REG>` / `unaff_<REG>` are that register's entry value | `extraout_` values are not entry values and are left as written |
| `DAT_`, `PTR_`, `BYTE_`, `WORD_`, `DWORD_`, `QWORD_`, `UNK_<hex>` name the memory at that address (64 bits unless the prefix gives a width) | through Borer's `T name; // @ 0xADDR` rule |
| Otherwise Borer's rules above, compiled against `shims/generic.h` | `borer.h` plus Ghidra-style types (`undefined1..8`, `uint`, `ulong`, `longlong`, `code`, ...) and `CONCATxy`, `SUBxy`, `ZEXTxy`, `SEXTxy`, `CARRYn`, `SCARRYn`, `SBORROWn` |
| Callee names `fcn_<hex>`, `f<hex>`, `sub<hex>` (at least 5 hex digits) are the function at that address, tried after every real name | applies to every tool's text and the original's targets alike |

## Counts

Per binary and tool: `sampled`; `output_present`; `structured` (the m4 definition: a control keyword, no `goto`, no raw fallback); `compiled` (translated, compiled and linked); `ran` (completed on at least one input the original completed on); `passed`; `structured_and_passed`. Failures are categorised: `no_output`, `translate_error`, `compile_error`, `link_error`, `crash` (the text faulted where the original completed), `stopped` (the text reached something it marks as not expressible), `timeout`, `call_limit`, `mismatch_calls`, `mismatch_args`, `mismatch_return`, `mismatch_memory`, `mismatch_outcome`, `not_replayable` and `original_not_reproducible`. Each binary's JSON lists up to four examples per category (none for the last two, which say nothing about a text). `timeout` has its limit in the detail: `timeout instructions` (the budget), `timeout cpu-time` or `timeout wall` (limits that depend on the host's load; such a result is listed as timing-dependent by the gate and never cached).

Each binary's JSON also has `set_aside` (the functions and inputs whose original run is not reproducible, per reason) and `original_runs` (the budget and its kind, the qemu seed, the seconds the second executions took, and the most instructions a completed run needed).

## Limits

- Callees are replaced by recorders in both runs: replay checks what a function does with its inputs and its callees' results, not what the callees do.
- Inputs are generated, not drawn from real executions; functions whose interesting paths need structured objects are mostly checked on their early-exit paths, and some are not replayable at all.
- A text that inlines a callee the original reaches by a tail jump is compared with an original run that follows the jump (see "Tail jumps into known entries"). A text that inlines a callee the original reaches by a `call` still fails the call comparison even when the instructions it shows are right.
- Floating-point registers are zeroed, not seeded with distinct values: a `float`/`double` parameter is 0.0 in both runs (it takes no integer register under SysV AMD64 and AAPCS64, its position's slot under Microsoft x64). Floating-point call arguments are not compared, and only the first 8 integer arguments of a call are.
- tar's pages below 0x10000 (its PLT and the start of `.text`) cannot be mapped; a jump into a known entry there is still recorded as a call.
- `cpuid` runs the real instruction in the original run and in a text's helper alike, so what it reports is the CPU the job is pinned to. Both runs of a job see the same CPU. A function that stores what `cpuid` reports has another memory digest on another CPU model, and the cache then replays its competitor texts instead of serving a stored result.
- The instruction budget ends a run at a count, not at a time: code that retires few instructions per second (a `lock cmpxchg` spin) runs 6.8 s before it ends. The CPU-time backstop of 20 s would end a run first only if it averaged under 0.07 instructions per cycle on the benchmark host; an original run that ends there is set aside.
- Without an instruction counter the budget is CPU time, and a run that needs about that much may end either way from run to run. Such an input is set aside when its two executions differ, but two executions cannot rule the case out. The result says which budget it ran with.

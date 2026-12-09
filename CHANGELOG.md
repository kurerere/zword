# Changelog

The entries below are grouped by development batch for the `0.1.0` preview. The comparison batches used Borer v0.3.0 and the same eight input binaries. [Benchmark methods and selected results](docs/benchmark-results.md)

Older stores retain their saved artifacts and IDs. Sweep profiles v46 and v47 and semantic profile 36 can still change output before the first release. Pinned printed text and stored documents remain readable. Regeneration of an affected, unstored IR, SSA or HIR document can return `stale` when it would differ from the saved artifact. A new sweep uses the current analysis profile. The signed-comparison update resumed a previous ARM64 sweep with all 11 result pins matching and reopened the saved graph and semantic pages after input removal.

## 0.2.0

The first update after the public `0.1.0` preview. It answers the outside tester's report, five community pull requests (#1, #3, #5, #8, #13) and nine issues (#2, #4, #6, #7, #9, #12, #14, #21, #28), removes the Windows setup blockers, and makes the pseudocode easier to read.

### Added
- Raw Cortex-M flash dumps (PR #5, with Teal Bauer): `zword firmware inspect|select <flash.bin> --arch cortex-m --base <address>` reads the initial stack pointer and the Thumb reset vector from the vector table, and every halfword-aligned flash address decodes as Thumb without a sweep. A mapping that is refused names the value and the reason. See `docs/cli-reference.md`.
- Android and the BSDs (issue #6): Zword builds for `aarch64-linux-android`, FreeBSD and NetBSD, and runs on Unix systems other than Linux and macOS through portable POSIX calls where the Linux-only ones (prctl, `/proc`, cgroups, `O_PATH`) are absent. Continuous integration type-checks those three targets with warnings denied and runs the whole test suite on the portable paths.
- 32-bit Windows programs: import names, named calls through import thunks, and `fastcall` arguments read from the entry registers.
- A binary's own DWARF debug information loads on the first decompile; frame slots it describes are named, array elements included.
- Itanium C++ classes are recovered from statically linked MinGW programs, and Go function tables on Windows are kept through four more limits.
- C++ classes are recovered from 32-bit Windows programs, from MSVC RTTI and from MinGW typeinfo. Every reference is checked against the base relocations when the image has them. Tables the linker merged into an executable section are read too, and that model is `partial` with the reason.
- The command line's `decompile` takes the entry selectors of the MCP tool, and `find_function` lists the names its index does not cover.
- The Windows executables carry the project icon and version information.

### Changed
- Floating-point values are reported honestly (tester report, H1). System V x86-64 and AArch64 functions show their `float` and `double` results. A function with a floating-point argument or result that the text cannot show is `partial` and says why, instead of a complete `void` or integer-only answer. Register thunks, `va_start` save areas and calls of integer-only callees are proved free of hidden values and stay complete. On GNU tar 1,002 of 1,038 functions are complete (1,009 before, when the hidden values were not reported) and on Python 3.12 11,106 of 12,247 (11,478 before).
- A return value that no caller reads is no longer dropped in silence (tester report, H2): the text states that the value is not shown and how many call sites overwrite it.
- Applied types and imported names show in the text (issue #2). An applied type or prototype stays consistent with the pseudocode, the reply says whether it changed the text, struct members are named on indexed and address uses of a typed pointer, typed pointer steps print in elements, saved global names show on inferred globals, a duplicate imported name is kept with a suffix, and Ghidra namespaces are joined with one separator.
- More readable pseudocode: globals and byte tables are named by their data symbols, frame and stack slots are recovered and named (Microsoft x64 home space and cookie-protected frames included), a tail shared by both ways out of an `if` prints once, guard clauses join into one condition, calls are typed from documented declarations, and redundant casts on bit fields, shifts and narrow call results are gone. Against Ghidra 12.2 on the 105-function scorecard Zword now wins 65 functions, ties 22 and loses 17 (53, 18 and 33 before), with 352 fewer casts and 198 fewer lines; its 874 casts are fewer than Ghidra's 934.
- Stack objects print as local structures. A frame address given to a callee that is not one slot is declared as one local of a structure the function defines (`struct s_18740_1 local_208;`, `local_208.field_70 = v1;`, `&local_208`), sized by the callee's prototype where it declares a structure. Stores of 0 that span several fields print as a store to each, and 128-bit frame slots are `uint128_t` locals. See "Frame objects of several fields" in `docs/pseudocode-semantics.md`.
- PE x64: a frame that MSVC allocates through the stack probe (`mov eax, N; call __chkstk; sub rsp, rax`) is an ordinary fixed frame with named locals. The probe is recognised by its code, not its name, and a call with a constant size is not printed. `__security_check_cookie`, `__GSHandlerCheckCommon` and the `__GSHandlerCheck` handlers are named from the exception directory.
- Mach-O: a load of a `__got` entry bound to an import prints as the import's address with the entry's address after it (`&kCFAllocatorDefault /* 0x3e3e38, import pointer */`), Darwin's stack canary check folds like the one at `fs:0x28`, and loads of constant data in `__TEXT` fold to their constants.
- A global that only ever holds functions' addresses is declared `code_ptr_t` and stored to without a cast (`g_1400353a0 = sub_140005460;`).
- 15 more documented Core Foundation and IOKit declarations type their calls (`CFRetain`, `CFRelease`, `CFDataCreate`, `CFDictionaryCreateMutable`, `IOObjectRelease` and their neighbours).
- Mach-O sweeps and verification do less work (PR #3, with Antoine Bollengier), and PE sweeps are faster.
- Whole-binary decompilation does less work: at one worker a sweep executes 7% to 10% fewer instructions than 0.1.0 on GNU tar, Python 3.12 and an arm64 Mach-O, with the new readability rules included.
- `serde_json` is 1.0.157 (PR #1, with Teal Bauer).
- `SECURITY.md` names one security contact without conditions: GitHub's private vulnerability reporting for the repository (issue #21).
- `(x & y) + (x | y)` prints as `x + y` when both operations read the same two values of one width (PR #8 and issue #7, with M.H). New sweep plans carry the rule; existing plans keep their text.
- A 0.2.0 build reads a store written by 0.1.0 but rebuilds its cached analyses, because the package version is part of every cached artifact's name.
- macOS: the command line's `patch-write --out`, `interop-export --out` and `libsig-build --output` refuse an output directory that another local user can change (an access-control entry that grants a change, an owner other than you or root, group or other write access without the sticky bit, or a volume that is not local APFS), as the MCP `patch_write` already did. A refusal of an output directory by the macOS path trust check names the directory and its role (`generated output directory /path ...`) before the reason.
- MCP replies: a truncated `call_sites` list is marked in `callers`, `callees` and the call graph note, the HTTP body limit equals the stdio line limit, the reply budget is carried on the session, `cancel_sweep` waits for the job it cancelled, and the count of unmodeled instructions is always reported.

### Changed (Windows store and output folder check; see `docs/install.md`)
- Zword works in an ordinary folder of a stock Windows installation (issue #9 and PR #13, with James Alan Nguyen). Before, `zword decompile` and every other command that writes stopped with `Windows path grants replacement rights to another principal` unless the store and every folder above it admitted only the user, SYSTEM, Administrators and TrustedInstaller. Windows itself grants `Authenticated Users` modify rights on the root of every drive but the system drive, so that refused most folders outside the user profile. Now a parent that another account can change is not a reason to refuse: Zword prints one note on standard error and goes on.
- The store folder, the state folder and an output folder Zword creates are created with an access list of the user, SYSTEM and Administrators that inherits nothing, so a grant on the drive root does not reach inside. A store folder that already holds files and whose own owner or access list lets another principal in is still refused, and so is a link anywhere in the path.
- A store folder swapped for another is refused. For a store with a parent that others can change, Zword records the folder's volume serial number and file ID in its state folder and requires the same folder on every later run; while it runs it holds the folder open, so Windows refuses to rename or delete it or a folder above it.
- New `--strict-path-trust` (`zword`, `zword-mcp`, `zword-mcp setup`) and `ZWORD_STRICT_PATH_TRUST=1` keep the earlier behaviour: any parent that an untrusted principal can change is refused. Use it on a computer that other people log on to; `SECURITY.md` states what the default leaves possible there. Programs the debugger launches are checked this way in every mode.
- A profile copied from another Windows installation no longer blocks Zword. An access list entry for an account-form SID (`S-1-5-21-...`) that maps to no account, on a computer in no domain and no Entra tenant, is ignored with one note on standard error: no logon there can hold that SID. Unresolved SIDs of other forms, any unresolved SID on a joined computer, and an untrusted owner are still refused.
- A refusal now names the exact folder, the SID with its account name (or "no account on this computer has this SID"), the rights it holds, and the commands that resolve it: removing the entry (`icacls /remove`, or a PowerShell line for a SID with no account, which `icacls` leaves in place), an owner-only folder for `--store` and `ZWORD_STATE_DIR`, or the override. `zword-mcp` prints it at start-up and `zword-mcp setup` before it configures a client; an MCP client is told that the check failed and that the operator must fix it, in place of "local data I/O failed".
- New operator override: `zword-mcp --trust-windows-sid <SID>` (repeatable, passed to workers, accepted by `setup`) and `ZWORD_TRUST_WINDOWS_SIDS` for `zword` and `zword-mcp` treat exact SIDs as trusted principals. Broad groups are refused, the setting is fixed once at start-up and announced on standard error, and no MCP request can set it.

### Fixed
- `sweep-run` no longer ends with a stack overflow on a large Mach-O (issue #4): a region copy that returns to its own blocks stops, and the function is laid out without that layer. A sweep candidate whose analysis ends the process is recorded as failed with its reason, and the sweep goes on.
- A Windows sweep no longer slows down as it goes (issues #12 and #14). Before every claim it checked the access lists of every result file published so far, so the cost grew with the square of the number of functions. Each result file is now checked once per run; the results folder is still checked on every scan. On the test computer `sweep-export` of `shell32.dll` took 1,692 s with 0.1.0 and takes 18 s.
- PE exception directories are read in the loader's order, and a continuation ends where the next one starts.
- A PLT thunk and a lone `ret` report the status their text supports.
- An internal launch checklist is no longer in the tree, and the install guide and the architecture notes no longer link to it (issue #28).
- The HTTP listener closes an answered connection that then stays silent for 60 seconds in every case. A connection whose request was already waiting when the server first read, or whose request took longer than 10 seconds to answer, kept its place among the 64 until the client closed it.
- The HTTP listener no longer cuts an answer that takes more than 60 seconds to write. The idle limit counted from the first byte of an answer; it now counts silence, so a client that keeps reading receives the whole answer, and one that stops reading is still ended by the write limit.

## Unreleased

The private `e2ba425` distribution candidate qualified the Linux x64 and Windows x64 packages for selected install, upgrade, replay, Android JNI, and iOS entry workflows.

### Changed (security; see `SECURITY.md`)
- `zword-mcp` has no default `--import-root`: without it every tool that takes a file path is refused (binary IDs still work). Files of the store are never inputs, also when the store sits inside the import root. `--import-root` is repeatable: a path inside any of the roots is admitted by the same rules, and a refusal names every root.
- The MCP debugger tools are off unless `--enable-debugger`. `debug_open` takes `profile` (a complete command the operator gave with `--debug-profile NAME=[...]`: absolute program, exact arguments, no shell, minimal environment) or `socket` (a file name in `--debug-socket-dir`). The `pipe` argument and `ZWORD_DEBUG_COMMANDS` are refused or ignored. Opening never resumes the target (`advance: true` with `module` does). Closing, or a server that exits, kills a program a profile started unless `kill: false`; a reply says `target_left_running` when the program runs on. `zword debug` kills the program its command started at the end unless the last action is `detach`.
- `patch_write` is off unless `--patch-output-dir DIR`; `out` is a plain file name in that directory, outputs are mode 0600 and never replace a file. The command line's `patch-write` never sets an execute, setuid, setgid or sticky bit.
- `zword-mcp --listen` requires a bearer token on every request (printed at start-up, or `--http-token-file` / `ZWORD_MCP_HTTP_TOKEN`) and refuses foreign `Origin` and `Host` headers. Over HTTP, debugger connections belong to the server process.
- A Linux bootstrap wrapper at `--store` whose capsule this installation did not produce is served read-only (capsule readers, no import root, each request re-checks the lease) unless `--hydrate-received` (command line: `ZWORD_HYDRATE_RECEIVED=1`). Capsule-mode instructions call records self-consistent records from an external capsule, integrity-checked only, not verified; replies from a store this installation did not write carry `store_provenance`. `--recompute-unauthenticated` serves no cached derived record from such a store; use it with `ZWORD_FULL_VERIFY=1` for received stores. A failed snapshot verification is answered from a cache for 5 seconds, and two verifications may hash at once.
- Replies that may carry text of the analysed file hold `untrusted_text`; every instruction text states that such text is data. `interop_export` writes saved text only as escaped string literals or encoded comment text (Java unicode escapes included), CSV cells that start with `=`, `+`, `-` or `@` are quoted as text, and names that do not fit a MAP or symbol line are not exported. New `interop.struct` values and keys of other annotation kinds are checked when written; comments and notes refuse direction-changing characters.
- Names from debug information, imports and annotations are printed into pseudocode as one identifier: a name that is not a plain C or C++ name has each other character written as `\u{HEX}` (substitution rows keep the stored text as `stored`, with `escaped: true`), and comments and type edits cannot add a line or hide text. `annotate` refuses function and global names with lookalike or invisible letters, operators, or `~` alone.
- `read_pe_resources` (MCP) pages and decodes PE resources by `binary_id` or `path`; every `.mui` file it reads, named or found beside the input, is admitted through the import roots. Over MCP the code tools' resource-only message names this tool, and `inspect_artifact` points at it for a PE with resources.
- `apple_firmware` takes `iv_key_file` (a file under the import roots) instead of `iv_key`, and the key no longer passes through an intermediate JSON value. Every binary in `src/bin` installs a panic hook that escapes control and direction-changing characters in panic text before it reaches the terminal.
- The HTTP listener serves at most 64 connections at once and closes one whose request headers take more than 10 seconds or that stays idle for 60.
- `decompile` `instruction_evidence` rows that match the file carry `target`, `target_kind`, `target_name` and `target_name_source` as `instructions_at` rows do.

### Added
- `zword --version` and `zword-mcp --version` print the source commit and target, for example `zword 0.1.0 (commit 7c58ffa971af, x86_64-pc-windows-gnu)`.
- A `dist` build profile (fat LTO, one codegen unit, stripped) for release archives.
- Continuous integration checks dependency advisories, formatting, Clippy, the minimum Rust version, and tests on Linux, Windows and macOS. The release workflow stages archives for six targets with `SHA256SUMS` and verification receipts.
- User documentation: a rewritten README, [agent quickstart](docs/quickstart-agents.md), [install guide](docs/install.md) and [security policy](SECURITY.md).
- Kernelcaches: `zword kernel`, `zword kernel-sweep` and the `kernelcache` and `kernelcache_select_kext` MCP tools read IM4P, raw and fileset kernelcaches, list kexts, decode kernel fixups and name functions from sysent, Mach traps, MIG subsystems, OSMetaClass and vtables. One-call commands accept `--kext`.
- Dyld shared caches: `zword dyld-cache` and the `dyld_cache` MCP tool read split caches with `.symbols` files, slide info v1-v5, cross-image stubs and calls, and ObjC tables. One-call commands accept `--image` (not together with `--kext`).
- Boot-chain firmware: `zword firmware` and the `apple_firmware` MCP tool inspect iBoot, SecureROM, SEP, DeviceTree, trust caches and IM4M, infer a load base with evidence, and select images for analysis. Keybag IM4P payloads are decrypted only with a user-supplied IV and key.
- Apple platform: `zword apple` and the `apple_platform` MCP tool read APFS OS volumes (sealed volumes, snapshots, firmlinks, decmpfs including LZVN and LZBITMAP), pbzx, xz, Apple Archive and AEA containers, and RTKit firmware. AEA profile 1 is decrypted only with a user-supplied key, after every segment is verified.
- Snapshot inputs now carry `.verify` records (version 2) next to `input*.bin` in the store.
- One-call answers say where a name comes from. `named_by` on the rows of `find_function` and `function_at` and on the `function` of a `decompile` answer lists the tables of the file that name the start (`symbol`, `pe_export`, `go_runtime_function`, `objc_metadata`, `swift_metadata`, `import_table`), so one call answers whether a PE function is exported. A name zword inferred carries `name_inferred_from` wherever it is shown: in the brief `decompile` answer, on the rows of `callers`, `callees`, `xrefs` and `find_string` and on their subject; `import_thunk` marks a thunk named after its import there. Full `find_function` rows carry `evidence`.
- A `decompile` answer names the instructions whose semantics are not modeled: `decompilation.unmodeled_instructions` (the first four, address and disassembly) and `unmodeled_instruction_count`.
- A name spelled as pseudocode prints it (`main_gofmtMain`, `main___reporter__Write`) is found by every one-call tool; `find_function` answers with `match: "pseudocode_spelling"`.
- `callers` and `callees` list conditional branches that leave a function (`via: "conditional_branch"`), the way a function enters a block the compiler split out of it, beside calls and tail jumps; a row whose sites transfer in more than one way has `via_counts`, and `subject.fragment_of` names the function a split-off block belongs to.
- `zword-mcp setup` prints the number of tools and the bytes of tool descriptions it configures, offers `--tools core`, and refuses a `--tools` list the server would refuse.
- Selecting an image of a dyld shared cache reports what the store holds and what the call copied: `image_selection.store_copy` over MCP, `cache_files`, `cache_bytes` and `imported_bytes` from `dyld-cache select`, and `select_copies_into_store` from `dyld-cache info`, which copies nothing.

### Changed
- ARM64 call analysis retains the guarded write in the documented `codesign` method and reports `partial` where the stored error value remains uncertain. The signed-comparison rules recover a direct signed comparison from the corresponding ARM64 addition flags. [Observed case](docs/benchmark-results.md#arm64e-conditional-store-regression) · [Matched results](docs/benchmark-results.md#matched-signed-comparison-builds)
- Updated the XML and P-256 dependencies to versions that resolve the reported RustSec advisories.
- DEX sweeps record a retry attempt for every method already processed in a batch, even when more than one method encounters a temporary error.
- Source snapshot reads on macOS use kernel flags to guard against final-component symbolic links and blocking special files. AEA key readers enforce byte limits while reading and accept raw 32-byte key files that happen to be valid UTF-8.
- Over MCP, `decompile` returns 32 KiB of pseudocode unless `max_bytes` asks for more (it was 256 KiB, more than MCP clients accept as one tool result), and the decompilations attached to one `callers`, `callees`, `xrefs` or `find_string` answer hold 48 KiB together unless `decompile_bytes` is given. Text that is left is named by `next_call`, the exact `decompile` call that returns it. The CLI default is unchanged.
- `zword sweep-run --all` no longer holds its whole input in memory. The snapshot (up to 8 MiB) is hashed once and then read from the store a 4 KiB page at a time; every page is checked against the SHA-256 the verification recorded for it, and at most 1 MiB of pages per worker stays in memory. A snapshot that changes during a run now ends the run with an error that names the page and the cause, instead of the run finishing from the bytes it had loaded. The same holds for a page that is cut short or fails three reads. Nothing analyzed after the failed read is recorded, those functions stay pending for the next run, and the rows recorded before it were computed from verified bytes only.
- The tables a sweep reads from an image (function extents, PE unwind owners and exception scopes, import slots, the Go function table, the PE import index) are read once per run instead of once per worker. Callee summaries no longer keep a copy of each callee's code, and string literals are read from the verified input when asked for. A publication group is bounded at 1 MiB of staged packs as well as at four result batches. Result rows and artifact IDs are unchanged.

### Fixed
- The `apple_firmware` MCP tool no longer fails when the client leaves out `limit`.
- Kernelcache names keep their confidence and source in `name_inferred_from` and `name_confidence` instead of the demangled text, so name searches no longer match them (function index v4). A panic-string name is given only to the one function that prints it.
- Dyld shared caches: calls through the Objective-C selector stubs outside every image resolve to `objc_msgSend$<selector>`.
- Decrypting an iBoot-family or SEP payload reports `iv_verified: false` and a `first_block_unverified` warning, and load-base inference no longer keeps registers that a load pair, call or ARM32 load overwrote.
- The text check records an `else if` line's hidden statements from its own arm, and the memory operand of one read-modify-write instruction (such as `lock cmpxchg`) is printed as one read.

## Batch 4

In that batch, zword won 171 rows and Borer won 38. The remaining 66 were ties or lacked a comparable result. Native replay passed 543 and 549 of 800 sampled functions over two seeds, against Borer's 450 and 435.

### Added
- Mach-O loader fixups: chained fixups, including arm64e authenticated and tagged pointers, are decoded and used to resolve pointers in Objective-C and Swift metadata.
- Objective-C and Swift metadata: classes, categories, protocols, selectors, method implementations, Swift types, protocols and conformances, and Swift symbol demangling. Methods get names from the metadata, and `objc_msgSend` calls print with their selectors. New `metadata` command and MCP tool.
- Switch statements recovered from jump tables, and indirect tail calls.
- Stub, delay-load and Go runtime transfers are resolved; PE tail-jump, thunk and funclet entries are discovered.

### Changed
- Stored reads no longer need the original input: graphs and pseudocode reopen from the store alone after the input snapshot is gone.
- Shorter output: tail jumps to known function starts print as tail calls, call arguments are joined, and resolver thunks stay jumps.
- AArch64: return-address signing pairs, exclusive load/store loops and Go register results are modelled.
- MCP: whole-function decompilation pages, cancellation of abandoned calls, and callers found through chained unwind records.

### Known regressions
- shell32: `find_function_by_name` answered in one call but with the wrong function in the gate.
- The AArch64 fixture export omits instruction evidence, so the fixture replay scores 0 of 3,936 vectors although all 97 functions decompile complete.

## Batch 3

Gate: zword wins 151 rows, Borer 55, 68 tie or not comparable.

### Added
- Call targets named from the binary's own tables (imports, exports, symbols, Go runtime tables) and an MSVC demangler.
- Native replay: decompiled C is compiled and run against the original machine code on the real corpus.
- More dispatch tables recovered; AArch64 pointer authentication, atomics and division are lifted.

### Changed
- The structured emitter produces far fewer `goto`s and prints condensed C.
- Sweep storage uses columnar batch containers with derived graphs and documents and compact line encoding, which cut retained disk.
- Finished one-call answers are served by ID from memory.

### Known regressions (fixed in batch 4)
- Stored v47 graphs were re-derived from the input snapshot, so reads failed once the input was removed.

## Batch 2

Gate: zword wins 108 rows, Borer 64, 52 tie or not comparable.

### Added
- One-call tools: `find-function`, `function-at`, `decompile`, `xrefs`, `callers`, `callees` and `find-string` (MCP: `find_function`, `function_at`, `decompile`, `xrefs`, `callers`, `callees`, `find_string`) answer from a file path in one call, from a cold store, with no sweep.
- Native decompiler pipeline: calling-convention tables, an embedded prototype database, HIR and pruned SSA, branch-condition recovery and C-like pseudocode with recovered calls (semantic profile 36, sweep profile v47).
- Sweep profile v46: function discovery at whole-binary scale, sealed plans and a code index.
- Sweep results published in batch containers with one group commit per batch.

### Changed
- Code reads stop at ciphertext; damaged Mach-O tails stay openable; allocations are bounded.
- Return values survive stack-cookie checks; registers set up for a call are shown.

## Batch 1

Gate: zword wins 84 rows, Borer 131 (baseline before batch 1: 94 and 137).

### Added
- Task-shaped navigation: string index and search, function lookup by name or address, symbol tables, store catalog, and one-call `decompile-at`.
- x86-64 core lifter coverage (IR schema 32, sweep profile v45).
- In-engine run-to-completion sweeps (`sweep-run --all`) with isolated candidates, so one bad function cannot stop a sweep.
- Hostile-input and store-corruption harnesses. Encrypted and unparseable native images are reported as such.

### Changed
- Sweep failures are classified; navigation tools are hardened against hostile inputs and mislabelled states.

## Beta 3 (baseline)

The starting point: content-addressed store, CLI and MCP server with concurrent clients, native analysis and decompilation for x86-64, i386, AArch64 and ARM32, managed and bytecode decompilers (CIL, DEX, JVM, WebAssembly), Rust source indexing, and container support for ZIP, IPSW, IMG4, UDIF, HFS Plus, APFS, Mach-O universal binaries, filesets and dyld shared caches.

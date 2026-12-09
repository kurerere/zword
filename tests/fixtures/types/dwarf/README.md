# DWARF reader fixtures

Inputs for the tests in `src/types/dwarf.rs`. Built on Ubuntu 24.04 (WSL) with
GCC 13.3.0, clang 18.1.3, ld.lld 18, GNU objcopy 2.42 and llvm-objcopy 18, in a
directory holding `a.c`, `b.c`, `common.h`, `p.cpp`, `ranges.c` and `locals.c` (all here).
`--only-keep-debug` files keep the section headers and the debug sections; code
sections are `SHT_NOBITS`. None of the debug sections is compressed.

## Build with neutral paths

Run the commands from the directory containing the fixture sources. Set this
compiler argument to write a neutral compilation path into DWARF.

```sh
map="-ffile-prefix-map=$(pwd -P)=/zword/fixtures/dwarf"
```

The table uses native x86-64 drivers for hosted builds. On Ubuntu ARM64,
use `x86_64-linux-gnu-gcc-13`, `x86_64-linux-gnu-g++-13`, and
`x86_64-linux-gnu-objcopy` for those cases. For hosted Clang C and C++ on ARM64,
use `clang-18` and `clang++-18` and add these target arguments.

```text
--target=x86_64-linux-gnu --ld-path=/usr/bin/x86_64-linux-gnu-ld \
  -isystem /usr/x86_64-linux-gnu/include -L/usr/x86_64-linux-gnu/lib
```

| file | command |
|---|---|
| `c_gcc_dwarf4_O0.elf` | `gcc "$map" -gdwarf-4 -O0 -o c_gcc_dwarf4_O0.elf a.c b.c` |
| `c_gcc_dwarf5_O0.debug` | `gcc "$map" -gdwarf-5 -O0 -o c5.elf a.c b.c && objcopy --only-keep-debug c5.elf c_gcc_dwarf5_O0.debug` |
| `c_gcc_dwarf5_O2.debug` | `gcc "$map" -gdwarf-5 -O2 -o c5o2.elf a.c b.c && objcopy --only-keep-debug c5o2.elf c_gcc_dwarf5_O2.debug` |
| `c_gcc_dwarf5_dwarf64.debug` | `gcc "$map" -gdwarf-5 -gdwarf64 -O0 -o c64.elf a.c b.c && objcopy --only-keep-debug c64.elf c_gcc_dwarf5_dwarf64.debug` |
| `c_gcc_dwarf2_O0.debug` | `gcc "$map" -gdwarf-2 -gstrict-dwarf -O0 -o c2.elf a.c b.c && objcopy --only-keep-debug c2.elf c_gcc_dwarf2_O0.debug` |
| `c_clang_dwarf5_O0.debug` | `clang "$map" -gdwarf-5 -O0 -o cc5.elf a.c b.c && objcopy --only-keep-debug cc5.elf c_clang_dwarf5_O0.debug` |
| `c_clang_aarch64_dwarf5.debug` | `clang-18 --target=aarch64-linux-gnu -ffreestanding -nostdlib -fuse-ld=lld-18 -static "$map" -gdwarf-5 -O0 -Wl,--entry=main -o ca64.elf a.c b.c && llvm-objcopy-18 --only-keep-debug ca64.elf c_clang_aarch64_dwarf5.debug` |
| `c_clang_i386_dwarf3.debug` | `clang-18 --target=i386-linux-gnu -ffreestanding -nostdlib -fuse-ld=lld-18 -static "$map" -gdwarf-3 -O0 -Wl,--entry=main -o c386.elf a.c b.c && llvm-objcopy-18 --only-keep-debug c386.elf c_clang_i386_dwarf3.debug` |
| `cpp_gcc_dwarf5_O0.debug` | `g++ "$map" -gdwarf-5 -O0 -o p5.elf p.cpp && objcopy --only-keep-debug p5.elf cpp_gcc_dwarf5_O0.debug` |
| `cpp_gcc_dwarf4_types.debug` | `g++ "$map" -gdwarf-4 -fdebug-types-section -O0 -o p4t.elf p.cpp && objcopy --only-keep-debug p4t.elf cpp_gcc_dwarf4_types.debug` |
| `cpp_clang_dwarf5_types.debug` | `clang++ "$map" -gdwarf-5 -fdebug-types-section -O0 -o pc5t.elf p.cpp && objcopy --only-keep-debug pc5t.elf cpp_clang_dwarf5_types.debug` |
| `ranges_gcc_dwarf4_O2.debug` | `gcc "$map" -gdwarf-4 -O2 -o r4.elf ranges.c && objcopy --only-keep-debug r4.elf ranges_gcc_dwarf4_O2.debug` |
| `ranges_gcc_dwarf5_O2.debug` | `gcc "$map" -gdwarf-5 -O2 -o r5.elf ranges.c && objcopy --only-keep-debug r5.elf ranges_gcc_dwarf5_O2.debug` |
| `locals_gcc_dwarf5_O0.elf` | `gcc "$map" -gdwarf-5 -O0 -o locals_gcc_dwarf5_O0.elf locals.c` |
| `locals_gcc_O0_nodebug.elf` | `gcc "$map" -O0 -o locals_gcc_O0_nodebug.elf locals.c` |

What each covers:

- `locals.c`: whole executables (code included) for the automatic load of a
  binary's own DWARF by `decompile` (`tests/types.rs`, the MCP decompile
  test): frame-slot locals, a local array whose address and elements are
  passed, and the same program without `-g`.
- C fixtures: two compile units sharing `common.h` (structs, an anonymous union
  member, an anonymous struct type, bitfields, enums, typedefs, a 2-D array, a
  variadic function pointer, `const volatile`, globals through
  `DW_AT_specification`, a static local, a lexical block, a variadic function).
  GCC DWARF 2/4 and clang DWARF 3 describe bitfields with `DW_AT_bit_offset`,
  DWARF 5 with `DW_AT_data_bit_offset`. GCC uses `DW_OP_call_frame_cfa` frame
  bases (DWARF 2: location lists), clang `DW_OP_reg6`/`reg29`/`reg31`/`reg5`.
  DWARF 5 clang output uses `DW_FORM_strx*`, `DW_FORM_addrx` and
  `.debug_rnglists`; `-gdwarf64` gives 64-bit DWARF units.
- `-O2`: location lists, register locations and an inlined `helper` with no
  out-of-line copy.
- C++ fixtures: namespaces (`geo`, `geo::detail`, an anonymous namespace), a
  class with a vtable pointer and a static data member, inheritance, an enum
  class with an `unsigned char` base, bool and `long long` bitfields, template
  functions, a reference, `decltype(nullptr)` and a pointer to member.
  `-fdebug-types-section` puts the types in `.debug_types` (GCC, DWARF 4, with
  definitions outside their namespace linked by `DW_AT_specification`) or in
  DWARF 5 type units (clang), referenced with `DW_FORM_ref_sig8`.
- `ranges.c` at `-O2`: GCC splits `work` into hot and cold parts, so it has
  `DW_AT_ranges` (`.debug_ranges` for DWARF 4, `.debug_rnglists` for DWARF 5)
  whose first range, the entry, is above the cold part.

The facts the tests assert (sizes, offsets, bit positions, frame offsets,
registers, low/high pc) were read from `llvm-dwarfdump --debug-info` (and
`--debug-types`) output of these files.

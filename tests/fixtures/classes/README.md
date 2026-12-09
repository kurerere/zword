# C++ class recovery fixtures

`hier-gcc-O2` is a freestanding x86-64 ELF analysis fixture built with GCC 13.3
and GNU Binutils 2.42. Rebuild it from `hier.cpp` and the small local ELF
support file. The checked build used Ubuntu 24.04's x86-64 cross compiler on
an ARM64 host.

```sh
ELF_CXX=x86_64-linux-gnu-g++-13 \
ELF_CC=x86_64-linux-gnu-gcc-13 \
ELF_LD=x86_64-linux-gnu-ld \
  sh build-elf.sh /path/to/new-output
```

The build writes the fixture and a linker map. Its dynamic symbol and
relocation tables cover versioned exports, procedure linkage, and the three
named Itanium RTTI anchors. The link uses only the two compiled local objects.
This fixture is for analysis. It has no ELF interpreter or runtime library
dependency, and its RTTI imports are intentionally unresolved.

`build.sh` still produces the original GCC and Clang runtime-linked Linux
variants for analysis comparisons alongside the MSVC and Mach-O outputs.
Run that script with a separate output directory. The runtime-linked
`hier-gcc-O2` it produces is distinct from the checked freestanding fixture.
Use `build-mingw.sh` for the freestanding PE/Itanium fixture.

The tracked `hier-macho-O2.dylib` and `hier-msvc-O0.exe` rebuild byte for byte
with LLVM and LLD 18.1.3 on Ubuntu 24.04. `build.sh` pins the MSVC PE's original
COFF timestamp (`1795566245`) for reproducibility. Override it with
`MSVC_TIMESTAMP` only when building a new fixture identity. The tracked MinGW
binary has the expected freestanding imports and relocator, but exact byte
regeneration still needs the pinned MinGW POSIX C++ driver.

The 32-bit PE fixtures come from `build-i686.sh`: `hier-mingw-i686-O2.exe`
(MinGW GCC 13 for i686, Itanium typeinfo with 4-byte words bound by 32-bit
pseudo-relocations), `hier-msvc-i686-O2.exe` (Clang 18 with the i686 MSVC ABI
and LLD: MSVC RTTI with absolute 32-bit addresses and base relocations) and
`hier-msvc-i686-O2-fixed.exe` (the same link with a fixed base and no
relocation directory). The checked build used Ubuntu 24.04 on x86-64.

```sh
sh build-i686.sh /path/to/new-output
```

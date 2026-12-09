#!/bin/bash
# Build the 32-bit PE class-analysis fixtures on Linux: Itanium RTTI from
# MinGW GCC (i686) and MSVC RTTI from Clang's i686 MSVC ABI with LLD.
set -euo pipefail
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output_dir=${1:?usage: build-i686.sh OUTPUT_DIRECTORY}
llvm_bin=${LLVM_BIN:-/usr/lib/llvm-18/bin}
msvc_timestamp=${MSVC_TIMESTAMP:-1795566245}
mkdir -p -- "$output_dir"
output_dir=$(cd -- "$output_dir" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd -- "$scratch"
cp -- "$source_dir/hier.cpp" "$source_dir/msvc_support.c" .

# PE i386, Itanium ABI. As in build-mingw.sh, the three imported data
# symbols make the linker emit real MinGW pseudo-relocations (32-bit rows);
# the analysis tests only read the PE and no DLL is needed.
cat > fixture-rtti.def <<'DEF'
LIBRARY fixture-rtti.dll
EXPORTS
    _ZTVN10__cxxabiv117__class_type_infoE DATA
    _ZTVN10__cxxabiv120__si_class_type_infoE DATA
    _ZTVN10__cxxabiv121__vmi_class_type_infoE DATA
DEF
i686-w64-mingw32-dlltool --deterministic-libraries -d fixture-rtti.def -l fixture-rtti.a
printf '%s\n' 'void _pei386_runtime_relocator(void) {}' |
  i686-w64-mingw32-gcc -O2 -g0 -fno-ident -ffreestanding -x c -c - -o fixture-relocator.o
i686-w64-mingw32-g++ -O2 -g0 -fno-ident -fno-exceptions -ffreestanding \
  -DZW_FREESTANDING -c hier.cpp -o hier.o
i686-w64-mingw32-g++ -nostdlib \
  -Wl,--entry,_zw_entry,--subsystem,console,--enable-auto-import,--enable-runtime-pseudo-reloc,--no-insert-timestamp \
  -o hier-mingw-i686-O2.exe hier.o fixture-rtti.a fixture-relocator.o
cp -- hier-mingw-i686-O2.exe "$output_dir/"

# PE i386, MSVC ABI: RTTI with absolute 32-bit addresses and base
# relocations (a fixed-base variant has none).
"$llvm_bin/clang++" --target=i686-pc-windows-msvc -DZW_FREESTANDING \
  -fno-exceptions -O2 -c hier.cpp -o hier-msvc-i686.obj
"$llvm_bin/clang" --target=i686-pc-windows-msvc -c msvc_support.c -o msvc_support.obj
"$llvm_bin/lld-link" /entry:zw_entry /subsystem:console /nodefaultlib /safeseh:no \
  "/timestamp:$msvc_timestamp" \
  "/out:$output_dir/hier-msvc-i686-O2.exe" hier-msvc-i686.obj msvc_support.obj
"$llvm_bin/lld-link" /entry:zw_entry /subsystem:console /nodefaultlib /safeseh:no \
  /fixed /dynamicbase:no "/timestamp:$msvc_timestamp" \
  "/out:$output_dir/hier-msvc-i686-O2-fixed.exe" hier-msvc-i686.obj msvc_support.obj
ls -la -- "$output_dir"

"""Lays out a PE, ELF or Mach-O image the way the replay harness maps it.

Everything here is read from the file itself, never from a decompiler: the
loaded regions at their own addresses, import slots pointed at trap
addresses (one per import), base relocations and chained fixups applied,
symbol and export names, function starts from the format's own tables
(.pdata, symbol tables, LC_FUNCTION_STARTS), and the import each thunk, PLT
entry or stub forwards to. Python 3 standard library only."""
import bisect
import re
import struct

import layout as L

R, W, X = 1, 2, 4


class Image:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        self.pages = {}  # page address -> [bytearray, prot]
        self.dropped_pages = 0
        self.symbols = {}  # address -> name (functions and exports)
        # address -> every name the tables give it. Identical code folded by the
        # linker keeps one address and all its names (Mach-O `OUTLINED_FUNCTION_n`,
        # template instantiations); a tool may print any of them.
        self.names_at = {}
        # PE: this image's own exports by ordinal, and the module name its export
        # directory gives (lower case, no extension).
        self.export_ordinals = {}
        self.export_module = None
        self.data_symbols = {}  # address -> name (data objects)
        self.starts = set()  # function starts from the format's tables
        self.extents = {}  # start -> end where the format says
        self.slots = {}  # import slot address -> import name
        self.traps = {}  # trap address -> import name
        self.trap_of_name = {}
        self.auth = []  # (address, value, key, diversity, addr_div)
        self.data_imports = {}
        self.code = []  # (start, end) of executable ranges
        self.notes = []
        # PE control-flow guard pointers by the name both tools print for a
        # call through them (`_guard_dispatch_icall`): load configuration
        # fields GuardCFCheckFunctionPointer and GuardCFDispatchFunctionPointer.
        self.guard_slots = {}
        d = self.data
        if d[:2] == b"MZ":
            self.kind = "pe"
            self._pe()
        elif d[:4] == b"\x7fELF":
            self.kind = "elf"
            self._elf()
        elif d[:4] in (b"\xcf\xfa\xed\xfe",):
            self.kind = "macho"
            self._macho()
        else:
            raise ValueError("unknown image format")

    def _name(self, addr, name):
        """A function name the tables give addr: the first is `symbols[addr]`."""
        self.symbols.setdefault(addr, name)
        names = self.names_at.setdefault(addr, [])
        if name not in names:
            names.append(name)

    # ------------------------------------------------------------ memory
    def _put(self, addr, blob, prot):
        """Copies blob to addr in page-granular memory, uniting protections."""
        end = addr + len(blob)
        page = addr & ~(L.PAGE - 1)
        while page < max(end, addr + 1):
            if page < L.MIN_MAP:
                self.dropped_pages += 1
                page += L.PAGE
                continue
            entry = self.pages.setdefault(page, [bytearray(L.PAGE), 0])
            entry[1] |= prot
            lo = max(addr, page)
            hi = min(end, page + L.PAGE)
            if hi > lo:
                entry[0][lo - page:hi - page] = blob[lo - addr:hi - addr]
            page += L.PAGE

    def _reserve(self, addr, size, prot):
        self._put(addr, b"", prot)
        page = addr & ~(L.PAGE - 1)
        while page < addr + size:
            if page >= L.MIN_MAP:
                self.pages.setdefault(page, [bytearray(L.PAGE), 0])[1] |= prot
            page += L.PAGE

    def read(self, addr, size):
        out = bytearray()
        while size > 0:
            page = addr & ~(L.PAGE - 1)
            entry = self.pages.get(page)
            if entry is None:
                return None
            take = min(size, page + L.PAGE - addr)
            out += entry[0][addr - page:addr - page + take]
            addr += take
            size -= take
        return bytes(out)

    def write(self, addr, blob):
        for i, b in enumerate(blob):
            entry = self.pages.get((addr + i) & ~(L.PAGE - 1))
            if entry is not None:
                entry[0][(addr + i) & (L.PAGE - 1)] = b

    def read_any(self, addr, size):
        """Bytes at addr from memory, or from the file for a page the harness
        cannot map (below the lowest mappable address)."""
        got = self.read(addr, size)
        if got is not None:
            return got
        for vaddr, off, filesz in getattr(self, "segments", []):
            if vaddr <= addr and addr + size <= vaddr + filesz:
                return self.data[off + addr - vaddr:off + addr - vaddr + size]
        return None

    def in_code(self, addr):
        return any(lo <= addr < hi for lo, hi in self.code)

    def plt_entries(self):
        """Entries of .plt/.plt.sec/.plt.got that forward to an import."""
        out = []
        for lo, hi in getattr(self, "plt", []):
            for addr in range(lo, hi, 16):
                if self.forwards_to(addr):
                    out.append(addr)
        return out

    def u64(self, addr):
        b = self.read(addr, 8)
        return struct.unpack("<Q", b)[0] if b else None

    def mapped(self, addr):
        return (addr & ~(L.PAGE - 1)) in self.pages

    def executable(self, addr):
        e = self.pages.get(addr & ~(L.PAGE - 1))
        return bool(e and e[1] & X)

    def trap_for(self, name):
        if name not in self.trap_of_name:
            stride = 1 if self.arch == "x86_64" else 4
            index = len(self.trap_of_name) + 1  # slot 0 is the return trap
            if index * stride >= L.TRAP_LIMIT:
                raise ValueError("too many imports")
            addr = L.TRAP_BASE + index * stride
            self.trap_of_name[name] = addr
            self.traps[addr] = name
        return self.trap_of_name[name]

    def data_import(self, name, size):
        if name not in self.data_imports:
            used = sum(s for _, s in self.data_imports.values())
            size = min(max(size, 0x100), 0x1000)
            self.data_imports[name] = (L.DATA_IMPORT_BASE + used, size)
        return self.data_imports[name][0]

    def bind_slot(self, slot, name, data=False, size=0):
        self.slots[slot] = name
        target = self.data_import(name, size) if data else self.trap_for(name)
        self.write(slot, struct.pack("<Q", target))
        return target

    def regions(self):
        """Coalesced (address, size, prot, bytes) regions, trap page included."""
        out = []
        for page in sorted(self.pages):
            blob, prot = self.pages[page]
            prot = prot | R
            if out and out[-1][0] + out[-1][1] == page and out[-1][2] == prot:
                out[-1][1] += L.PAGE
                out[-1][3] += blob
            else:
                out.append([page, L.PAGE, prot, bytearray(blob)])
        size = L.TRAP_LIMIT  # every slot, the indirect-call target at the end included
        fill = b"\xcc" * size if self.arch == "x86_64" else struct.pack("<I", 0xD4200000) * (size // 4)
        out.append([L.TRAP_BASE, size, R | X, bytearray(fill)])
        used = sum(s for _, s in self.data_imports.values())
        if used:
            out.append([L.DATA_IMPORT_BASE, (used + L.PAGE - 1) & ~(L.PAGE - 1), R | W,
                        bytearray((used + L.PAGE - 1) & ~(L.PAGE - 1))])
        return out

    def write_image(self, path):
        regions = self.regions()
        parts = [struct.pack("<QQ", 0x313030474D49525A, len(regions))]
        for addr, size, prot, blob in regions:
            parts.append(struct.pack("<QQQ", addr, size, prot))
            parts.append(bytes(blob) + b"\0" * ((-len(blob)) % 8))
        parts.append(struct.pack("<Q", len(self.auth)))
        for row in self.auth:
            parts.append(struct.pack("<QQQQQ", *row))
        with open(path, "wb") as f:
            f.write(b"".join(parts))
        return regions

    # ---------------------------------------------------------------- PE
    def _pe(self):
        d = self.data
        e = struct.unpack_from("<I", d, 0x3C)[0]
        machine, nsec, _, _, _, optsize, _ = struct.unpack_from("<HHIIIHH", d, e + 4)
        if machine != 0x8664:
            raise ValueError(f"PE machine {machine:#x} not supported")
        self.arch = "x86_64"
        self.abi = L.ABI_MS
        opt = e + 24
        if struct.unpack_from("<H", d, opt)[0] != 0x20B:
            raise ValueError("not PE32+")
        base = struct.unpack_from("<Q", d, opt + 24)[0]
        self.base = base
        size_headers = struct.unpack_from("<I", d, opt + 60)[0]
        ndirs = struct.unpack_from("<I", d, opt + 108)[0]
        dirs = [struct.unpack_from("<II", d, opt + 112 + 8 * i) for i in range(min(ndirs, 16))]
        self._put(base, d[:size_headers], R)
        sec = opt + optsize
        self.sections = []
        for i in range(nsec):
            name, vsize, va, rawsize, rawptr = struct.unpack_from("<8sIIII", d, sec + 40 * i)
            chars = struct.unpack_from("<I", d, sec + 40 * i + 36)[0]
            prot = (R if chars & 0x40000000 else 0) | (W if chars & 0x80000000 else 0) | (X if chars & 0x20000000 else 0)
            size = max(vsize, 1)
            self._reserve(base + va, size, prot)
            self._put(base + va, d[rawptr:rawptr + min(rawsize, size)], prot)
            self.sections.append((name.rstrip(b"\0").decode("latin1"), base + va, size, prot))
            if prot & X:
                self.code.append((base + va, base + va + size))

        def rva_bytes(rva, size):
            return self.read(base + rva, size)

        def cstr(rva, limit=512):
            b = self.read(base + rva, limit) or b""
            return b.split(b"\0", 1)[0].decode("latin1")

        # Exports name functions of this image.
        if len(dirs) > 0 and dirs[0][0]:
            ed = rva_bytes(dirs[0][0], 40)
            module_rva, ordinal_base = struct.unpack_from("<II", ed, 12)
            nfunc, nnames, afunc, anames, aords = struct.unpack_from("<IIIII", ed, 20)
            funcs = struct.unpack("<%dI" % nfunc, rva_bytes(afunc, 4 * nfunc)) if nfunc else ()
            names = struct.unpack("<%dI" % nnames, rva_bytes(anames, 4 * nnames)) if nnames else ()
            ords = struct.unpack("<%dH" % nnames, rva_bytes(aords, 2 * nnames)) if nnames else ()
            lo, hi = dirs[0][0], dirs[0][0] + dirs[0][1]
            for name_rva, ordinal in zip(names, ords):
                if ordinal < len(funcs) and not (lo <= funcs[ordinal] < hi):
                    self._name(base + funcs[ordinal], cstr(name_rva))
                    self.starts.add(base + funcs[ordinal])
            # Every export has an ordinal, named or not; a forwarder (an RVA inside
            # the export directory) is not code of this image.
            self.export_module = module_id(cstr(module_rva)) if module_rva else None
            for index, rva in enumerate(funcs):
                if rva and not (lo <= rva < hi) and self.executable(base + rva):
                    self.export_ordinals[ordinal_base + index] = base + rva

        def bind_thunks(iat_rva, int_rva, dll):
            index = 0
            while index < 65536:
                slot = base + iat_rva + 8 * index
                entry = self.u64(base + (int_rva or iat_rva) + 8 * index)
                if not entry:
                    break
                if entry >> 63:
                    name = f"{dll}#{entry & 0xFFFF}"
                else:
                    name = cstr((entry & 0x7FFFFFFF) + 2)
                self.bind_slot(slot, name)
                index += 1

        if len(dirs) > 1 and dirs[1][0]:
            off = 0
            while off < 0x100000:
                desc = rva_bytes(dirs[1][0] + off, 20)
                if not desc:
                    break
                oft, _, _, name_rva, ft = struct.unpack("<IIIII", desc)
                if not (oft or ft):
                    break
                bind_thunks(ft, oft, cstr(name_rva).lower())
                off += 20
        if len(dirs) > 13 and dirs[13][0]:
            off = 0
            while off < 0x100000:
                desc = rva_bytes(dirs[13][0] + off, 32)
                if not desc:
                    break
                attrs, name_rva, _, iat, intab = struct.unpack_from("<IIIII", desc)
                if not name_rva:
                    break
                bind_thunks(iat, intab, cstr(name_rva).lower())
                off += 32
        # .pdata: function starts and extents of every non-leaf function.
        if len(dirs) > 3 and dirs[3][0]:
            blob = rva_bytes(dirs[3][0], dirs[3][1]) or b""
            for i in range(len(blob) // 12):
                begin, end, unwind = struct.unpack_from("<III", blob, 12 * i)
                if begin and end > begin:
                    self.starts.add(base + begin)
                    self.extents[base + begin] = max(self.extents.get(base + begin, 0), base + end)
        # IMAGE_LOAD_CONFIG_DIRECTORY64: its first field is its own size; the
        # guard check and dispatch function pointers are at 112 and 120.
        if len(dirs) > 10 and dirs[10][0]:
            config = rva_bytes(dirs[10][0], min(dirs[10][1], 256)) or b""
            size = struct.unpack_from("<I", config, 0)[0] if len(config) >= 4 else 0
            for offset, name in ((112, "_guard_check_icall"), (120, "_guard_dispatch_icall")):
                if offset + 8 <= min(size, len(config)):
                    slot = struct.unpack_from("<Q", config, offset)[0]
                    if slot:
                        self.guard_slots[name] = slot
        self.notes.append(f"PE32+ base {base:#x}, {len(self.slots)} import slots bound to traps")

    # --------------------------------------------------------------- ELF
    def _elf(self):
        d = self.data
        if d[4] != 2 or d[5] != 1:
            raise ValueError("only little-endian ELF64")
        machine = struct.unpack_from("<H", d, 18)[0]
        self.arch = {62: "x86_64", 183: "aarch64"}.get(machine)
        if not self.arch:
            raise ValueError(f"ELF machine {machine} not supported")
        self.abi = L.ABI_SYSV if self.arch == "x86_64" else L.ABI_A64
        phoff, shoff = struct.unpack_from("<QQ", d, 32)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<HHHHH", d, 54)
        self.base = None
        for i in range(phnum):
            ptype, flags, off, vaddr, _, filesz, memsz, _ = struct.unpack_from("<IIQQQQQQ", d, phoff + i * phentsize)
            if ptype != 1:
                continue
            prot = (R if flags & 4 else 0) | (W if flags & 2 else 0) | (X if flags & 1 else 0)
            self.base = vaddr if self.base is None else min(self.base, vaddr)
            self.segments = getattr(self, "segments", []) + [(vaddr, off, filesz)]
            self._reserve(vaddr, memsz, prot)
            self._put(vaddr, d[off:off + filesz], prot)
            if prot & X:
                self.code.append((vaddr, vaddr + memsz))
        sections = []
        for i in range(shnum):
            sections.append(struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize))
        names_off = sections[shstrndx][4] if shnum else 0

        def sname(s):
            return d[names_off + s[0]:d.index(b"\0", names_off + s[0])].decode("latin1")

        def symtab(sec):
            strsec = sections[sec[6]]
            out = []
            for j in range(sec[5] // 24):
                st_name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", d, sec[4] + 24 * j)
                s = d[strsec[4] + st_name:d.index(b"\0", strsec[4] + st_name)].decode("latin1")
                out.append((s.split("@", 1)[0], info & 15, shndx, value, size))
            return out

        dynsyms = []
        for s in sections:
            if s[1] in (2, 11):  # SYMTAB, DYNSYM
                table = symtab(s)
                if s[1] == 11:
                    dynsyms = table
                for name, typ, shndx, value, size in table:
                    if typ == 2 and shndx and value:
                        self._name(value, name)
                        self.starts.add(value)
                        if size:
                            self.extents[value] = value + size
                    elif typ == 1 and shndx and value:
                        self.data_symbols.setdefault(value, name)
        relative = {8: "x86", 1027: "a64"}
        for s in sections:
            if s[1] != 4:  # RELA
                continue
            table = symtab(sections[s[6]]) if s[6] and sections[s[6]][1] in (2, 11) else dynsyms
            for j in range(s[5] // 24):
                off, info, addend = struct.unpack_from("<QQq", d, s[4] + 24 * j)
                typ, sym = info & 0xFFFFFFFF, info >> 32
                if typ in relative:
                    self.write(off, struct.pack("<Q", addend & (2 ** 64 - 1)))
                elif typ in (6, 7, 1, 1025, 1026, 257):  # GLOB_DAT JUMP_SLOT 64
                    name, styp, shndx, value, size = table[sym] if sym < len(table) else ("?", 0, 0, 0, 0)
                    if shndx:
                        self.write(off, struct.pack("<Q", (value + addend) & (2 ** 64 - 1)))
                    else:
                        self.bind_slot(off, name, data=styp == 1, size=size)
                elif typ in (37, 1032):  # IRELATIVE: the resolver is not run
                    self.bind_slot(off, f"ifunc_{addend:x}")
        # PLT entries forward to their GOT slot.
        for s in sections:
            if sname(s) in (".plt", ".plt.sec", ".plt.got") and s[3]:
                self.plt = getattr(self, "plt", [])
                self.plt.append((s[3], s[3] + s[5]))
        for s in sections:
            if sname(s) == ".eh_frame" and s[1] != 8 and s[5]:
                self._fde_extents(eh_frame_fdes(d[s[4]:s[4] + s[5]], s[3]))
            elif sname(s) == ".gopclntab" and s[1] != 8 and s[5]:
                self._fde_extents(go_functab(d[s[4]:s[4] + s[5]]))
        self.notes.append(f"ELF {self.arch} lowest load {self.base:#x}; {self.dropped_pages} pages below {L.MIN_MAP:#x} not mapped")

    # ------------------------------------------------------------ Mach-O
    def _macho(self):
        d = self.data
        cputype, cpusub, filetype, ncmds, sizecmds, flags = struct.unpack_from("<iiIIII", d, 4)
        if cputype != 0x0100000C:
            raise ValueError("only arm64 Mach-O")
        self.arch = "aarch64"
        self.abi = L.ABI_A64
        self.arm64e = (cpusub & 0xFF) == 2
        off = 32
        segs, sects = [], []
        symtab = dysymtab = fixups = fstarts = None
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", d, off)
            if cmd == 0x19:
                segname = d[off + 8:off + 24].rstrip(b"\0").decode()
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _ = struct.unpack_from("<QQQQiiII", d, off + 24)
                segs.append((segname, vmaddr, vmsize, fileoff, filesize, initprot))
                for k in range(nsects):
                    so = off + 72 + 80 * k
                    sect = d[so:so + 16].rstrip(b"\0").decode()
                    addr, ssize, soff, _, _, _, sflags, r1, r2, _ = struct.unpack_from("<QQIIIIIIII", d, so + 32)
                    sects.append((segname, sect, addr, ssize, soff, sflags, r1, r2))
            elif cmd == 0x2:
                symtab = struct.unpack_from("<IIII", d, off + 8)
            elif cmd == 0xB:
                dysymtab = struct.unpack_from("<18I", d, off + 8)
            elif cmd == 0x80000034:
                fixups = struct.unpack_from("<II", d, off + 8)
            elif cmd == 0x26:
                fstarts = struct.unpack_from("<II", d, off + 8)
            off += size
        self.base = None
        for segname, vmaddr, vmsize, fileoff, filesize, prot in segs:
            if segname in ("__PAGEZERO", "__LINKEDIT") or not vmsize:
                continue
            if segname == "__TEXT":
                self.base = vmaddr
            self._reserve(vmaddr, vmsize, prot & 7)
            self._put(vmaddr, d[fileoff:fileoff + filesize], prot & 7)
            if prot & X:
                self.code.append((vmaddr, vmaddr + vmsize))
        names = []
        if symtab:
            symoff, nsyms, stroff, strsize = symtab
            for j in range(nsyms):
                strx, ntype, nsect, ndesc, value = struct.unpack_from("<IBBHQ", d, symoff + 16 * j)
                end = d.index(b"\0", stroff + strx)
                name = d[stroff + strx:end].decode("latin1")
                names.append(name)
                if ntype & 0xE == 0xE and value and not ntype & 0xE0:
                    # A page below the lowest mappable address is not in memory,
                    # but a call into it is still recorded: its symbols name
                    # functions like any other executable segment's.
                    if self.executable(value) or self.in_code(value):
                        self._name(value, name)
                    else:
                        self.data_symbols.setdefault(value, name)
        if dysymtab:
            indirectoff, nindirect = dysymtab[12], dysymtab[13]
            indirect = struct.unpack_from("<%dI" % nindirect, d, indirectoff) if nindirect else ()
            for segname, sect, addr, ssize, soff, sflags, r1, r2 in sects:
                typ = sflags & 0xFF
                if typ in (6, 7):  # non-lazy and lazy symbol pointers
                    for k in range(ssize // 8):
                        if r1 + k < len(indirect) and indirect[r1 + k] < len(names):
                            self.slots.setdefault(addr + 8 * k, names[indirect[r1 + k]])
        if fixups:
            self._chained(*fixups)
        # Bind every slot the indirect table or the fixups named.
        for slot, name in list(self.slots.items()):
            if slot not in self._bound:
                self.bind_slot(slot, name)
        if fstarts:
            blob = d[fstarts[0]:fstarts[0] + fstarts[1]]
            addr, i = self.base, 0
            while i < len(blob):
                value, shift = 0, 0
                while True:
                    b = blob[i]
                    i += 1
                    value |= (b & 0x7F) << shift
                    shift += 7
                    if b < 0x80:
                        break
                if value == 0:
                    break
                addr += value
                self.starts.add(addr)
        starts = sorted(self.starts)
        for a, b in zip(starts, starts[1:]):
            self.extents[a] = b
        for segname, sect, addr, ssize, soff, sflags, r1, r2 in sects:
            if sect == "__gopclntab" and ssize and soff:
                self._fde_extents(go_functab(d[soff:soff + ssize]), replace=True)
        self.starts |= {a for a in self.symbols if self.executable(a)}
        self.stubs = [(addr, addr + ssize, r2) for segname, sect, addr, ssize, soff, sflags, r1, r2 in sects
                      if sflags & 0xFF == 8]
        self.notes.append(f"Mach-O arm64{'e' if self.arm64e else ''} base {self.base:#x}; "
                          f"{len(self.slots)} import slots, {len(self.auth)} signed pointers")

    _bound = set()

    def _chained(self, dataoff, datasize):
        d = self.data
        self._bound = set()
        h = struct.unpack_from("<7I", d, dataoff)
        _, starts_off, imports_off, symbols_off, imports_count, imports_format, _ = h
        imports = []
        for k in range(imports_count):
            if imports_format == 1:
                raw = struct.unpack_from("<I", d, dataoff + imports_off + 4 * k)[0]
                name_off, addend = raw >> 9, 0
            elif imports_format == 2:
                raw, addend = struct.unpack_from("<Ii", d, dataoff + imports_off + 8 * k)
                name_off = raw >> 9
            else:
                raw, addend = struct.unpack_from("<QQ", d, dataoff + imports_off + 16 * k)
                name_off = raw >> 32
            p = dataoff + symbols_off + name_off
            imports.append((d[p:d.index(b"\0", p)].decode("latin1"), addend))
        sbase = dataoff + starts_off
        seg_count = struct.unpack_from("<I", d, sbase)[0]
        offsets = struct.unpack_from("<%dI" % seg_count, d, sbase + 4)
        for so in offsets:
            if not so:
                continue
            s = sbase + so
            size, page_size, fmt, seg_offset, max_valid, page_count = struct.unpack_from("<IHHQIH", d, s)
            pages = struct.unpack_from("<%dH" % page_count, d, s + 22)
            stride = 8 if fmt in (1, 9, 12) else 4
            for pi, start in enumerate(pages):
                if start == 0xFFFF or start & 0x8000:
                    continue
                at = self.base + seg_offset + pi * page_size + start
                for _ in range(100000):
                    raw = self.u64(at)
                    if raw is None:
                        break
                    nxt = self._fixup(at, raw, fmt, imports)
                    if not nxt:
                        break
                    at += nxt * stride

    def _fixup(self, at, raw, fmt, imports):
        if fmt in (1, 9, 12):
            auth, bind = raw >> 63, (raw >> 62) & 1
            nxt = (raw >> 51) & 0x7FF
            if bind:
                ordinal = raw & (0xFFFFFF if fmt == 12 else 0xFFFF)
                name = imports[ordinal][0] if ordinal < len(imports) else f"import_{ordinal}"
                target = self.bind_slot(at, name)
                self._bound.add(at)
                if auth:
                    self.auth.append((at, target, (raw >> 49) & 3, (raw >> 32) & 0xFFFF, (raw >> 48) & 1))
            elif auth:
                target = self.base + (raw & 0xFFFFFFFF)
                self.write(at, struct.pack("<Q", target))
                self.auth.append((at, target, (raw >> 49) & 3, (raw >> 32) & 0xFFFF, (raw >> 48) & 1))
            else:
                target = raw & 0x7FFFFFFFFFF
                high8 = (raw >> 43) & 0xFF
                if fmt != 1:
                    target += self.base
                self.write(at, struct.pack("<Q", target | (high8 << 56)))
            return nxt
        bind = raw >> 63
        nxt = (raw >> 51) & 0xFFF
        if bind:
            ordinal = raw & 0xFFFFFF
            name = imports[ordinal][0] if ordinal < len(imports) else f"import_{ordinal}"
            self.bind_slot(at, name)
            self._bound.add(at)
        else:
            target = raw & 0xFFFFFFFFF
            if fmt == 6:
                target += self.base
            self.write(at, struct.pack("<Q", target | (((raw >> 36) & 0xFF) << 56)))
        return nxt

    def _fde_extents(self, ranges, replace=False):
        """Function extents from a format table (start, end); a symbol's own
        size wins over it unless replace (Go's table over Mach-O function
        starts, which Go binaries do not separate per function)."""
        for start, end in ranges:
            if end > start and self.executable(start) and (replace or start not in self.extents):
                self.extents[start] = end

    def next_start(self, addr):
        """The next function start after addr that the format lists, or None."""
        if not hasattr(self, "_sorted_starts"):
            self._sorted_starts = sorted(set(self.starts) | set(self.extents))
        i = bisect.bisect_right(self._sorted_starts, addr)
        return self._sorted_starts[i] if i < len(self._sorted_starts) else None

    # ------------------------------------------------------- forwarders
    def jumps_through_rax(self, addr):
        """A trampoline whose whole body is `jmp rax` (the control-flow guard
        dispatch): a call to it is a call to the value in rax."""
        if self.arch != "x86_64":
            return False
        for _ in range(4):  # through direct jumps to the trampoline
            b = self.read(addr, 5) or b""
            if b[:2] == b"\xff\xe0" or b[:3] == b"\x48\xff\xe0":
                return True
            if b[:1] == b"\xe9" and len(b) == 5:
                addr = addr + 5 + struct.unpack("<i", b[1:5])[0]
            elif b[:1] == b"\xeb" and len(b) >= 2:
                addr = addr + 2 + struct.unpack("<b", b[1:2])[0]
            elif b[:2] == b"\xff\x25" and len(b) == 5:
                # jmp [rip+disp]: through a pointer the image itself holds
                # (the guard dispatch pointer), not an import slot.
                disp = struct.unpack("<i", (self.read(addr + 2, 4) or b"\0\0\0\0"))[0]
                slot = addr + 6 + disp
                if slot in self.slots:
                    return False
                addr = self.u64(slot) or 0
            else:
                return False
        return False

    # The Microsoft x64 stack probe, __chkstk (chkstk.asm), whole:
    # sub rsp,10h; mov [rsp],r10; mov [rsp+8],r11; xor r11,r11;
    # lea r10,[rsp+18h]; sub r10,rax; cmovb r10,r11; mov r11,gs:[10h];
    # cmp r10,r11; jae done; and r10w,0F000h; next: lea r11,[r11-1000h];
    # mov byte ptr [r11],0; cmp r10,r11; jne next; done: mov r10,[rsp];
    # mov r11,[rsp+8]; add rsp,10h; ret. The system libraries' form touches
    # each page with `test [r11],r11b` and loops with `jb next`.
    MSVC_X64_CHKSTK_HEAD = bytes.fromhex(
        "4883ec10" "4c891424" "4c895c2408" "4d33db" "4c8d542418" "4c2bd0" "4d0f42d3"
        "654c8b1c2510000000" "4d3bd3")
    MSVC_X64_CHKSTK_TAIL = bytes.fromhex("4c8b1424" "4c8b5c2408" "4883c410" "c3")
    MSVC_X64_CHKSTK = (
        MSVC_X64_CHKSTK_HEAD
        + bytes.fromhex("7316" "664181e200f0" "4d8d9b00f0ffff" "41c60300" "4d3bd3" "75f0")
        + MSVC_X64_CHKSTK_TAIL,
        MSVC_X64_CHKSTK_HEAD
        + bytes.fromhex("7315" "664181e200f0" "4d8d9b00f0ffff" "45841b" "4d3bd3" "72f1")
        + MSVC_X64_CHKSTK_TAIL,
    )

    def stack_probe(self, addr):
        """The Microsoft x64 stack probe, byte for byte: it is handed a size
        in rax, touches the stack pages down to rsp less that size, and
        returns with every register, rax included, as it found it. Its
        caller then subtracts rax from rsp."""
        if self.arch != "x86_64":
            return False
        return any((self.read(addr, len(probe)) or b"") == probe for probe in self.MSVC_X64_CHKSTK)

    def preserves_result(self, addr):
        """MSVC's __security_check_cookie (`cmp rcx, [rip+cookie]; jne`):
        it returns with rax as it found it, which its callers rely on. So
        does the stack probe (`stack_probe`), whose caller subtracts the rax
        it handed it from rsp."""
        if self.arch != "x86_64":
            return False
        b = self.read(addr, 10) or b""
        if b[:3] == b"\x48\x3b\x0d" and (b[7:8] == b"\x75" or b[7:9] == b"\xf2\x75"):
            return True
        return self.stack_probe(addr)

    def has_system_call(self, start, end):
        """Whether AArch64 code in [start, end) holds an svc, hvc or smc."""
        if self.arch != "aarch64":
            return False
        blob = self.read(start, max(0, min(end - start, 0x10000)) & ~3) or b""
        for (word,) in struct.iter_unpack("<I", blob):
            if word & 0xFFE0001C == 0xD4000000 and word & 3:
                return True
        return False

    def jump_thunk(self, addr):
        """Where a function whose whole body is one direct jump goes, else
        None: `jmp rel32` / `jmp rel8` (after an optional endbr64) on x86-64,
        `b imm26` on AArch64."""
        if self.arch == "x86_64":
            b = self.read_any(addr, 9) or b""
            if b.startswith(b"\xf3\x0f\x1e\xfa"):
                addr, b = addr + 4, b[4:]
            if len(b) >= 5 and b[0] == 0xE9:
                return addr + 5 + struct.unpack_from("<i", b, 1)[0]
            if len(b) >= 2 and b[0] == 0xEB:
                return addr + 2 + struct.unpack_from("<b", b, 1)[0]
            return None
        b = self.read(addr, 4)
        if not b or len(b) < 4:
            return None
        (word,) = struct.unpack("<I", b)
        if word & 0xFC000000 != 0x14000000:
            return None
        imm = word & 0x3FFFFFF
        if imm & (1 << 25):
            imm -= 1 << 26
        return addr + imm * 4

    def forwards_to(self, addr):
        """The import a thunk, PLT entry or stub at addr jumps to, if any."""
        if self.arch == "x86_64":
            b = self.read_any(addr, 16) or b""
            for prefix in (b"", b"\xf3\x0f\x1e\xfa", b"\xf3\x0f\x1e\xfa\xf2", b"\xf2", b"\x48"):
                if b.startswith(prefix + b"\xff\x25"):
                    n = len(prefix) + 6
                    disp = struct.unpack_from("<i", b, n - 4)[0]
                    slot = addr + n + disp
                    return self.slots.get(slot)
            return None
        b = self.read(addr, 16)
        if not b:
            return None
        w = struct.unpack("<4I", b)
        if w[0] & 0x9F000000 != 0x90000000:
            return None
        imm = ((w[0] >> 29) & 3) | (((w[0] >> 5) & 0x7FFFF) << 2)
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (addr & ~0xFFF) + (imm << 12)
        if w[1] & 0xFFC00000 == 0xF9400000:  # ldr x16, [x16, #imm]
            return self.slots.get(page + ((w[1] >> 10) & 0xFFF) * 8)
        if w[1] & 0xFFC00000 == 0x91000000:  # add x17, x17, #imm
            return self.slots.get(page + ((w[1] >> 10) & 0xFFF))
        return None


# ------------------------------------------------------ format tables
def _uleb(b, i):
    value = shift = 0
    while True:
        if i >= len(b):
            raise ValueError("truncated LEB128")
        c = b[i]
        i += 1
        value |= (c & 0x7F) << shift
        shift += 7
        if c < 0x80:
            return value, i


def _sleb(b, i):
    value = shift = 0
    while True:
        if i >= len(b):
            raise ValueError("truncated LEB128")
        c = b[i]
        i += 1
        value |= (c & 0x7F) << shift
        shift += 7
        if c < 0x80:
            if c & 0x40:
                value -= 1 << shift
            return value, i


def _encoded(b, i, enc, field_addr):
    """A DW_EH_PE-encoded pointer at b[i] (LSB 1.0, .eh_frame): value, next."""
    if enc == 0xFF:  # DW_EH_PE_omit
        return None, i
    fmt = enc & 0x0F
    if fmt == 0x00:
        v, n = struct.unpack_from("<Q", b, i)[0], i + 8
    elif fmt == 0x01:
        v, n = _uleb(b, i)
    elif fmt == 0x02:
        v, n = struct.unpack_from("<H", b, i)[0], i + 2
    elif fmt == 0x03:
        v, n = struct.unpack_from("<I", b, i)[0], i + 4
    elif fmt == 0x04:
        v, n = struct.unpack_from("<Q", b, i)[0], i + 8
    elif fmt == 0x09:
        v, n = _sleb(b, i)
    elif fmt == 0x0A:
        v, n = struct.unpack_from("<h", b, i)[0], i + 2
    elif fmt == 0x0B:
        v, n = struct.unpack_from("<i", b, i)[0], i + 4
    elif fmt == 0x0C:
        v, n = struct.unpack_from("<q", b, i)[0], i + 8
    else:
        raise ValueError(f"pointer encoding {enc:#x}")
    if enc & 0x70 == 0x10:  # DW_EH_PE_pcrel
        v += field_addr
    elif enc & 0x70 not in (0x00,):
        raise ValueError(f"pointer application {enc:#x}")
    return v & (2 ** 64 - 1), n


def eh_frame_fdes(blob, vaddr):
    """(pc_begin, pc_end) of every FDE in an .eh_frame section loaded at
    vaddr (Linux Standard Base Core, "Exception Frames"). Stops quietly at a
    record it cannot read: the table only bounds functions, it never adds
    behaviour."""
    out, cies, i = [], {}, 0
    try:
        while i + 4 <= len(blob):
            length = struct.unpack_from("<I", blob, i)[0]
            if length == 0:
                break
            head = 4
            if length == 0xFFFFFFFF:
                length = struct.unpack_from("<Q", blob, i + 4)[0]
                head = 12
            start, end = i + head, i + head + length
            if end > len(blob):
                break
            cie_id = struct.unpack_from("<I", blob, start)[0]
            if cie_id == 0:
                j = start + 5  # id, version
                version = blob[start + 4]
                k = blob.index(bytes(1), j)
                aug = blob[j:k].decode("latin1")
                j = k + 1
                _, j = _uleb(blob, j)
                _, j = _sleb(blob, j)
                if version == 1:
                    j += 1
                else:
                    _, j = _uleb(blob, j)
                enc = 0x00
                if aug.startswith("z"):
                    _, j = _uleb(blob, j)
                    for ch in aug[1:]:
                        if ch == "R":
                            enc = blob[j]
                            j += 1
                        elif ch == "L":
                            j += 1
                        elif ch == "P":
                            penc = blob[j]
                            _, j = _encoded(blob, j + 1, penc & 0x7F, vaddr + j + 1)
                        elif ch in "SBG":
                            continue
                        else:
                            break
                cies[i] = enc
            else:
                cie = start - cie_id
                enc = cies.get(cie)
                if enc is not None:
                    j = start + 4
                    begin, j = _encoded(blob, j, enc, vaddr + j)
                    size, j = _encoded(blob, j, enc & 0x0F, vaddr + j)
                    if begin and size:
                        out.append((begin, begin + size))
            i = end
    except (ValueError, struct.error, IndexError):
        pass
    return out


def go_functab(blob):
    """(entry, end) of every function in a Go 1.18+ pclntab (runtime/symtab.go,
    pcHeader and functab): the table lists nfunc entry offsets from
    textStart, then one more for the end of the text."""
    if len(blob) < 72:
        return []
    magic = struct.unpack_from("<I", blob, 0)[0]
    if magic not in (0xFFFFFFF0, 0xFFFFFFF1) or blob[7] != 8:
        return []
    nfunc, _, text_start = struct.unpack_from("<QQQ", blob, 8)
    pcln = struct.unpack_from("<Q", blob, 64)[0]
    if nfunc > 10_000_000 or pcln + 8 * (nfunc + 1) > len(blob):
        return []
    offs = [struct.unpack_from("<I", blob, pcln + 8 * k)[0] for k in range(nfunc + 1)]
    return [(text_start + a, text_start + b) for a, b in zip(offs, offs[1:]) if b > a]


SANITIZE = re.compile(r"[^A-Za-z0-9_]")


def sanitize(name):
    """A symbol name as a C identifier: what both decompilers print for it."""
    name = name.split("@", 1)[0]
    return SANITIZE.sub("_", name)


def merged(name):
    """A symbol name as a C identifier whose runs of other characters are one `_`
    each, with none left at the end unless the name ends with one: the other
    spelling a tool may print (`-[Foo bar:baz:]` as `_Foo_bar_baz`,
    `objc_msgSend$isKindOfClass:` as `objc_msgSend_isKindOfClass`). `::` between
    the parts of a qualified name and a destructor's `~` are kept and then
    spelled as `sanitize` spells them."""
    out, i = "", 0
    while i < len(name):
        c = name[i]
        if c == "_" or (c.isascii() and c.isalnum()):
            out += c
        elif c == ":" and name[i + 1:i + 2] == ":" and out and not out.endswith(":") and i + 2 < len(name):
            out += "::"
            i += 1
        elif c == "~" and (not out or out.endswith("::")):
            out += "~"
        elif not out.endswith("_"):
            out += "_"
        i += 1
    out = out.rstrip(":")
    while len(out) > 1 and out.endswith("_") and not name.endswith("_"):
        out = out[:-1]
    return SANITIZE.sub("_", out)


def module_id(dll):
    """A library's name as tools spell it in an ordinal import's name: lower case,
    without its extension, every other character `_` (`Windows.Storage.dll` is
    `windows_storage`, `api-ms-win-core-com-l1-1-0.dll` is
    `api_ms_win_core_com_l1_1_0`)."""
    stem = re.sub(r"\.(?:dll|exe|drv|ocx|cpl|sys)$", "", dll.lower())
    return SANITIZE.sub("_", stem)

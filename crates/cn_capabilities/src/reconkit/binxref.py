"""Cross-binary symbol xref: who calls/uses functions across .so/.ko boundaries.

A function in 1.so can be used by 2.so. The link lives in each ELF's dynamic symbol
table (.dynsym): 1.so EXPORTS it (defined, global), 2.so IMPORTS it (undefined).
So "what 2.so wants from 1.so" = 2.so.imports  intersect  1.so.exports.

Statically-linked/vendored code has no symbol link -- match those by content via the
`diff` lens, not here.

Pure-Python ELF64 parser (no pyelftools/readelf dependency) so the tool is self-contained.
This is a LOADER-class module: it is the only place that parses ELF files.
"""
import os, glob, struct, collections

# ELF constants
SHT_SYMTAB, SHT_DYNSYM = 2, 11
STT_FUNC = 2
STB_LOCAL = 0
SHN_UNDEF = 0


def _read_elf(path):
    with open(path, "rb") as f:
        d = f.read()
    if d[:4] != b"\x7fELF":
        return None
    is64 = d[4] == 2
    le = "<" if d[5] == 1 else ">"
    if not is64:
        return None                                  # all our targets are aarch64 ELF64
    e_shoff, = struct.unpack_from(le + "Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(le + "HHH", d, 0x3a)
    secs = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        if base + 64 > len(d):
            break
        name, typ, flags, addr, off, size, link, info, align, entsize = \
            struct.unpack_from(le + "IIQQQQIIQQ", d, base)
        secs.append(dict(name=name, type=typ, off=off, size=size, link=link, entsize=entsize))
    return dict(data=d, le=le, secs=secs)


def symbols(path):
    """Return (exports, imports) sets of FUNC symbol names for one ELF.
       exports = defined global/weak functions this binary offers.
       imports = undefined functions this binary needs from elsewhere."""
    elf = _read_elf(path)
    if not elf:
        return set(), set()
    d, le, secs = elf["data"], elf["le"], elf["secs"]
    exp, imp = set(), set()
    for s in secs:
        if s["type"] not in (SHT_DYNSYM, SHT_SYMTAB) or not s["entsize"]:
            continue
        strtab = secs[s["link"]] if s["link"] < len(secs) else None
        if not strtab:
            continue
        stroff, strsize = strtab["off"], strtab["size"]
        n = s["size"] // s["entsize"]
        for i in range(n):
            base = s["off"] + i * s["entsize"]
            st_name, st_info, st_other, st_shndx, st_value, st_size = \
                struct.unpack_from(le + "IBBHQQ", d, base)
            if st_name == 0:
                continue
            end = d.find(b"\x00", stroff + st_name, stroff + strsize)
            nm = d[stroff + st_name:end].decode("latin1")
            if not nm:
                continue
            typ = st_info & 0xf
            bind = st_info >> 4
            if typ != STT_FUNC:
                continue
            if st_shndx == SHN_UNDEF:
                imp.add(nm)
            elif bind != STB_LOCAL:
                exp.add(nm)
    # a defined symbol is never also "imported"
    return exp, imp - exp


def scan_dir(directory, exts=(".so", ".ko")):
    """{binary_path: (exports, imports)} for every ELF in a directory (recursive)."""
    out = {}
    for ext in exts:
        for p in glob.glob(os.path.join(directory, "**", "*" + ext), recursive=True):
            exp, imp = symbols(p)
            if exp or imp:
                out[p] = (exp, imp)
    return out


def build_edges(scan):
    """List of (consumer, provider, shared_funcs) where consumer imports funcs that
    provider exports. This is the cross-binary 'who-needs-whom' graph."""
    prov = [(p, e) for p, (e, _) in scan.items()]
    edges = []
    for cpath, (_, cimp) in scan.items():
        for ppath, pexp in prov:
            if ppath == cpath:
                continue
            shared = cimp & pexp
            if shared:
                edges.append((cpath, ppath, shared))
    return edges


def who_has(scan, symbol):
    """For a given function name, which binaries export it and which import it."""
    exporters = [p for p, (e, _) in scan.items() if symbol in e]
    importers = [p for p, (_, i) in scan.items() if symbol in i]
    return exporters, importers

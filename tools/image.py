"""Shared access to an original binary in Bin/ and its PDB index (work/index/<file name>.csv): thin over the Rust
engine's image (tools/c2rs/crates/toolchain/src/image.rs).

Image(name)       name is the file stem, e.g. "cl", "c2", "c1xx", "link" (c2: the c2.dll of the build C2_BUILD names)
  .read(va, n)    bytes at a VA
  .func(key)      index row for a VA (int) or an exact mangled symbol (str); None if absent
  .relocs         set of VAs covered by base relocations (DLLs have them; the exes don't)
  .reloc_mask(va, n)  offsets in [0, n) whose bytes a base relocation (or, without .reloc, an image-address
                  displacement/immediate operand) covers: the bytes an object file leaves as relocations
  .rows .by_va .by_sym .starts .imports .data (the bytes in memory) .pe (pefile's): read when first asked for
"""
import os

import engine

ROOT = engine.ROOT


def _by_va(img):
    out = {}
    for r in img.rows:
        out.setdefault(r["va"], r)
    return out


def _by_sym(img):
    import c2build
    return c2build.by_symbol(img.rows)     # a table row also under its PDB name


def _pe(img):
    import pefile
    return pefile.PE(img.path, fast_load=True)


def _data(img):
    import pemem
    return pemem.mapped(img.pe)


class Image:
    _LAZY = {"sparse": lambda s: s._native.sparse, "text_bounds": lambda s: s._native.text_bounds(),
             "rows": lambda s: s._native.rows(), "imports": lambda s: s._native.imports(), "relocs": lambda s: s._native.relocs(),
             "by_va": _by_va, "by_sym": _by_sym, "starts": lambda s: sorted(s.by_va), "pe": _pe, "data": _data}

    def __init__(self, name, native=None):
        self._native = native or engine.toolchain().image(name)
        self.path, self.name = self._native.path, self._native.name
        self.base, self.size = self._native.base, self._native.size

    def __getattr__(self, k):              # (only names that are not set yet come here)
        f = Image._LAZY.get(k)
        if f is None or k != "data" and "_native" not in self.__dict__:
            raise AttributeError(k)
        v = f(self)
        self.__dict__[k] = v
        if k == "relocs":
            self.__dict__["_own"] = v      # not replaced by a tool: the engine has them too
        return v

    def __getstate__(self):                # (another process opens it again)
        return {k: v for k, v in self.__dict__.items() if k not in ("_native", "pe", "_own")}

    def __setstate__(self, d):
        self.__dict__.update(d)
        if "path" in d:
            self._native = engine.toolchain().image(d["name"])

    def name_at(self, va):
        """Symbol or import name at a VA, else None."""
        r = self.by_va.get(va)
        return r["symbol"] if r else self.imports.get(va)

    def _relocs(self):
        d = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        return engine.engine().relocations(bytes(self.data[d.VirtualAddress:d.VirtualAddress + d.Size]), self.base)

    def read(self, va, n):
        if "_native" in self.__dict__ and va >= self.base and n >= 0:
            return self._native.read(va, n)
        o = va - self.base
        return bytes(self.data[o:o + n])

    def func(self, key):
        """The row of a VA or a name. In a build whose PDB has C++ names (cl 15.00: ?Color@@YIXPAUtagFUNC@@@Z) the 14.00
        spelling (@Color@4, _Name) is accepted too, when exactly one function has that base name."""
        if isinstance(key, int):
            return self.by_va.get(key)
        k = self._native.named(key)
        return None if k is None else self.rows[k]

    def in_image(self, v):
        return self.base <= v < self.base + self.size

    def reloc_mask(self, va, n):
        if not self.relocs:
            return engine.engine().address_operands(self.read(va, n), self.base, self.base + self.size)
        if self.relocs is self.__dict__.get("_own"):
            return self._native.reloc_mask(va, n)
        return engine.engine().reloc_mask({k for k in range(va - 3, va + n) if k in self.relocs}, va, n)

    def paired_mask(self, va, n, mine, rmask):
        """reloc_mask(va, n), widened against our code `mine` whose relocated byte offsets are `rmask` (an .obj's
        relocations, or a linked image's .reloc). Without a .reloc table the original's mask is only a guess from
        image-address operands: an original instruction is then treated as relocated when it holds an image address and
        ours has a relocated instruction of the same masked shape, and a run of two or more image-address dwords (a jump
        table) when ours has a run of relocated dwords. With a real .reloc table the plain mask is returned.
        docs/c2/tracer.md (checker trap)."""
        m = self.reloc_mask(va, n)
        if self.relocs or not rmask:
            return m
        return engine.engine().paired_mask(self.read(va, n), va, m, bytes(mine), {x for x in rmask if x >= 0},
                                           self.base, self.base + self.size)


def find_binary(name):
    """Bin/ file by full name (c2.dll) or by stem (c2) when the stem is unique (vcbuild needs .exe or .dll)."""
    return engine.toolchain().find_binary(name)

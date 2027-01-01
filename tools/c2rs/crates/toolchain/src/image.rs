//! An original binary (Bin/, or another build's c2.dll) and its index of functions.
use crate::builds::{Build, Hex};
use crate::error::{io, refused, Error, Result};
use crate::paths::{basename, is_file, join, list};
use crate::workspace::Workspace;
use iced_x86::{Decoder, DecoderOptions, Instruction};
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RowKind {
    Function,
    /// an address inside a function that the build table allows hooks at
    Probe,
    /// code of a function away from its entry
    Chunk,
    /// a bare address of a build whose functions are not all known
    Address,
    /// what an index file says otherwise (`static`, `none`)
    Other(String),
}

impl RowKind {
    pub fn name(&self) -> &str {
        match self {
            RowKind::Function => "function",
            RowKind::Probe => "probe",
            RowKind::Chunk => "chunk",
            RowKind::Address => "address",
            RowKind::Other(s) => s,
        }
    }
    fn of(s: &str) -> RowKind {
        match s {
            "function" => RowKind::Function,
            "probe" => RowKind::Probe,
            "chunk" => RowKind::Chunk,
            "address" => RowKind::Address,
            _ => RowKind::Other(s.into()),
        }
    }
}

/// What an index file says of where a function came from.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Origin {
    pub size_src: String,
    pub module: String,
    pub obj: String,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Row {
    pub va: u32,
    pub size: u32,
    pub symbol: String,
    pub kind: RowKind,
    /// a build table's row whose PDB name is another
    pub pdb: Option<String>,
    /// a row of an index file
    pub origin: Option<Origin>,
}

impl Row {
    fn table(va: u32, size: u32, symbol: &str, kind: RowKind) -> Row {
        Row { va, size, symbol: symbol.into(), kind, pdb: None, origin: None }
    }
    pub fn end(&self) -> u32 {
        self.va.wrapping_add(self.size)
    }
}

/// A PE file as it lies in memory.
pub struct Pe {
    pub base: u32,
    pub size: u32,
    data: Vec<u8>,
    relocs: (u32, u32),
    imports: u32,
}

fn le(b: &[u8], o: usize, n: usize) -> Option<u32> {
    b.get(o..o.checked_add(n)?).map(|x| x.iter().rev().fold(0, |a, c| a << 8 | *c as u32))
}

impl Pe {
    pub fn parse(d: &[u8]) -> Option<Pe> {
        let h = le(d, 0x3c, 4)? as usize;
        if d.get(..2)? != b"MZ" || d.get(h..h + 4)? != b"PE\0\0" {
            return None;
        }
        let opt = h + 24;
        let plus = le(d, opt, 2)? == 0x20b;
        let base = le(d, opt + if plus { 24 } else { 28 }, 4)?;
        let head = le(d, opt + 60, 4)? as usize;
        let mut data = d.get(..head.min(d.len()))?.to_vec();
        let table = opt + le(d, h + 20, 2)? as usize;
        for k in 0..le(d, h + 6, 2)? as usize {
            let s = table + 40 * k;
            let (va, rsize, raw) = (le(d, s + 12, 4)? as usize, le(d, s + 16, 4)? as usize, le(d, s + 20, 4)? as usize / 0x200 * 0x200);
            let bytes = d.get(raw..raw.checked_add(rsize)?.min(d.len())).unwrap_or(&[]);
            if bytes.is_empty() || va >= 0x1000_0000 {
                continue;
            }
            if data.len() < va + bytes.len() {
                data.resize(va + bytes.len(), 0);
            }
            data[va..va + bytes.len()].copy_from_slice(bytes);
        }
        let dir = |k: usize| {
            let o = opt + if plus { 112 } else { 96 } + 8 * k;
            le(d, o, 4).zip(le(d, o + 4, 4)).unwrap_or((0, 0))
        };
        Some(Pe { base, size: le(d, opt + 56, 4)?, data, relocs: dir(5), imports: dir(1).0 })
    }

    /// n bytes at va; fewer where the image ends.
    pub fn read(&self, va: u32, n: usize) -> &[u8] {
        let Some(o) = va.checked_sub(self.base).map(|o| (o as usize).min(self.data.len())) else { return &[] };
        &self.data[o..(o + n).min(self.data.len())]
    }

    pub fn contains(&self, v: u32) -> bool {
        v.checked_sub(self.base).is_some_and(|o| o < self.size)
    }

    /// The addresses base relocations cover.
    pub fn relocs(&self) -> BTreeSet<u32> {
        let (rva, size) = self.relocs;
        relocations(self.read(self.base.wrapping_add(rva), size as usize), self.base)
    }

    /// {address of the slot: `dll!name`}
    pub fn imports(&self) -> HashMap<u32, String> {
        let mut out = HashMap::new();
        if self.imports == 0 {
            return out;
        }
        let word = |rva: u32| le(&self.data, rva as usize, 4).unwrap_or(0);
        let text = |rva: u32| {
            let b = self.data.get(rva as usize..).unwrap_or(&[]);
            b.iter().take_while(|c| **c != 0).take(4096).map(|c| *c as char).collect::<String>()
        };
        for d in (self.imports..).step_by(20).take(4096) {
            let (names, dll, slots) = (word(d), word(d + 12), word(d + 16));
            if dll == 0 || slots == 0 {
                break;
            }
            let dll = text(dll).to_lowercase();
            let dll = dll.rsplit_once('.').map_or(&dll[..], |(a, _)| a);
            for k in 0..65536u32 {
                let v = word(if names != 0 { names } else { slots } + 4 * k);
                if v == 0 {
                    break;
                }
                let name = if v & 0x8000_0000 != 0 { ordinal_name(dll, v & 0xffff) } else { text(v + 2) };
                out.insert(self.base.wrapping_add(slots + 4 * k), format!("{}!{}", dll, name));
            }
        }
        out
    }

    /// The instructions of [va, va + n), up to one that is none.
    pub fn decode(&self, va: u32, n: usize) -> impl Iterator<Item = Instruction> + '_ {
        decode(self.read(va, n), va)
    }
}

/// An import by number: its name for the oleaut32 functions the compilers use, else `ordN`.
fn ordinal_name(dll: &str, n: u32) -> String {
    let name = match (dll, n) {
        ("oleaut32", 2) => "SysAllocString",
        ("oleaut32", 4) => "SysAllocStringLen",
        ("oleaut32", 6) => "SysFreeString",
        ("oleaut32", 7) => "SysStringLen",
        ("oleaut32", 8) => "VariantInit",
        ("oleaut32", 9) => "VariantClear",
        _ => return format!("ord{}", n),
    };
    name.to_string()
}

/// The instructions of 32-bit code that lies at va, up to bytes that are none.
pub fn decode(code: &[u8], va: u32) -> impl Iterator<Item = Instruction> + '_ {
    let mut d = Decoder::with_ip(32, code, va as u64, DecoderOptions::NONE);
    std::iter::from_fn(move || d.can_decode().then(|| d.decode()).filter(|i| !i.is_invalid()))
}

/// The addresses a .reloc section's bytes cover (32-bit absolute ones).
pub fn relocations(raw: &[u8], base: u32) -> BTreeSet<u32> {
    let (mut out, mut o) = (BTreeSet::new(), 0);
    while let Some((page, size)) = le(raw, o, 4).zip(le(raw, o + 4, 4)).filter(|(_, n)| *n >= 8) {
        for k in 0..(size as usize - 8) / 2 {
            let Some(e) = le(raw, o + 8 + 2 * k, 2) else { break };
            if e >> 12 == 3 {
                out.insert(base.wrapping_add(page).wrapping_add(e & 0xfff));
            }
        }
        o += size as usize;
    }
    out
}

/// The offsets of code whose bytes an address operand covers, for an image without a .reloc table: a 4-byte
/// displacement or immediate inside [lo, hi).
pub fn address_operands(code: &[u8], lo: u32, hi: u64) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    let mut d = Decoder::with_ip(32, code, 0, DecoderOptions::NONE);
    while d.can_decode() {
        let i = d.decode();
        if i.is_invalid() {
            break;
        }
        let c = d.get_constant_offsets(&i);
        for (has, at, size) in [
            (c.has_displacement(), c.displacement_offset(), c.displacement_size()),
            (c.has_immediate(), c.immediate_offset(), c.immediate_size()),
        ] {
            let at = i.ip() as usize + at;
            if has && size == 4 && le(code, at, 4).is_some_and(|v| lo <= v && (v as u64) < hi) {
                out.extend(at..at + 4);
            }
        }
    }
    out
}

/// The mask of the original's code `theirs` (at va, `mask` its own address operands), widened against our code `mine`
/// whose relocated bytes are `relocated`. Without a .reloc table the original's mask is only a guess, and masking our
/// side but not theirs makes the same relocation look different: each case of a switch that jumps into a shared block,
/// a jump table no disassembly reaches. So an original instruction counts as relocated when it holds an address of the
/// image and ours has a relocated instruction of the same masked shape, and a run of two or more addresses (a jump
/// table) when ours has a run of relocated words.
pub fn paired_mask(theirs: &[u8], va: u32, mask: &BTreeSet<usize>, mine: &[u8], relocated: &BTreeSet<usize>, lo: u32, hi: u64) -> BTreeSet<usize> {
    let mut m = mask.clone();
    if relocated.is_empty() {
        return m;
    }
    let sweep = |code: &[u8]| {
        // a linear sweep that steps over bytes that are no instruction
        let (mut out, mut pos) = (vec![], 0);
        while pos < code.len() {
            let mut d = Decoder::with_ip(32, &code[pos..code.len().min(pos + 16)], 0, DecoderOptions::NONE);
            let i = d.decode();
            let k = if i.is_invalid() { 1 } else { i.len() };
            out.push((pos, k));
            pos += k;
        }
        out
    };
    let shape = |code: &[u8], pos: usize, k: usize, hidden: &dyn Fn(usize) -> bool| -> Vec<u8> {
        (pos..pos + k).map(|x| if hidden(x) { 0 } else { code[x] }).collect()
    };
    let shapes: BTreeSet<Vec<u8>> = sweep(mine).into_iter().filter(|(p, k)| (*p..p + k).any(|x| relocated.contains(&x)))
        .map(|(p, k)| shape(mine, p, k, &|x| relocated.contains(&x))).collect();
    if shapes.is_empty() {
        return m;
    }
    let n = theirs.len();
    let address = |o: usize| le(theirs, o, 4).is_some_and(|v| lo <= v && (v as u64) < hi);
    for (pos, k) in sweep(theirs) {
        let (mut win, mut j) = (BTreeSet::new(), 0);
        while j + 4 <= k {
            if address(pos + j) {
                win.extend(pos + j..pos + j + 4);
                j += 4;
            } else {
                j += 1;
            }
        }
        if !win.is_subset(&m) && shapes.contains(&shape(theirs, pos, k, &|x| win.contains(&x) || m.contains(&x))) {
            m.extend(win);
        }
    }
    if relocated.iter().any(|x| (0..8).all(|d| relocated.contains(&(x + d)))) {
        let mut o = (va.wrapping_neg() % 4) as usize;
        while o + 8 <= n {
            if address(o) && address(o + 4) {
                while address(o) {
                    m.extend(o..o + 4);
                    o += 4;
                }
            } else {
                o += 4;
            }
        }
    }
    m
}

/// The mask of n bytes at va that `relocs` covers.
pub fn reloc_mask(relocs: &BTreeSet<u32>, va: u32, n: usize) -> BTreeSet<usize> {
    relocs.range(va.saturating_sub(3)..va.saturating_add(n as u32)).flat_map(|r| {
        let k = *r as i64 - va as i64;
        (k..k + 4).filter(|x| 0 <= *x && *x < n as i64).map(|x| x as usize).collect::<Vec<_>>()
    }).collect()
}

/// The functions of an image by address and by name.
#[derive(Default)]
pub struct Index {
    pub rows: Vec<Row>,
    by_va: HashMap<u32, usize>,
    by_sym: HashMap<String, usize>,
    starts: Vec<u32>,
    cpp_names: bool,
}

impl Index {
    pub fn new(rows: Vec<Row>) -> Index {
        let mut x = Index::default();
        for (k, r) in rows.iter().enumerate() {
            x.by_va.entry(r.va).or_insert(k);
            x.by_sym.entry(r.symbol.clone()).or_insert(k);
        }
        for (k, r) in rows.iter().enumerate() {
            if let Some(p) = &r.pdb {
                x.by_sym.entry(p.clone()).or_insert(k); // a table row also under its PDB name
            }
        }
        x.starts = x.by_va.keys().copied().collect();
        x.starts.sort_unstable();
        x.cpp_names = x.by_sym.keys().any(|k| k.starts_with('?'));
        x.rows = rows;
        x
    }

    pub fn starts(&self) -> &[u32] {
        &self.starts
    }

    pub fn at(&self, va: u32) -> Option<&Row> {
        self.by_va.get(&va).map(|k| &self.rows[*k])
    }

    /// The last row that starts at or before va.
    pub fn before(&self, va: u32) -> Option<&Row> {
        let k = self.starts.partition_point(|s| *s <= va);
        self.at(*self.starts.get(k.checked_sub(1)?)?)
    }

    /// A function by its exact name. In a build whose names are C++ (`?Color@@YIXPAUtagFUNC@@@Z`) the 14.00 spelling
    /// (`@Color@4`, `_Name`) also finds it, when exactly one function has that base name.
    pub fn named(&self, key: &str) -> Option<&Row> {
        if let Some(k) = self.by_sym.get(key) {
            return Some(&self.rows[*k]);
        }
        if !key.starts_with(['@', '_']) || !self.cpp_names {
            return None;
        }
        let pre = format!("?{}@@Y", key[1..].split('@').next().unwrap_or(""));
        let mut hit: Option<&Row> = None;
        for (_, k) in self.by_sym.iter().filter(|(s, _)| s.starts_with(&pre)) {
            let r = &self.rows[*k];
            if hit.is_some_and(|h| h.va != r.va) {
                return None;
            }
            hit = Some(r);
        }
        hit
    }
}

/// A build table's rows: its functions, icount's passes, probes and chunks, then the build's full index if there is one.
pub fn table_rows(ws: &Workspace, b: &Build) -> Result<Vec<Row>> {
    let Some(t) = &b.table else { return Ok(vec![]) };
    let base = t.image_base.0;
    let (mut rows, mut seen) = (vec![], std::collections::HashSet::new());
    for (sym, f) in &t.functions {
        let Some(Hex(rva)) = f.rva else { return refused(format!("tools/c2builds/{}.json: {}: no address", b.id, sym)) };
        let mut r = Row::table(base + rva, f.size, sym, RowKind::Function);
        r.pdb = Some(f.how.clone()).filter(|h| h.starts_with('?') && h != sym);
        seen.insert(r.va);
        rows.push(r);
    }
    for (name, v) in &t.icount_passes {
        // (the pass hooks of a build without a PDB: function starts, whatever a loose index row says)
        let rva: Hex = v.split_whitespace().next().unwrap_or("").parse().map_err(|e| Error::Refused(format!("tools/c2builds/{}.json: icount_passes {}: {}", b.id, name, e)))?;
        if seen.insert(base + rva.0) {
            rows.push(Row::table(base + rva.0, 16, &format!("icount:{}", name), RowKind::Function));
        }
    }
    for (Hex(va), label) in &t.probes {
        rows.push(Row::table(*va, 16, label, RowKind::Probe));
        seen.insert(*va);
    }
    for (sym, runs) in &t.chunks {
        for (Hex(rva), size) in runs {
            if seen.insert(base + rva) {
                rows.push(Row::table(base + rva, *size, sym, RowKind::Chunk));
            }
        }
    }
    let more = ws.path(&format!("work/index/{}/c2.dll.csv", b.id));
    if is_file(&more) {
        rows.extend(read_index(&more)?.into_iter().filter(|r| !seen.contains(&r.va)));
    }
    Ok(rows)
}

/// An index file (tools/pdbindex.py): va, size, size_src, module, obj, flags, symbol by the names of its first line.
pub fn read_index(path: &str) -> Result<Vec<Row>> {
    let text = crate::paths::lossy(io(path, std::fs::read(path))?);
    let mut lines = text.lines();
    let head: Vec<String> = csv_fields(lines.next().unwrap_or(""));
    let col = |n: &str| head.iter().position(|h| h == n);
    let (va, size, sym) = match (col("va"), col("size"), col("symbol")) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return refused(format!("{}: not an index file (va, size, symbol)", path)),
    };
    let (flags, src, module, obj) = (col("flags"), col("size_src"), col("module"), col("obj"));
    let mut rows = vec![];
    for (n, ln) in lines.enumerate().filter(|(_, l)| !l.is_empty()) {
        let f = csv_fields(ln);
        let get = |c: Option<usize>| c.and_then(|c| f.get(c)).cloned().unwrap_or_default();
        let bad = || Error::Refused(format!("{}:{}: {}", path, n + 2, ln));
        rows.push(Row {
            va: u32::from_str_radix(get(Some(va)).trim_start_matches("0x"), 16).map_err(|_| bad())?,
            size: get(Some(size)).parse().map_err(|_| bad())?,
            symbol: get(Some(sym)),
            kind: RowKind::of(&get(flags)),
            pdb: None,
            origin: Some(Origin { size_src: get(src), module: get(module), obj: get(obj) }),
        });
    }
    Ok(rows)
}

fn csv_fields(ln: &str) -> Vec<String> {
    if !ln.contains('"') {
        return ln.split(',').map(String::from).collect();
    }
    let (mut out, mut cur, mut quoted, mut it) = (vec![], String::new(), false, ln.chars().peekable());
    while let Some(c) = it.next() {
        match c {
            '"' if quoted && it.peek() == Some(&'"') => {
                it.next();
                cur.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// A Bin/ file by its full name (c2.dll), or by its stem (c2) when only one .exe or .dll has it.
pub fn find_binary(ws: &Workspace, name: &str) -> Result<String> {
    let dir = ws.path("Bin");
    let files: Vec<String> = list(&dir).into_iter().filter(|f| !f.starts_with('.') && is_file(&join(&dir, f))).collect();
    let low = name.to_lowercase();
    let mut hit: Vec<&String> = files.iter().filter(|f| f.to_lowercase() == low).collect();
    if hit.is_empty() {
        hit = files.iter().filter(|f| f.to_lowercase().rsplit_once('.').is_some_and(|(s, e)| s == low && matches!(e, "exe" | "dll"))).collect();
    }
    match hit[..] {
        [f] => Ok(join(&dir, f)),
        [] => refused(format!("Bin/{}: not found", name)),
        _ => refused(format!("Bin/{}: ambiguous, give the extension", name)),
    }
}

pub struct Image {
    pub path: String,
    /// the file's name, in lower case
    pub name: String,
    pub pe: Pe,
    pub index: Index,
    /// size of .text in the header; None: the default build or another binary, whose functions are all known
    loose_text: Option<u32>,
    relocs: OnceLock<BTreeSet<u32>>,
}

impl Image {
    /// `c2` is the c2.dll of the build C2_BUILD names; any other name a file of Bin/.
    pub fn open(ws: &Workspace, name: &str) -> Result<Image> {
        let b = ws.build()?;
        let other = matches!(&name.to_lowercase()[..], "c2" | "c2.dll") && b.table.is_some();
        let path = if other { ws.original_c2(&b.id) } else { find_binary(ws, name)? };
        let bytes = io(&path, std::fs::read(&path))?;
        let pe = Pe::parse(&bytes).ok_or_else(|| Error::Refused(format!("{}: not a PE image", path)))?;
        let low = basename(&path).to_lowercase();
        let idx = ws.path(&format!("work/index/{}.csv", low));
        let rows = if other { table_rows(ws, &b)? } else if is_file(&idx) { read_index(&idx)? } else { vec![] };
        Ok(Image { name: low, pe, index: Index::new(rows), loose_text: other.then(|| b.text_vsize()), relocs: OnceLock::new(), path })
    }

    pub fn relocs(&self) -> &BTreeSet<u32> {
        self.relocs.get_or_init(|| self.pe.relocs())
    }

    /// The bounds (lo, hi) of the .text a sparse index covers; None for a full index (the default build, or another
    /// binary in Bin/). Recorded when the image was opened, while C2_BUILD still selected it.
    pub fn sparse_text(&self) -> Option<(u32, u32)> {
        let vs = self.loose_text?;
        let lo = self.pe.base + 0x1000;
        Some((lo, lo + vs))
    }

    /// The function va lies in. In a build without a PDB (functions scattered, sizes unknown) any .text address is
    /// given back as a row of its own: the caller answers for its being an instruction nothing branches into.
    pub fn containing(&self, va: u32) -> Option<Row> {
        let r = self.index.before(va).filter(|r| va < r.end());
        if r.is_none() {
            if let Some((lo, hi)) = self.sparse_text() {
                if lo <= va && va < hi {
                    return Some(Row::table(va, 16, &format!("{:08x}", va), RowKind::Address));
                }
            }
        }
        r.cloned()
    }
}

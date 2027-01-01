#!/usr/bin/env python3
"""Why a loop head is (or is not) padded: the loop-head flag's history and AlignmentWins.  Doc: docs/c2/layout.md 6a

usage: c2trace.py loopheads <src> --func F [--orig ORIG.s] [--asm-func DEC] [--keep DIR] [-- <cl args>]
       c2trace.py loopheads <src> --func F --search [--line N | --label NAME] [--orig ORIG.s] [--jobs N] [-- <cl args>]

A label is padded only when its symbol carries the loop-head flag (14.00 / 15.00: +0x43 & 4, the listing's
$LL / $LC labels; 13.10: +0x3f & 4) and AlignmentWins (layout.md 6a) says yes for its offset. This traces, for
every label of F:

  set      LgFindLoops (loop recognition: the head block's label; the caller and the pass are named),
           LurUnrollModuloDoLoop (14.00 / 15.00: the unrolled copy's head)
  moved    FgInsertAirlockBlock (14.00 / 15.00: an edge into the head is split by a new block, and the flag goes
           to the new block's label: an x87 stack fix-up or a landing pad)
  copied   FgCoalesceLabel / FgCoalesceLabelGroup / FgCoalesceLabelGroupBlks (two labels at one place become one;
           the kept label gets the removed one's flag)
  cleared  LoptRemoveEmptyLoop (14.00 / 15.00)
  removed  TupRemoveLabel of a flagged label that was not coalesced into another: the flag is lost
  align    AlignmentWins(o, label) and its answer (the last call is the one that counts)

and prints per label of the listing: offset, back-edge target or not, flag (from the trace), the history, and the
pad with the 6a model's numbers (o, need, F, A).

--orig ORIG.s (the original's instructions, `VA mnemonic operands`, as c2force --asm-vs): for each pad one side has
and the other not (c2force's pad_diffs), says whether it is the offset (the original's head lies where the rule
does not pad) or the flag (the rule would pad the original's head there, so the original's label had no flag: a
different loop shape in the source), with the original's o, F and A.

--search: the loop at source line N (or at our label NAME; default: the label of the first pad difference against
--orig, else the first padded loop head) is respelled (for / while / guarded do-while / for(;;) with the break at
the top or the bottom / goto forms; an inline helper called on that line is respelled in its body and inlined at
the call with each spelling), each variant compiled and traced, and the pad and flag of the loop's head reported,
with bdiff and the pad differences against --orig. Variants keep the line count (each replacement is one line) and
go to work/loopheads/<tu>-<hash>[@build]/.

The sites, the reading of the log and the listing, the pad rule, the spellings and the report are c2scope's
(tools/c2rs/crates/trace/src: loops.rs, listing.rs, respell.rs); this file runs the traced compiles.
"""
import argparse, json, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace, c2il
from image import ROOT

c2build = c2trace.c2build


def ask(args):
    """The answer (JSON) of `c2scope trace loopheads.. ARGS`, or exit with its error."""
    r = subprocess.run([c2trace.engine_exe(), "trace"] + args + ["--c2", c2build.name()], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode:
        sys.exit(r.stderr.strip())
    return json.loads(r.stdout)


def write_json(path, x):
    with open(path, "w") as f:
        json.dump(x, f)
    return path


class Trace:
    """The traced compiles of one call: the hooks for this build, and what c2scope reads each compile with. `d`: a
    directory for the files it reads."""

    def __init__(self, a, cl, d):
        self.a, self.cl, self.d, self.info = a, cl, d, None
        self.stem, self.ext = os.path.splitext(os.path.basename(a.src))

    def hooks(self):
        """The hook texts; the first call describes c2.dll's functions for c2scope."""
        from image import Image
        img = Image("c2")
        bounds = getattr(img, "text_bounds", None)
        loose = bounds[1] if bounds is not None else (img.base + c2trace.TEXT_HDR_VSIZE + 0x1000 if c2build.table() else 0)
        self.image = dict(base=img.base, loose_end=loose, functions=[
            dict(va=r["va"], size=r["size"], symbol=r["symbol"], chunk=r.get("flags") == "chunk") for r in img.rows])
        self.info = write_json(os.path.join(self.d, "info.json"), dict(image=self.image))
        self.texts = ask(["loopheads-hooks", self.info])
        return self.texts

    def compile(self, src, keep, func):
        """One traced compile into `keep` -> (the files c2scope reads, or None; cl's exit status; its output)."""
        _img, hk, rc, out, log = c2trace.run_trace(src, self.texts, self.cl, keep=keep, quiet=True, func=func or False)
        asm = os.path.join(keep, self.stem + ".asm")
        if rc or not os.path.exists(asm):
            return None, rc, out
        if "names" not in self.image:                       # the same for every compile of these hooks
            self.image["names"] = [h["name"] for h in hk]
            write_json(self.info, dict(image={k: v for k, v in self.image.items() if k != "names"}, names=self.image["names"]))
        path = os.path.join(keep, "loopheads.log")
        with open(path, "w", errors="replace") as f:
            f.write(log)
        return dict(log=path, asm=asm), rc, out

    def args(self, c, func):
        return [c["log"], "--info", self.info, "--asm", c["asm"]] + \
            (["--func", func] if func else []) + (["--asm-func", self.a.asm_func] if self.a.asm_func else [])

    def sides(self, c, names):
        """c["sides"]: per function the two listings, ours and --orig's, as c2scope compares them."""
        import tsweep
        orig = tsweep.orig_instrs(self.a.orig)
        out = {}
        for n in names:
            ours = tsweep.listing_instrs(c["asm"], self.a.asm_func or n)
            out[n] = json.dumps(dict(x64=tsweep.X64, va0=getattr(orig, "va0", None), ours=tsweep._rs_side(ours, tsweep.cs_text(ours)),
                                     orig=tsweep._rs_side(orig, list(orig))))
        c["sides"] = write_json(os.path.join(os.path.dirname(c["log"]), "sides.json"), out)


def _body(text, func):
    """The byte range of the body of `func`'s definition in the source (realize's find_def), or the whole file."""
    a, b = 0, len(text)
    try:
        import realize, rwsweep, helpersweep
        a, b = realize.find_def(text, c2trace.func_decl(func) if not func.startswith("?") else func, helpersweep, rwsweep)[0][2:4]
    except (SystemExit, Exception):
        pass
    return "%d,%d" % (len(text[:a].encode()), len(text[:b].encode()))


def cmd_search(a, cl):
    import tsweep
    keep = a.keep or os.path.join(ROOT, "work", "loopheads", tsweep.out_name(a.src, a.func))
    if c2build.table() and not a.keep:
        keep += "@" + c2build.name()
    shutil.rmtree(keep, ignore_errors=True)
    os.makedirs(keep)
    t = Trace(a, cl, keep)
    t.hooks()
    base, rc, out = t.compile(a.src, os.path.join(keep, "base"), a.func)
    if base is None:
        sys.stdout.write(out)
        sys.exit("loopheads: the base compile failed (cl rc %d)" % rc)
    names = ask(["loopheads", "--list"] + t.args(base, a.func))
    if not names:
        sys.exit("loopheads: %s is not in the listing" % a.func)
    if a.orig:
        t.sides(base, names)
    target = dict(func=names[0], line=a.line, label=a.label)
    if a.line is None:
        target = ask(["loopheads", "--loop"] + t.args(base, a.func) + (["--label", a.label] if a.label else []) +
                     (["--sides", base["sides"]] if a.orig else []))
    with open(a.src, errors="replace") as f:
        body = _body(f.read(), names[0])
    spellings = [] if target["line"] is None else ask(["loopheads-respell", a.src, "--line", str(target["line"]), "--body", body, "--out", keep])

    def one(k):
        d = os.path.join(keep, "v%02d" % k)
        try:
            c, _rc, _out = t.compile(os.path.join(d, t.stem + t.ext), d, a.func)
            if c is None:
                return dict(log="", asm="", error="does not compile")
            if a.orig:
                t.sides(c, [names[0]])
            return c
        except (Exception, SystemExit) as e:
            return dict(log="", asm="", error="error: " + str(e)[-100:])
    with ThreadPoolExecutor(a.jobs) as ex:
        variants = list(ex.map(one, range(len(spellings))))
    where = c2build.relpath(keep, ROOT)
    q = dict(info=t.info, src=a.src, target=target, asm_func=a.asm_func, orig=bool(a.orig), base=base, names=spellings,
             variants=variants, kept=keep if where.startswith("..") else where)
    c2il.report(["loopheads-search", write_json(os.path.join(keep, "search.json"), q)], "")
    return 0


def main(argv):
    ap = argparse.ArgumentParser(prog="c2trace.py loopheads", usage=__doc__.replace("%", "%%"))
    ap.add_argument("--func", help="the function (default: every function with a loop event)")
    ap.add_argument("--orig", help="the original's instructions (VA mnemonic operands), as c2force --asm-vs")
    ap.add_argument("--asm-vs", dest="orig", help=argparse.SUPPRESS)
    ap.add_argument("--asm-func", help="the function of our listing compared with --orig (default: --func's)")
    ap.add_argument("--keep")
    ap.add_argument("--all", action="store_true", help="every label, not only loop heads and flagged ones")
    ap.add_argument("--search", action="store_true")
    ap.add_argument("--line", type=int)
    ap.add_argument("--label")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("src")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    if a.search:
        if not a.func:
            ap.error("--search needs --func")
        return cmd_search(a, cl)
    with tempfile.TemporaryDirectory(prefix="loopheads_") as d:
        t = Trace(a, cl, d)
        t.hooks()
        c, rc, out = t.compile(a.src, c2trace.keep_path(a.keep) if a.keep else os.path.join(d, "k"), a.func)
        if c is None:
            sys.stdout.write(out)
            sys.exit("loopheads: compile failed (cl rc %d)" % rc if rc else "loopheads: no function %r traced" % a.func)
        args = ["loopheads"] + t.args(c, a.func) + (["--all"] if a.all else [])
        if a.orig:
            t.sides(c, ask(["loopheads", "--list"] + t.args(c, a.func)))
            args += ["--sides", c["sides"], "--orig", a.orig, "--next",
                     "c2trace.py loopheads %s --func %s --orig %s --search" % (a.src, a.func, a.orig)]
        c2il.report(args, "")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

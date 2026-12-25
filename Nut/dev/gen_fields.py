#!/usr/bin/env python3
"""Writes data/languages/nut_fields.sinc: every instruction whose meaning depends on a register field.

Registers are 14 digits, kept in two parts (see nut.slaspec):  _ms digits 13-3, _x digits 2-0.
A field that is known when the code is disassembled gets plain expressions on those parts.  A field that
depends on a pointer whose value is unknown goes through the get_/set_ operators.

SPDX-License-Identifier: MIT
"""
import os
import re

SIZE = {"x": 2, "ms": 6}
FIRST = {"x": 0, "ms": 3}
DIGITS = {"x": 3, "ms": 11}
FULLW = "0x0fffffffffff0fff"
NINEW = "0x0999999999990999"
out = []


def mem(line):
    """in the code between braces, A B C M N and their parts are the macros of nut.slaspec"""
    k = line.index(" { ") + 1
    return line[:k] + re.sub(r"\b([ABCMN](?:_ms|_x)?|ST)\b(?!\()", r"$(\1)", line[k:])



def mask(n):
    return (1 << 4 * n) - 1


def h(v):
    return "0x%x" % v


class Part:
    """digits lo..hi, all inside one part"""

    def __init__(self, p, lo, hi):
        self.p, self.off, self.n = p, lo - FIRST[p], hi - lo + 1
        self.sz, self.full = SIZE[p], hi - lo + 1 == DIGITS[p]
        self.m = mask(self.n) << 4 * self.off
        self.rest = mask(DIGITS[p]) ^ self.m
        self.max = mask(self.n)
        self.room = self.n * 4 < self.sz * 8

    def r(self, R):
        return "%s_%s" % (R, self.p)

    def copy(self, D, S):
        return "%s = %s;" % (self.r(D), self.r(S) if self.full else "(%s & %s) | (%s & %s)" % (self.r(D), h(self.rest), self.r(S), h(self.m)))

    def zero(self, D):
        return "%s = %s;" % (self.r(D), "0" if self.full else "%s & %s" % (self.r(D), h(self.rest)))

    def exch(self, D, E, k=""):
        t = "local t%s:%d = %s;" % (k, self.sz, self.r(D))
        if self.full:
            return "%s %s = %s; %s = t%s;" % (t, self.r(D), self.r(E), self.r(E), k)
        return "%s %s %s = (%s & %s) | (t%s & %s);" % (t, self.copy(D, E), self.r(E), self.r(E), h(self.rest), k, h(self.m))

    def bits(self, R):
        return self.r(R) if self.full else "(%s & %s)" % (self.r(R), h(self.m))

    def nz(self, R):
        return "%s != 0" % self.bits(R)

    def ne(self, R, Q):
        return "%s != %s" % (self.bits(R), self.bits(Q))

    def get(self, R):
        if self.full:
            return self.r(R)
        s = "(%s >> %d)" % (self.r(R), 4 * self.off) if self.off else self.r(R)
        return s if self.off + self.n == DIGITS[self.p] else "%s & %s" % (s, h(self.max))

    def put(self, R, v):
        if self.full:
            return "%s = %s;" % (self.r(R), v)
        return "%s = (%s & %s) | %s;" % (self.r(R), self.r(R), h(self.rest), "(%s << %d)" % (v, 4 * self.off) if self.off else v)


class Low:
    """digits 0..hi with 3 <= hi <= 12: all of _x and the low part of _ms"""

    def __init__(self, hi):
        self.a, self.b = Part("x", 0, 2), Part("ms", 3, hi)
        self.n, self.sz, self.room, self.max = hi + 1, 8, True, mask(hi + 1)

    def copy(self, D, S): return self.a.copy(D, S) + " " + self.b.copy(D, S)
    def zero(self, D): return self.a.zero(D) + " " + self.b.zero(D)
    def exch(self, D, E): return self.a.exch(D, E) + " " + self.b.exch(D, E, "u")
    def nz(self, R): return "(%s) || (%s)" % (self.a.nz(R), self.b.nz(R))
    def ne(self, R, Q): return "(%s) || (%s)" % (self.a.ne(R, Q), self.b.ne(R, Q))
    def get(self, R): return "(zext(%s) << 12) | zext(%s_x)" % (self.b.bits(R), R)

    def put(self, R, v):
        return "local hi_:8 = %s >> 12; %s_x = %s:2 & 0xfff; %s" % (v, R, v, self.b.put(R, "hi_:6"))


class Whole:
    n, sz, room = 14, 8, True
    def copy(self, D, S): return "%s = %s;" % (D, S)
    def zero(self, D): return "%s = 0;" % D
    def exch(self, D, E): return "local t:8 = %s; %s = %s; %s = t;" % (D, D, E, E)
    def nz(self, R): return "%s != 0" % R
    def ne(self, R, Q): return "%s != %s" % (R, Q)
    def get(self, R): return R
    def put(self, R, v): return "%s = %s;" % (R, v)


class Ptr:
    """field chosen by a pointer whose value is not known"""
    sz, room = 8, True

    def __init__(self, name, args, width):
        self.name, self.args, self.n = name, args, width

    def get(self, R): return "get_%s(%s, %s)" % (self.name, R, self.args)
    def put(self, R, v): return "%s = set_%s(%s, %s, %s);" % (R, self.name, R, self.args, v)
    def copy(self, D, S): return "local v:8 = %s; %s" % (self.get(S), self.put(D, "v"))
    def zero(self, D): return self.put(D, "0:8")
    def exch(self, D, E): return "local v:8 = %s; local w:8 = %s; %s %s" % (self.get(D), self.get(E), self.put(D, "w"), self.put(E, "v"))


def known(lo, hi):
    if lo == 0 and hi == 13:
        return Whole()
    for p in ("x", "ms"):
        if FIRST[p] <= lo and hi < FIRST[p] + DIGITS[p]:
            return Part(p, lo, hi)
    return Low(hi)


# (pattern on fld and context, name, digits or None, code)
fields = [("fld=1", "X", known(0, 2)), ("fld=3", "W", Whole()), ("fld=5", "XS", known(2, 2)),
          ("fld=6", "M", known(3, 12)), ("fld=7", "S", known(13, 13)),
          ("fld=4", "PQ", Ptr("digits", "P, Q", None)),
          ("fld=0 & ptv=15 & ptr", "PT", Ptr("digit", "ptr", 1)),
          ("fld=2 & ptv=15 & ptr", "WPT", Ptr("low_digits", "ptr", None))]
for d in range(14):
    fields.append(("fld=0 & ptv=%d" % d, "PT", known(d, d)))
    fields.append(("fld=2 & ptv=%d" % d, "WPT", known(0, d)))


def width(f):
    if f.n is not None:
        return "%d:1" % f.n
    return "wd_"


def pre(f):
    if f.n is not None:
        return ""
    return "local wd_:1 = Q - P + 1; " if f.args == "P, Q" else "local wd_:1 = ptr + 1; "


def arith(f, D, kind, X, Y, dec):
    """D = X op Y with carry; X is a register or None (zero), Y a register or a number"""
    sz = f.sz
    s = pre(f)
    s += "local a:%d = %s; " % (sz, f.get(X) if X else "0")
    s += "local b:%d = %s; " % (sz, f.get(Y) if isinstance(Y, str) else str(Y))
    whole = isinstance(f, Whole)
    var = f.n is None
    if kind == "+":
        if dec and whole:
            s += "local r:8 = bcd_add_w(a, b); CARRY = r < a; "
        elif dec:
            s += "local r:%d = bcd_add(a, b, %s); CARRY = r < a; " % (sz, width(f))
        elif whole:
            s += "local r:8 = add_w(a, b); CARRY = r < a; "
        elif var:
            s += "local r:8 = hex_add(a, b, wd_); CARRY = r < a; "
        elif isinstance(f, Ptr):
            s += "local r:8 = a + b; CARRY = r > 0xf; r = r & 0xf; "
        elif f.room:
            s += "local r:%d = a + b; CARRY = r > %s; r = r & %s; " % (sz, h(f.max), h(f.max))
        else:
            s += "local r:%d = a + b; CARRY = carry(a, b); " % sz
    else:
        s += "CARRY = %s; " % ("a == 0" if Y == 1 else "a < b")
        if dec and whole:
            s += "local r:8 = bcd_sub_w(a, b); "
        elif dec:
            s += "local r:%d = bcd_sub(a, b, %s); " % (sz, width(f))
        elif whole:
            s += "local r:8 = sub_w(a, b); "
        elif var:
            s += "local r:8 = hex_sub(a, b, wd_); "
        elif isinstance(f, Ptr):
            s += "local r:8 = (a - b) & 0xf; "
        elif f.room:
            s += "local r:%d = (a - b) & %s; " % (sz, h(f.max))
        else:
            s += "local r:%d = a - b; " % sz
    return s + f.put(D, "r")


def complement(f, dec):
    """C = -C-1: the borrow always sets the carry"""
    s = pre(f) + "local a:%d = %s; " % (f.sz, f.get("C"))
    if isinstance(f, Whole):
        r = "%s - a" % NINEW if dec else "%s - a" % FULLW
    elif f.n is None:
        r = "bcd_not(a, wd_)" if dec else "hex_not(a, wd_)"
    else:
        r = "%s - a" % ("0x" + "9" * f.n if dec else h(mask(f.n)))
    return s + "local r:%d = %s; CARRY = 1; %s" % (f.sz, r, f.put("C", "r"))


def shift(f, R, left):
    if isinstance(f, Whole):
        return "%s = %s(%s);" % (R, "shl_w" if left else "shr_w", R)
    if f.n == 1:
        return f.zero(R)
    s = pre(f) + "local a:%d = %s; " % (f.sz, f.get(R))
    if left:
        # masked first: see the note in nut.slaspec
        s += "local r:%d = %s << 4; " % (f.sz, "(a & %s)" % h(f.max >> 4) if f.n is not None and f.room else "a")
    else:
        s += "local r:%d = a >> 4; " % f.sz
    return s + f.put(R, "r")


def test(f, R, Q=None):
    if isinstance(f, Ptr):
        s = "local v:8 = %s; " % f.get(R)
        return s + ("local w:8 = %s; CARRY = v != w;" % f.get(Q) if Q else "CARRY = v != 0;")
    return "CARRY = %s;" % (f.ne(R, Q) if Q else f.nz(R))


def emit(name, fname, op, pat, body, setc=False, extra=""):
    act = " [ cyk=1; globalset(inst_next,cyk); ]" if setc else ""
    out.append(':"%s" "%s" is perif=0 & hi6=0 & cls=2 & aop=%d & %s%s%s { %s }' % (name, fname, op, pat, extra, act, body))


for pat, fn, f in fields:
    emit("A=0", fn, 0, pat, f.zero("A"))
    emit("B=0", fn, 1, pat, f.zero("B"))
    emit("C=0", fn, 2, pat, f.zero("C"))
    emit("AB EX", fn, 3, pat, f.exch("A", "B"))
    emit("B=A", fn, 4, pat, f.copy("B", "A"))
    emit("AC EX", fn, 5, pat, f.exch("A", "C"))
    emit("C=B", fn, 6, pat, f.copy("C", "B"))
    emit("BC EX", fn, 7, pat, f.exch("B", "C"))
    emit("A=C", fn, 8, pat, f.copy("A", "C"))
    for dec in (0, 1):
        p = pat + " & decm=%d" % dec
        emit("A=A+B", fn, 9, p, arith(f, "A", "+", "A", "B", dec), True)
        emit("A=A+C", fn, 10, p, arith(f, "A", "+", "A", "C", dec), True)
        emit("A=A+1", fn, 11, p, arith(f, "A", "+", "A", 1, dec), True)
        emit("A=A-B", fn, 12, p, arith(f, "A", "-", "A", "B", dec), True)
        emit("A=A-1", fn, 13, p, arith(f, "A", "-", "A", 1, dec), True)
        emit("A=A-C", fn, 14, p, arith(f, "A", "-", "A", "C", dec), True)
        emit("C=C+C", fn, 15, p, arith(f, "C", "+", "C", "C", dec), True)
        emit("C=A+C", fn, 16, p, arith(f, "C", "+", "A", "C", dec), True)
        emit("C=C+1", fn, 17, p, arith(f, "C", "+", "C", 1, dec), True)
        emit("C=A-C", fn, 18, p, arith(f, "C", "-", "A", "C", dec), True)
        emit("C=C-1", fn, 19, p, arith(f, "C", "-", "C", 1, dec), True)
        emit("C=-C", fn, 20, p, arith(f, "C", "-", None, "C", dec), True)
        emit("C=-C-1", fn, 21, p, complement(f, dec), True)
    emit("?B#0", fn, 22, pat, test(f, "B"), True)
    emit("?C#0", fn, 23, pat, test(f, "C"), True)
    for op, r in ((24, "C"), (25, "B")):
        emit("?A<" + r, fn, op, pat, "local a:%d = %s; local b:%d = %s; CARRY = a < b;" % (f.sz, f.get("A"), f.sz, f.get(r)), True)
    emit("?A#0", fn, 26, pat, test(f, "A"), True)
    emit("?A#C", fn, 27, pat, test(f, "A", "C"), True)
    for op, r, left in ((28, "A", 0), (29, "B", 0), (30, "C", 0), (31, "A", 1)):
        emit(r + (" SL" if left else " SR"), fn, op, pat, shift(f, r, left))
    # the assembler's two-word copies: exchange, then copy back
    for name, op, op2, D, S in (("A=B", 3, 4, "A", "B"), ("C=A", 5, 8, "C", "A"), ("B=C", 7, 6, "B", "C")):
        fld = int(pat[4])
        out.append(':"%s" "%s" is perif=0 & nofold=0 & hi6=0 & cls=2 & aop=%d & %s; w2=%s { %s }' % (name, fn, op, pat, h(op2 << 5 | fld << 2 | 2), f.copy(D, S)))


# ---- digit moves with a known position ---------------------------------------------------------
def gather(dst, src):
    """part dst of C from src, a list of source digits (low first); C is saved in cms, cx"""
    terms, i = [], 0
    bits = 8 * SIZE[dst]
    where = lambda d: next(p for p in ("x", "ms") if FIRST[p] <= d < FIRST[p] + DIGITS[p])
    while i < len(src):
        p, j = where(src[i]), i + 1
        while j < len(src) and src[j] == src[j - 1] + 1 and where(src[j]) == p:
            j += 1
        off, n = src[i] - FIRST[p], j - i
        e = "c" + p
        if off + n < DIGITS[p]:
            e = "(%s & %s)" % (e, h(mask(n) << 4 * off))
        if off:
            e = "(%s >> %d)" % (e, 4 * off)
        terms.append((p, e, 4 * i))
        i = j
    stm, names = [], []
    for k, (p, e, sh) in enumerate(terms):
        v = "%s%d" % (dst, k)
        a, b = SIZE[p], SIZE[dst]
        if a == b:
            stm.append("local %s:%d = %s;" % (v, b, e))
        elif a < b:
            stm.append("local %s:%d = zext(%s);" % (v, b, e))
        else:
            stm.append("local %st:%d = %s; local %s:%d = %st:%d;" % (v, a, e, v, b, v, b))
        names.append("(%s << %d)" % (v, sh) if sh else v)
    return " ".join(stm) + " C_%s = %s;" % (dst, " | ".join(names))


T = [3, 4, 5, 10, 8, 6, 11, None, 2, 9, 7, 13, 1, 12, 0, None]
SAVE = "local cms:6 = C_ms; local cx:2 = C_x; "
for a, n in enumerate(T):
    if n is None:
        continue
    if n == 0:
        out.append(':"RCR" "0" is perif=0 & hi6=0 & op=%s { }' % h(a << 6 | 0x3c))
        continue
    dg = [(i + n) % 14 for i in range(14)]
    body = SAVE + gather("x", dg[0:3]) + " " + gather("ms", dg[3:14])
    out.append(':"RCR" "%d" is perif=0 & hi6=0 & op=%s { %s }' % (n, h(a << 6 | 0x3c), body))

for d in range(14):
    f = known(d, d)
    sz = f.sz
    v = "imm4" if sz == 1 else "imm4"
    out.append(':"LC" imm4 is perif=0 & hi6=0 & cls=0 & sub=4 & imm4 & ptv=%d & ptr { local v:%d = imm4; %s ptr = %d; }' % (d, sz, f.put("C", "v"), d - 1 if d else 13))

for d in range(14):
    lo, hi = (d, d + 1) if d < 13 else (0, 13)
    fl, fh = known(lo, lo), known(hi, hi)
    def rd(tmp):
        if d <= 1:
            g = "local g_:2 = %s & 0xff; local %s:1 = g_:1; " % ("C_x" if d == 0 else "(C_x >> 4)", tmp)
        elif 3 <= d <= 12:
            g = "local g_:6 = (C_ms >> %d) & 0xff; local %s:1 = g_:1; " % (4 * (d - 3), tmp)
        else:
            g = "local l_:%d = %s; local h_:%d = %s; local %s:1 = l_:1 | (h_:1 << 4); " % (fl.sz, fl.get("C"), fh.sz, fh.get("C"), tmp)
        return g
    def wr(var):
        if d <= 1:
            return "local y_:2 = zext(%s); C_x = (C_x & %s) | (y_ << %d); " % (var, h(0xfff ^ 0xff << 4 * d), 4 * d)
        if 3 <= d <= 12:
            return "local y_:6 = zext(%s); C_ms = (C_ms & %s) | (y_ << %d); " % (var, h(mask(11) ^ 0xff << 4 * (d - 3)), 4 * (d - 3))
        z = lambda s, e: "%s" % e if s == 1 else "zext(%s)" % e
        return "local y_:%d = %s; %s local z_:%d = %s; %s " % (fl.sz, z(fl.sz, "(%s & 0xf)" % var), fl.put("C", "y_"), fh.sz, z(fh.sz, "(%s >> 4)" % var), fh.put("C", "z_"))
    out.append(':"G=C" is perif=0 & hi6=0 & op=0x58 & ptv=%d { %sG = gn; }' % (d, rd("gn")))
    out.append(':"C=G" is perif=0 & hi6=0 & op=0x98 & ptv=%d { %s}' % (d, wr("G")))
    out.append(':"CG EX" is perif=0 & hi6=0 & op=0xd8 & ptv=%d { %slocal go:1 = G; G = gn; %s}' % (d, rd("gn"), wr("go")))
    prv, nxt = (d - 1 if d else 13), (d + 1 if d < 13 else 0)
    out.append(':"DEC PT" is perif=0 & hi6=0 & op=0x3d4 & ptv=%d & ptr { ptr = %d; }' % (d, prv))
    out.append(':"INC PT" is perif=0 & hi6=0 & op=0x3dc & ptv=%d & ptr { ptr = %d; }' % (d, nxt))

p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "languages", "nut_fields.sinc")
with open(p, "w", newline="\n") as fo:
    fo.write("# SPDX-License-Identifier: MIT\n# generated by dev/gen_fields.py, do not edit\n\n" + "\n".join(mem(o) for o in out) + "\n")
print(len(out), "constructors")

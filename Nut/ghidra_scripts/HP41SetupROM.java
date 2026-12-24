// Sets up HP-41 system and plug-in ROMs: traces the code from the ROM's own tables, follows the pointer,
// the adder mode and the selected chip through all routines, then disassembles, names and comments.
//
// Run it after importing NUT0.ROM (it offers to add NUT1 and NUT2) and again after adding modules.
// It rebuilds everything, so names and comments that you made at code addresses are lost.
//
// SPDX-License-Identifier: MIT
//@category HP41
//@menupath Tools.HP41.Set Up ROMs

import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;

import generic.jar.ResourceFile;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.*;

public class HP41SetupROM extends GhidraScript {

	// ------------------------------------------------------------------ facts about the mainframe

	/** calls followed by text, up to a word with bit 9 set */
	static final int[] TEXT = { 0x07EF, 0x07F0 };
	/** calls followed by one data word */
	static final int[] ONEWORD = { 0x1C6B, 0x1C6C };
	/** ALPDEF: followed by a table, does not return */
	static final int ALPDEF = 0x03AE;
	/** ERROR: followed by the address of a message, does not return */
	static final int ERROR = 0x22F5;
	/** routines that return to the next word or to the one after it (NEXT*: the first is the backspace key) */
	static final int[] SKIP1 = { 0x0800, 0x0E45, 0x0E48, 0x0E4B, 0x0E4E, 0x0E4F, 0x0E50 };
	/** jump tables: the GOTOC, then its targets */
	static final int[][] TABLES = {
		{ 0x012D, 0x0140, 0x0141, 0x0142, 0x0143, 0x0144, 0x0145 },
		{ 0x015F, 0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F },
		{ 0x0599, 0x0400, 0x0401, 0x0402, 0x0403, 0x0404, 0x0405, 0x0406, 0x0407, 0x0408, 0x0409, 0x040A, 0x040B, 0x040C, 0x040D, 0x040E, 0x040F },
		{ 0x0C0F, 0x0C11, 0x0C13, 0x0C17, 0x0C18, 0x0C1C },
		{ 0x224D, 0x2200, 0x2202, 0x2204, 0x2206, 0x2208, 0x220A, 0x220C },
		{ 0x29C2, 0x2210, 0x2212, 0x2214, 0x2216, 0x2218, 0x221A, 0x221C },
		{ 0x2322, 0x2830, 0x2832, 0x2834, 0x2836, 0x2838, 0x283A, 0x283C, 0x283E,
			0x2800, 0x2802, 0x2804, 0x2806, 0x2808, 0x280A, 0x280C },
		{ 0x29F3, 0x2840, 0x2842, 0x2844, 0x2846, 0x2848, 0x284A, 0x284C } };
	static final int FCNTBL = 0x1400, KEYTBL = 0x1500, CATTBL = 0x138A, TONETBL = 0x16F3, MSGTBL = 0x1C0F, MSGEND = 0x1C6B, ASCTBL = 0x2C00;

	/** what the HP-41CX (word 0FFE = 00E) has changed: a label in here only counts if something still goes there */
	static final int[][] CXCHANGES = { { 0x019A, 0x019A }, { 0x01C9, 0x01F3 }, { 0x025C, 0x0262 }, { 0x026D, 0x026D }, { 0x0747, 0x0748 }, { 0x0812, 0x081A }, { 0x0B53, 0x0B7F },
		{ 0x0B99, 0x0BB3 }, { 0x0BEC, 0x0BED }, { 0x0CAF, 0x0CB0 }, { 0x22F2, 0x22F3 }, { 0x2301, 0x2302 }, { 0x263A, 0x263C }, { 0x27F6, 0x27F7 } };

	static final int[] DIGIT = { 3, 4, 5, 10, 8, 6, 11, -1, 2, 9, 7, 13, 1, 12, 0, -1 };
	static final String[] STATUS = { "stk_T", "stk_Z", "stk_Y", "stk_X", "stk_L", "alpha_M", "alpha_N", "alpha_O",
		"alpha_P", "reg_Q", "reg_append", "reg_a", "reg_b", "reg_c", "reg_flags", "reg_e" };
	static final String[] STATUSNOTE = { "stack T", "stack Z", "stack Y", "stack X", "LAST X", "ALPHA, characters 18-24", "ALPHA, characters 11-17", "ALPHA, characters 4-10",
		"ALPHA, characters 1-3, and scratch", "scratch", "unshifted key assignment map, scratch", "return stack, continued", "program counter and return stack",
		"addresses of the statistics registers, R00 and .END., cold start constant", "flags 0-55", "shifted key assignment map, line number" };

	// ------------------------------------------------------------------ memory images

	/** address in the analysis: bank image << 16 | Nut address */
	int[][] img = new int[64][];		// (bank << 4 | page) -> words
	AddressSpace[] space = new AddressSpace[4];
	boolean mainframe;

	int word(int a) { int[] p = img[a >>> 12]; return p == null ? -1 : p[a & 0xfff]; }
	Address at(int a) { return space[a >>> 16].getAddressInThisSpaceOnly((a & 0xffffL) * 2); }

	/** target t of an instruction at a: stays in the bank for the page it is in, otherwise goes to bank 1 */
	int reach(int a, int t) {
		t &= 0xffff;
		int b = a >>> 16;
		return b != 0 && img[b << 4 | t >> 12] != null ? b << 16 | t : t;
	}

	static class Ins {
		int a, n = 1, w, w2, kind, tgt = -1, skp, stop = -1;	// stop: first word after inline data
		boolean cyk, perif, fold, noact;
	}

	static final int N = 0, J = 1, CJ = 2, C = 3, CC = 4, R = 5, RC = 6, X = 7, BAD = 8;

	static boolean setsCarry(int w) {
		if ((w & 3) == 2) return w >> 5 >= 9 && w >> 5 <= 27;
		if ((w & 3) != 0) return false;
		int l = w >> 2 & 15, d = DIGIT[w >> 6];
		if (l == 3 || l == 5 || l == 11) return d >= 0 || w == 0x3cc;
		return w == 0x120 || w == 0x160;
	}

	static boolean defined(int w) {
		if ((w & 3) != 0) return true;
		int a = w >> 6, d = DIGIT[a];
		switch (w >> 2 & 15) {
			case 0: return a != 2 && a != 3;
			case 1: return d >= 0 || a == 15;
			case 2: return d >= 0 || a == 15;
			case 3: return d >= 0 || a == 15;
			case 5: case 7: return d >= 0 || a == 15;
			case 6: return (a & 3) != 0;
			case 11: return d >= 0;
			case 13: return false;
			case 15: return d >= 0 || a == 15;
		}
		return true;
	}

	static final int[] PORT = { 0x0FD9, 0x0FDA, 0x0FDD, 0x0FDE, 0x23D0, 0x23D2, 0x23D9, 0x23DB, 0x23E2, 0x23E4, 0x23EB, 0x23ED };

	/** words of function names, message tables and the like: code never runs into them */
	Set<Integer> notCode = new HashSet<>();

	Ins decode(int a, boolean cy, boolean perif) {
		// a jump on no carry in front of a name was written as GOTO or GOLONG: the carry cannot be set there
		if (cy && !perif) {
			int w = word(a);
			if ((w & 7) == 3 && notCode.contains(a + 1) || (w & 3) == 1 && (word(a + 1) & 1) == 0 && notCode.contains(a + 2) || w == 0x3a0 && notCode.contains(a + 1)) cy = false;
		}
		Ins i = new Ins();
		i.a = a; i.cyk = cy; i.perif = perif;
		int w = i.w = word(a);
		if (w < 0 || w > 0x3ff) { i.kind = BAD; return i; }
		if (perif) {
			boolean ok = (w & 1) == 0 ? (w & 3) == 0 || (w & 0x3f) == 0x3a : (w & 3) == 1 || (w & 0x3f) == 0x3b || (w & 0x3f) == 3 || w == 7;
			i.kind = ok ? N : BAD;
			return i;
		}
		int w2 = i.w2 = word(a + 1);
		if ((w & 3) == 1) {
			if (w2 < 0 || w2 > 0x3ff) { i.kind = BAD; return i; }
			i.n = 2;
			int t = w >> 2 | (w2 & 0x3fc) << 6;
			boolean call = (w2 & 2) == 0, c = (w2 & 1) != 0;
			if (!cy && c) { i.noact = true; return i; }
			if (!cy && call) {
				int k = Arrays.binarySearch(PORT, t);
				if (k >= 0 && word(a + 2) >= 0 && word(a + 2) < 0x400) {
					i.n = 3;
					int d = word(a + 2);
					t = k < 4 ? a & 0xfc00 | d : a & 0xf000 | ((k - 4) / 2) << 10 | d;
					i.kind = k < 4 ? (k < 2 ? J : C) : (k & 1) == 0 ? J : C;
					i.tgt = reach(a, t);
					return i;
				}
				if (t == 0x23FA) t = a + 2 & 0xff00;
			}
			i.tgt = reach(a, t);
			i.kind = call ? (cy ? CC : C) : (cy ? CJ : J);
			return i;
		}
		if ((w & 3) == 3) {
			int o = w >> 3 & 63;
			if ((w & 0x200) != 0) o -= 64;
			if (!cy && (w & 4) != 0) { i.noact = true; return i; }
			i.tgt = a & ~0xffff | (a + o & 0xffff);
			i.kind = cy ? CJ : J;
			return i;
		}
		if (!defined(w)) { i.kind = BAD; return i; }
		if (w == 0x130) { i.n = 2; if (w2 < 0 || w2 > 0x3ff) i.kind = BAD; return i; }
		if (w == 0x060) { i.n = 2; i.kind = w2 == 0 ? X : BAD; return i; }
		if ((w & 0x23f) == 0x024 && w2 >= 0 && (w2 & 3) == 1) { i.n = 2; return i; }
		if (w == 0x3e0) i.kind = R;
		if (w == 0x360) { i.kind = cy ? RC : N; i.noact = !cy; }
		if (w == 0x3a0) i.kind = cy ? RC : R;
		if (w == 0x1e0 || w == 0x230) i.kind = X;
		return i;
	}

	// ------------------------------------------------------------------ tracing

	TreeMap<Integer, Ins> code = new TreeMap<>();
	/** data words that follow a call: address -> 't' text, 'w' word, 'm' message address */
	TreeMap<Integer, Character> inline = new TreeMap<>();
	Map<Integer, Integer> kindOf = new HashMap<>();	// what a called routine does with the words after the call
	static final int K_NONE = 0, K_TEXT = -1, K_WORD = -2, K_ERROR = -3, K_TABLE = -4;	// > 0: may skip that many words
	List<String> notes = new ArrayList<>();

	static boolean in(int[] l, int v) { for (int x : l) if (x == v) return true; return false; }

	int kind(int f) {
		Integer k = kindOf.get(f);
		if (k != null) return k;
		kindOf.put(f, K_NONE);
		int r = classify(f);
		kindOf.put(f, r);
		return r;
	}

	/** looks through the first instructions of a routine for one that uses its own return address */
	int classify(int f) {
		if (in(TEXT, f)) return K_TEXT;
		if (in(ONEWORD, f)) return K_WORD;
		if (f == ERROR) return K_ERROR;
		if (f == ALPDEF) return K_TABLE;
		if (in(SKIP1, f)) return 1;
		ArrayDeque<Object[]> q = new ArrayDeque<>();
		Set<Integer> seen = new HashSet<>();
		q.add(new Object[] { f, false, false });
		int skip = 0;
		while (!q.isEmpty() && seen.size() < 80) {
			Object[] o = q.poll();
			int a = (Integer) o[0];
			boolean cy = (Boolean) o[1], pf = (Boolean) o[2];
			while (seen.add(a) && seen.size() < 80) {
				if (a != f && (in(TEXT, a) || in(ONEWORD, a) || a == ERROR)) return classify(a);
				Ins i = decode(a, cy, pf);
				if (i.kind == BAD) break;
				if (i.w == 0x1b0) {				// C=STK
					int p = a + 1, k = 0;
					while (word(p) == 0x23a) { k++; p++; }	// C=C+1 M
					if (word(p) == 0x1e0 && k > 0) { skip = Math.max(skip, k); break; }
					if (word(p) == 0x330) {			// CXISA
						for (int e = p + 1; e < p + 7; e++) {
							if (word(e) == 0x23a && word(e + 1) == 0x170) return K_WORD;
							if (word(e) == 0x2f6 && word(p + 1) != 0x170) return K_TEXT;	// ?C#0 XS
						}
						// reads the word and goes elsewhere; with STK=C at once it comes back to that word
						if (word(p + 1) != 0x170) return K_TABLE;
					}
					break;
				}
				if (i.w == 0x020) break;			// SPOPND
				if (i.kind == J || i.kind == CJ) q.add(new Object[] { i.tgt, false, false });
				if (i.kind == J || i.kind == R || i.kind == X) break;
				if (i.kind == C && kind(i.tgt) != K_NONE) break;	// what follows is not simply the next word
				cy = i.n == 1 && !pf && setsCarry(i.w) || pf && (i.w & 0x3f) == 3;
				pf = pf ? (i.w & 1) == 0 : i.n == 1 && (i.w & 0x3f) == 0x24;
				a += i.n;
			}
		}
		return skip;
	}

	/** follows the code from the seeds; with trial set returns false, changing nothing, if it runs into nonsense */
	boolean trace(Collection<Integer> seeds, boolean trial) {
		TreeMap<Integer, Ins> got = new TreeMap<>();
		TreeMap<Integer, Character> txt = new TreeMap<>();
		ArrayDeque<int[]> q = new ArrayDeque<>();
		for (int s : seeds) q.add(new int[] { s, 0, 0 });
		boolean clean = true;
		while (!q.isEmpty()) {
			int[] s = q.poll();
			int a = s[0];
			boolean cy = s[1] != 0, pf = s[2] != 0;
			while (word(a) >= 0) {
				Ins old = got.containsKey(a) ? got.get(a) : code.get(a);
				if (old != null && (old.cyk || !cy || !decode(a, cy, pf).cyk)) break;
				if (old == null) {
					Map.Entry<Integer, Ins> e = code.lowerEntry(a), g = got.lowerEntry(a);
					if (e != null && e.getKey() + e.getValue().n > a || g != null && g.getKey() + g.getValue().n > a) { clean = false; if (trial) return false; }
				}
				if (inline.containsKey(a) || txt.containsKey(a)) { clean = false; if (trial) return false; break; }
				Ins i = decode(a, cy, pf);
				if (i.kind == BAD) { clean = false; if (trial) return false; notes.add(String.format("%s: not an instruction (%03X)", at(a), word(a))); break; }
				for (int k = 1; k < i.n; k++) if (code.containsKey(a + k) || got.containsKey(a + k) || inline.containsKey(a + k)) { clean = false; if (trial) return false; }
				got.put(a, i);
				int next = a + i.n;
				cy = i.n == 1 && !pf && setsCarry(i.w) || pf && (i.w & 0x3f) == 3;
				pf = pf ? (i.w & 1) == 0 : i.n == 1 && (i.w & 0x3f) == 0x24;
				if (i.kind == J || i.kind == CJ || i.kind == C || i.kind == CC) q.add(new int[] { i.tgt, 0, 0 });
				if (i.kind == C) {
					int k = kind(i.tgt);
					if (k == K_TEXT) {
						int e = next;
						while (word(e) >= 0 && e < next + 64) { txt.put(e, 't'); if ((word(e++) & 0x200) != 0) break; }
						i.stop = next = e;
					}
					else if (k == K_WORD) { txt.put(next, 'w'); i.stop = ++next; }
					else if (k == K_ERROR) { txt.put(next, 'm'); break; }
					else if (k == K_TABLE) break;
					else if (k > 0 && k <= 3) { i.skp = k; q.add(new int[] { next + k, 0, 0 }); }
				}
				if (i.kind == J || i.kind == R || i.kind == X) break;
				a = next;
			}
		}
		code.putAll(got);
		inline.putAll(txt);
		return clean;
	}

	/** joins AC EX + A=C into C=A and so on, unless something jumps to the second word */
	void fold(Set<Integer> targets) {
		for (int a : new ArrayList<>(code.keySet())) {
			Ins i = code.get(a);
			if (i == null || i.perif || (i.w & 3) != 2) continue;
			int op = i.w >> 5, want = op == 3 ? 4 : op == 5 ? 8 : op == 7 ? 6 : -1;
			if (want < 0 || word(a + 1) != (want << 5 | i.w & 0x1f)) continue;
			i.fold = !targets.contains(a + 1) && code.containsKey(a + 1);
			if (i.fold) { i.n = 2; i.w2 = word(a + 1); code.remove(a + 1); }
		}
	}

	// ------------------------------------------------------------------ state analysis

	static final int DEC = 0, SEL = 1, P = 2, Q = 3, DADD = 4, PF = 5, CX = 6, NS = 7;
	static final int BOT = -9, TOP = -1, ENTRY = -3;	// ENTRY: whatever it was when the routine was entered

	/** OR - c: either the value on entry or c, depending on the path taken */
	static final int OR = -100;

	static int meet(int x, int y) {
		if (x == BOT || x == y) return y;
		if (y == BOT) return x;
		if (x > y) { int t = x; x = y; y = t; }			// OR < ENTRY < TOP < constants
		if (x <= OR) return y == ENTRY || y == OR - x ? x : TOP;
		return x == ENTRY && y >= 0 ? OR - y : TOP;
	}

	/** value x of a routine, relative to its entry, when it is entered with v */
	static int apply(int x, int v) { return x == ENTRY ? v : x <= OR ? meet(v, OR - x) : x; }

	static boolean merge(int[] to, int[] from) {
		boolean ch = false;
		for (int k = 0; k < NS; k++) { int m = meet(to[k], from[k]); if (m != to[k]) { to[k] = m; ch = true; } }
		return ch;
	}

	static int[] fill(int v) { int[] s = new int[NS]; Arrays.fill(s, v); return s; }

	/** effect of one instruction (calls excepted) on the state */
	void step(Ins i, int[] s) {
		int w = i.w;
		if (i.perif) return;
		if ((w & 3) == 2) {
			int op = w >> 5, f = w >> 2 & 7;
			int lo = 0, pt = ptr(s);
			if (f == 6) lo = 3;
			else if (f == 7) lo = 13;
			else if (f == 5) lo = 2;
			else if (f == 0) lo = pt >= 0 ? pt : 0;
			else if (f == 4) lo = s[P] >= 0 ? s[P] : 0;
			boolean all = f == 1 || f == 3 || f == 2 && pt >= 2;
			boolean writes = op == 2 || op >= 5 && op <= 7 || op >= 15 && op <= 21 || op == 30;
			if (!writes || lo > 2) return;
			if (all && op == 2) s[CX] = 0;
			else if (f == 1 && op == 17 && s[CX] >= 0 && s[DEC] != 1) s[CX] = s[CX] + 1 & 0xfff;
			else if (f == 1 && op == 19 && s[CX] >= 0 && s[DEC] != 1) s[CX] = s[CX] - 1 & 0xfff;
			else s[CX] = TOP;
			return;
		}
		if ((w & 3) != 0) return;
		int l = w >> 2 & 15, v = w >> 6, d = DIGIT[v];
		if (w == 0x130) { s[CX] = i.w2; return; }
		if (w == 0x260) { s[DEC] = 0; return; }
		if (w == 0x2a0) { s[DEC] = 1; return; }
		if (w == 0x0a0) { s[SEL] = 0; return; }
		if (w == 0x0e0) { s[SEL] = 1; return; }
		if (w == 0x1a0) { s[CX] = 0; return; }
		if (w == 0x270) { s[DADD] = s[CX] >= 0 ? s[CX] & 0x3ff : TOP; return; }
		if (w == 0x3f0) { s[PF] = s[CX] >= 0 ? s[CX] & 0xff : TOP; return; }
		int pt = ptr(s);
		if (l == 4) { setPtr(s, pt < 0 ? TOP : pt == 0 ? 13 : pt - 1); if (pt < 3) s[CX] = TOP; return; }
		if (w == 0x3d4) { setPtr(s, pt < 0 ? TOP : pt == 0 ? 13 : pt - 1); return; }
		if (w == 0x3dc) { setPtr(s, pt < 0 ? TOP : pt == 13 ? 0 : pt + 1); return; }
		if (l == 7) { setPtr(s, d); return; }
		if (l == 10 || l == 14 && v != 0) if (s[DADD] >= 0) s[DADD] = s[DADD] & 0x3f0 | v;
		boolean c = l == 14 || l == 15 && d > 0 || w == 0x198 || w == 0x1d8 || w == 0x0b0 || w == 0x0f0 || w == 0x370 || w == 0x3b0 || w == 0x330 || w == 0x398 || w == 0x3d8;
		if ((w == 0x098 || w == 0x0d8) && (pt < 3 || pt == 13)) c = true;
		if (c) s[CX] = TOP;
	}

	static int ptr(int[] s) { return s[SEL] == TOP ? TOP : s[s[SEL] == 1 ? Q : P]; }

	static void setPtr(int[] s, int v) {
		if (s[SEL] == TOP) s[P] = s[Q] = TOP;
		else s[s[SEL] == 1 ? Q : P] = v;
	}

	/** jump tables by the address of the GOTOC */
	Map<Integer, int[]> tableAt = new HashMap<>();
	Set<Integer> entries = new TreeSet<>();
	Map<Integer, int[]> exits = new HashMap<>();
	Map<Integer, Integer> entrySel = new HashMap<>();
	Set<Integer> noReturn = new HashSet<>();

	interface Edge { void go(int callee, int[] state); }

	/** states before each instruction of routine f, relative to its entry */
	Map<Integer, int[]> flow(int f, int[] exit, Edge edge) {
		Map<Integer, int[]> st = new HashMap<>();
		ArrayDeque<Integer> q = new ArrayDeque<>();
		int[] s0 = fill(ENTRY);
		s0[SEL] = entrySel.getOrDefault(f, 0);
		st.put(f, s0);
		q.add(f);
		while (!q.isEmpty()) {
			int a = q.poll();
			Ins i = code.get(a);
			if (i == null) continue;
			int[] s = st.get(a).clone();
			int next = i.stop >= 0 ? i.stop : a + i.n;
			step(i, s);
			int[] table = i.kind == X ? tableAt.get(a) : null;
			if (table != null) for (int k = 1; k < table.length; k++) {
				if (edge != null) edge.go(table[k], s);
				int[] x = noReturn.contains(table[k]) ? null : after(table[k], s);
				if (x != null) merge(exit, x);
			}
			boolean goesOn = i.kind != J && i.kind != R && i.kind != X;
			if (i.kind == R || i.kind == RC) merge(exit, s);
			if (i.kind == J || i.kind == CJ) {
				if (entries.contains(i.tgt) && i.tgt != f) {
					if (edge != null) edge.go(i.tgt, s);
					int[] x = noReturn.contains(i.tgt) ? null : after(i.tgt, s);
					if (x != null) merge(exit, x);
				}
				else push(st, q, i.tgt, s);
			}
			if (i.kind == C || i.kind == CC) {
				if (edge != null) edge.go(i.tgt, s);
				int[] x = after(i.tgt, s);
				if (i.kind == CC) push(st, q, next, s);
				if (kind(i.tgt) <= K_ERROR) x = null;
				if (x != null) { push(st, q, next, x); if (i.skp > 0) push(st, q, next + i.skp, x); }
				continue;
			}
			if (goesOn) {
				if (entries.contains(next) && next != f) {	// falls into the next routine
					if (edge != null) edge.go(next, s);
					int[] x = noReturn.contains(next) ? null : after(next, s);
					if (x != null) merge(exit, x);
				}
				else push(st, q, next, s);
			}
		}
		return st;
	}

	void push(Map<Integer, int[]> st, ArrayDeque<Integer> q, int a, int[] s) {
		if (!code.containsKey(a)) return;
		int[] o = st.get(a);
		if (o == null) { st.put(a, s.clone()); q.add(a); }
		else if (merge(o, s)) q.add(a);
	}

	/** state after calling f in state s, null if f has not been seen to return */
	int[] after(int f, int[] s) {
		int[] x = exits.get(f), r = s.clone();
		if (x == null || noReturn.contains(f)) {		// not loaded, or never returns: keep only the modes
			for (int k = P; k < NS; k++) r[k] = TOP;
			return r;
		}
		if (x[DEC] == BOT) return null;
		for (int k = 0; k < NS; k++) r[k] = apply(x[k], s[k]);
		return r;
	}

	Map<Integer, int[]> entryState = new HashMap<>(), state = new HashMap<>();

	void analyze(Map<Integer, int[]> roots) throws Exception {
		for (int round = 0; round < 6; round++) {
			noReturn.clear();
			exits.clear();
			for (int f : entries) if (code.containsKey(f)) exits.put(f, fill(BOT));
			for (int pass = 0; pass < 2; pass++) {
				boolean ch = true;
				while (ch) {
					monitor.checkCancelled();
					ch = false;
					for (int f : exits.keySet()) { int[] x = exits.get(f).clone(); flow(f, x, null); if (merge(exits.get(f), x)) ch = true; }
				}
				if (pass == 0) for (int f : exits.keySet()) if (exits.get(f)[DEC] == BOT) noReturn.add(f);
			}
			entryState.clear();
			for (int f : exits.keySet()) entryState.put(f, roots.containsKey(f) ? roots.get(f).clone() : fill(BOT));
			boolean ch = true;
			while (ch) {
				monitor.checkCancelled();
				boolean[] c = { false };
				for (int f : exits.keySet()) {
					int[] e = entryState.get(f);
					if (e[DEC] == BOT) continue;
					flow(f, fill(BOT), (t, s) -> {
						int[] x = entryState.get(t);
						if (x != null && merge(x, resolve(s, e))) c[0] = true;
					});
				}
				ch = c[0];
			}
			// routines entered with Q selected
			boolean again = false;
			for (int f : exits.keySet()) {
				int v = entryState.get(f)[SEL];
				if (v != 1) v = 0;		// callers that disagree: assume P, HP's convention
				if (v != entrySel.getOrDefault(f, 0)) { entrySel.put(f, v); again = true; }
			}
			if (!again) break;
		}
		int[] unknown = fill(TOP);
		unknown[DEC] = unknown[SEL] = 0;
		for (int f : exits.keySet()) {
			int[] e = entryState.get(f)[DEC] == BOT ? unknown : entryState.get(f);
			for (Map.Entry<Integer, int[]> m : flow(f, fill(BOT), null).entrySet()) {
				int[] s = resolve(m.getValue(), e), o = state.get(m.getKey());
				if (o == null) state.put(m.getKey(), s);
				else merge(o, s);
			}
		}
	}

	static int[] resolve(int[] s, int[] e) {
		int[] r = s.clone();
		for (int k = 0; k < NS; k++) r[k] = apply(s[k], e[k] == BOT ? TOP : e[k]);
		return r;
	}

	/** makes code shared by two routines a routine of its own, except short ends that just return */
	Map<Integer, Integer> partition() throws Exception {
		while (true) {
			monitor.checkCancelled();
			Map<Integer, Integer> owner = new HashMap<>();
			Set<Integer> more = new TreeSet<>();
			for (int f : entries) {
				ArrayDeque<Integer> q = new ArrayDeque<>();
				q.add(f);
				while (!q.isEmpty()) {
					int a = q.poll();
					Ins i = code.get(a);
					if (i == null || a != f && entries.contains(a)) continue;
					Integer o = owner.get(a);
					if (o != null) { if (o != f && !shortEnd(a, 8)) more.add(a); continue; }
					owner.put(a, f);
					if (i.kind == J || i.kind == CJ) q.add(i.tgt);
					if (i.kind != J && i.kind != R && i.kind != X) {
						int next = i.stop >= 0 ? i.stop : a + i.n;
						if (i.kind == C && kind(i.tgt) <= K_ERROR) continue;
						q.add(next);
						if (i.skp > 0) q.add(next + i.skp);
					}
				}
			}
			if (more.isEmpty()) return owner;
			entries.addAll(more);
		}
	}

	boolean shortEnd(int a, int max) {
		for (int k = 0; k < max; k++) {
			Ins i = code.get(a);
			if (i == null || entries.contains(a)) return false;
			if (i.kind == R) return true;
			if (i.kind != N) return false;
			a += i.n;
		}
		return false;
	}

	// ------------------------------------------------------------------ characters and names

	/** a character in the display code */
	static String lcd(int c) {
		c &= 0x7f;
		if (c < 0x20) return String.valueOf((char) (c + 0x40));
		if (c < 0x40) return String.valueOf((char) c);
		if (c >= 0x41 && c <= 0x45) return String.valueOf((char) (c + 0x20));
		switch (c) {
			case 0x4C: return "\u00b5";
			case 0x4D: return "\u2260";
			case 0x4E: return "\u03a3";
			case 0x4F: return "\u2220";
		}
		return String.format("{%02X}", c);
	}

	/** function name stored backwards in front of its first word, null if there is none */
	String romName(int a) {
		StringBuilder s = new StringBuilder();
		for (int k = 1; k <= 11; k++) {
			int w = word(a - k);
			if (w < 0) return null;
			s.append(lcd(w));
			if ((w & 0x80) != 0) return s.indexOf("{") >= 0 || s.indexOf("@") >= 0 ? null : s.toString();
		}
		return null;
	}

	int romNameLength(int a) { int k = 1; while ((word(a - k) & 0x80) == 0) k++; return k; }

	static String symbol(String s) {
		s = s.replace("\u2260", "#").replace("\u03a3", "SIGMA").replace("\u2220", "ANGLE").replace("\u00b5", "u").trim();
		return s.replaceAll("\\s+", "_");
	}

	/** text in display words: bits 7-6 add a point, colon or comma, bit 8 selects the other character set */
	String text(int from, int to) {
		StringBuilder s = new StringBuilder();
		for (int a = from; a < to; a++) {
			int w = word(a);
			s.append(lcd(w & 0x3f | ((w & 0x100) != 0 && a != from ? 0x40 : 0)));
			s.append(new String[] { "", ".", ":", "," }[w >> 6 & 3]);
		}
		return s.toString();
	}

	// ------------------------------------------------------------------ user programs in ROM

	static final String[] FN = ("+ - * / X<Y? X>Y? X<=Y? \u03a3+ \u03a3- HMS+ HMS- MOD % %CH P-R R-P LN X^2 SQRT Y^X CHS E^X LOG 10^X E^X-1 SIN COS TAN ASIN ACOS ATAN DEC " +
		"1/X ABS FACT X\u22600? X>0? LN1+X X<0? X=0? INT FRC D-R R-D HMS HR RND OCT CL\u03a3 X<>Y PI CLST R^ RDN LASTX CLX X=Y? X\u2260Y? SIGN X<=0? MEAN SDEV AVIEW CLD " +
		"DEG RAD GRAD ENTER^ STOP RTN BEEP CLA ASHF PSE CLRG AOFF AON OFF PROMPT ADV RCL STO ST+ ST- ST* ST/ ISG DSE VIEW \u03a3REG ASTO ARCL FIX SCI ENG TONE").split(" ");

	static String operand(int b) {
		String ind = (b & 0x80) != 0 ? "IND " : "";
		b &= 0x7f;
		if (b < 100) return ind + String.format("%02d", b);
		if (b >= 0x70) return ind + "TZYXLMNOPQRabcde".charAt(b - 0x70);
		if (b >= 0x66 && b <= 0x6f) return ind + "ABCDEFGHIJ".charAt(b - 0x66);
		return ind + b;
	}

	/** comments the steps of the user program at a, returns the first word after its END */
	int userProgram(int a, Map<Integer, String> out, String[] name) {
		boolean first = true;
		while (word(a) >= 0) {
			int b = word(a) & 0xff, b2 = word(a + 1) & 0xff, b3 = word(a + 2) & 0xff, n = 1;
			String s;
			if (b == 0) s = "NULL";
			else if (b < 0x10) s = String.format("LBL %02d", b - 1);
			else if (b < 0x1d) {
				StringBuilder d = new StringBuilder();
				n = 0;
				while (true) {
					int x = word(a + n) & 0xff;
					if (x < 0x10 || x > 0x1c) break;
					d.append(x < 0x1a ? String.valueOf(x - 0x10) : x == 0x1a ? "." : x == 0x1b ? " E" : "-");
					n++;
				}
				s = d.toString();
			}
			else if (b < 0x20) {
				n = 2 + (b2 & 15);
				s = new String[] { "GTO ", "XEQ ", "W " }[b - 0x1d] + chars(a + 2, b2 & 15);
			}
			else if (b < 0x30) s = String.format("RCL %02d", b - 0x20);
			else if (b < 0x40) s = String.format("STO %02d", b - 0x30);
			else if (b < 0x90) s = FN[b - 0x40];
			else if (b < 0xa0) { n = 2; s = FN[b - 0x40] + " " + operand(b2); }
			else if (b < 0xa8) { n = 2; int x = (b & 7) << 8 | b2; s = String.format("XROM %02d,%02d", x >> 6, x & 63); String m = xromName.get(x); if (m != null) s += " " + m; }
			else if (b < 0xaf) {
				n = 2;
				s = b == 0xae ? ((b2 & 0x80) != 0 ? "XEQ IND " : "GTO IND ") + operand(b2 & 0x7f)
					: new String[] { "SF ", "CF ", "FS?C ", "FC?C ", "FS? ", "FC? " }[b - 0xa8] + operand(b2);
			}
			else if (b == 0xaf) s = "SPARE";
			else if (b < 0xc0) { n = 2; s = String.format("GTO %02d", b - 0xb1); }
			else if (b < 0xce) {
				if (b3 < 0xf0) { out.put(a, "END"); return a + 3; }
				int k = (b3 & 15) - 1;
				n = 4 + Math.max(k, 0);
				String m = chars(a + 4, k);
				s = "LBL \"" + m + "\"";
				if (first) name[0] = m;
			}
			else if (b == 0xce) { n = 2; s = "X<> " + operand(b2); }
			else if (b == 0xcf) { n = 2; s = "LBL " + operand(b2); }
			else if (b < 0xf0) { n = 3; s = (b < 0xe0 ? "GTO " : "XEQ ") + operand(b3 & 0x7f); }
			else {
				n = 1 + (b & 15);
				boolean app = n > 1 && b2 == 0x7f;
				s = "\"" + (app ? "|-" + chars(a + 2, n - 2) : chars(a + 1, n - 1)) + "\"";
			}
			out.put(a, s);
			first = false;
			a += Math.max(n, 1);
			if (code.containsKey(a)) return a;
		}
		return a;
	}

	String chars(int a, int n) {
		StringBuilder s = new StringBuilder();
		for (int k = 0; k < n; k++) {
			int c = word(a + k) & 0xff;
			s.append(c == 0x1d ? "\u2260" : c == 0x7e ? "\u03a3" : c == 0x0d ? "\u2220" : c >= 0x20 && c < 0x7f ? String.valueOf((char) c) : String.format("\\x%02X", c));
		}
		return s.toString();
	}

	Set<Integer> noCode = new HashSet<>();
	List<Integer> bare = new ArrayList<>();
	Map<Integer, String> xromName = new HashMap<>();	// ROM number << 6 | function

	// ------------------------------------------------------------------ labels

	TreeMap<Integer, String> label = new TreeMap<>();

	File data(String name) throws IOException {
		ResourceFile f = new ResourceFile(sourceFile.getParentFile().getParentFile(), "data/labels/" + name);
		if (!f.exists()) throw new IOException("missing " + f);
		return f.getFile(true);
	}

	/** reads "address name" lines for addresses from..to-1, moved by offset */
	TreeMap<Integer, String> readLabels(String file, int from, int to, int offset) throws IOException {
		TreeMap<Integer, String> m = new TreeMap<>();
		for (String l : new String(Files.readAllBytes(data(file).toPath()), StandardCharsets.ISO_8859_1).split("\r?\n")) {
			String[] t = l.trim().split("\\s+");
			if (t.length < 2 || !t[0].matches("[0-9A-Fa-f]{4}") || t[1].startsWith(":")) continue;
			int a = Integer.parseInt(t[0], 16);
			if (a >= from && a < to) m.putIfAbsent(a + offset, t[1].replace("SIGMA$", "SIGMA"));
		}
		return m;
	}

	// ------------------------------------------------------------------ main

	@Override
	public void run() throws Exception {
		if (currentProgram == null || !currentProgram.getLanguageID().getIdAsString().startsWith("Nut:")) {
			popup("Open a program with the language Nut first (File > Import File, Raw Binary, language Nut, base address 0).");
			return;
		}
		nameImported();
		addSiblings();
		loadImages();
		mainframe = img[0] != null && img[1] != null && img[2] != null;
		if (!mainframe) println("Note: pages 0-2 (the mainframe) are not all loaded. Calls into them stay unnamed and less is known about pointers.");

		Map<Integer, int[]> roots = new TreeMap<>();
		Map<Integer, String> plate = new TreeMap<>(), eol = new TreeMap<>();
		Map<Integer, Integer> names = new TreeMap<>();		// function names in ROM: address -> length
		TreeMap<Integer, Integer> arrays = new TreeMap<>();		// other data: address -> length
		TreeMap<Integer, Integer> dataRef = new TreeMap<>();
		Set<Integer> isData = new HashSet<>();

		int[] vector = fill(TOP), function = fill(TOP);
		vector[DEC] = vector[SEL] = 0;
		function[DEC] = function[SEL] = 0;
		function[DADD] = function[PF] = 0;		// functions start with chip 0 selected and no peripheral

		if (mainframe) {
			label.putAll(readLabels("SYSTEMLABELS.TXT", 0, 0x3000, 0));
			label.put(0, "wake_light_sleep");
			label.put(2, "wake_deep_sleep");
			roots.put(0, vector.clone());
			roots.put(2, vector.clone());
			for (int f = 0; f < 256; f++) {
				if (!(f < 0x10 || f >= 0x40 && f < 0xa0 || f >= 0xa8 && f < 0xaf || f >= 0xce && f <= 0xd0 || f == 0xe0)) continue;
				int a = 0x1000 + word(FCNTBL + f);
				String n = romName(a);
				if (n == null) {
					// keyboard functions without a name of their own
					n = label.get(a);
					if (n == null) continue;
				}
				else names.put(a, romNameLength(a));
				int[] e = function.clone();
				if (f >= 0x40 && f < 0x70) e[DEC] = 1;		// the dispatcher at XROW4, XROW6 does SETDEC for these
				roots.put(a, e);
				plate.putIfAbsent(a, String.format("%s\nfunction code %02X", n, f) + (f < 0x40 || f >= 0x70 ? "" :
					"\nentered in decimal mode with N = stack X" + (f < 0x50 ? " and A = stack Y, both" : ",") + " checked to be a number"));
				label.putIfAbsent(a, symbol(n));
				eol.put(FCNTBL + f, String.format("%02X %s", f, n));
				dataRef.put(FCNTBL + f, a);
				isData.add(FCNTBL + f);
			}
			for (int a = CATTBL; a < FCNTBL; a++) {
				int t = 0x1000 + word(a);
				if (!names.containsKey(t)) break;
				dataRef.put(a, t); eol.put(a, romName(t)); isData.add(a);
			}
			arrays.put(KEYTBL, 0x9f); eol.put(KEYTBL, "key table: function codes by key code");
			arrays.put(TONETBL, 9); eol.put(TONETBL, "tone table");
			arrays.put(ASCTBL, 16); eol.put(ASCTBL, "characters without a direct display code");
			// messages: bit 8 marks the first character, HP's labels are at the last one
			for (int a = MSGTBL; a < MSGEND; ) {
				int e = a + 1;
				while (e < MSGEND && (word(e) & 0x100) == 0) e++;
				arrays.put(a, e - a);
				eol.put(a, "\"" + message(a, e) + "\"");
				a = e;
			}
		}
		List<Integer> user = new ArrayList<>();
		for (int p = 0; p < 64; p++) if (img[p] != null && ((p & 15) >= 3)) module(p, function, vector, roots, plate, names, eol, dataRef, isData, user);
		// GTO, LBL, XEQ and most ROM headers are only names: the next function's name starts at their address
		for (int a : new ArrayList<>(names.keySet())) for (int b = a + 1; b < a + 12; b++) if (names.containsKey(b) && b - names.get(b) <= a) {
			roots.remove(a);
			noCode.add(a);
			String c = plate.remove(a);
			if (c != null) eol.put(a - names.get(a), c.replace("\n", ", ") + ": a name without code");
			break;
		}
		for (int a : arrays.keySet()) for (int k = 0; k < arrays.get(a); k++) isData.add(a + k);

		for (Map.Entry<Integer, Integer> n : names.entrySet()) for (int k = 1; k <= n.getValue(); k++) notCode.add(n.getKey() - k);
		notCode.addAll(isData);

		// code: first from the ROM's own tables, then from labels nothing leads to
		trace(roots.keySet(), false);
		int own = code.size();
		int skipped = 0, seeds = 0;
		int[] unknown = fill(TOP);
		unknown[DEC] = unknown[SEL] = 0;
		if (mainframe) for (int[] t : TABLES) for (int k = 1; k < t.length; k++) trace(List.of(t[k]), true);
		if (mainframe && word(0x0FFE) == 0x00E) {
			Set<Integer> used = new HashSet<>(roots.keySet());
			for (Ins i : code.values()) if (i.tgt >= 0) used.add(i.tgt);
			int gone = 0;
			for (int[] c : CXCHANGES) for (int a = c[0]; a <= c[1]; a++) if (label.containsKey(a) && !used.contains(a)) { label.remove(a); gone++; }
			println("HP-41CX mainframe: " + gone + " HP-41C labels left out where the code was changed");
		}
		for (int a : new ArrayList<>(label.keySet())) {
			if (word(a) < 0 || noCode.contains(a) || code.containsKey(a) || isData.contains(a) || inline.containsKey(a) || (a & 0xfff) >= 0xffe) continue;
			if (trace(List.of(a), true)) { roots.put(a, unknown.clone()); seeds++; }
			else skipped++;
		}
		// a page without a function table (a second bank): start from its port-dependent calls, which are hard to mistake
		int guessed = 0;
		for (int p : bare) for (int pass = 0; pass < 2; pass++) for (int a = p << 12; a < (p << 12) + 0xffd; a++) {
			if (code.containsKey(a) || inline.containsKey(a)) continue;
			Ins i = decode(a, false, false);
			if (i.n != 3 || i.tgt >>> 12 != p) continue;
			for (int t : new int[] { i.tgt, a }) if (!code.containsKey(t) && trace(List.of(t), true)) { roots.put(t, unknown.clone()); guessed++; }
		}
		if (guessed > 0) println(guessed + " starting points in pages without a function table were found from the calls in them");
		Set<Integer> targets = new HashSet<>(label.keySet());
		for (Ins i : code.values()) if (i.tgt >= 0) targets.add(i.tgt);
		for (int[] t : TABLES) for (int k = 1; k < t.length; k++) targets.add(t[k]);
		int before = code.values().stream().mapToInt(i -> i.n).sum();
		fold(targets);
		if (before != code.values().stream().mapToInt(i -> i.n).sum()) notes.add("internal: folding changed the code size");

		entries.addAll(roots.keySet());
		for (Ins i : code.values()) if ((i.kind == C || i.kind == CC) && code.containsKey(i.tgt)) entries.add(i.tgt);
		for (Ins i : code.values()) if (i.tgt >= 0 && i.tgt >>> 16 != i.a >>> 16) entries.add(i.tgt);	// a function stays in one bank
		entries.retainAll(code.keySet());
		// table targets belong to the routine that has the jump
		if (mainframe) for (int[] t : TABLES) if (code.containsKey(t[0])) tableAt.put(t[0], t);
		for (int[] t : tableAt.values()) for (int k = 1; k < t.length; k++) if (code.containsKey(t[k])) entries.add(t[k]);
		Map<Integer, Integer> owner = partition();
		analyze(roots);

		apply(owner, plate, names, arrays, eol, dataRef, user);
		report(own, seeds, skipped);
	}

	String message(int a, int e) {
		StringBuilder s = new StringBuilder();
		for (; a < e; a++) s.append(lcd(word(a) & 0x3f));
		return s.toString();
	}

	void module(int p, int[] function, int[] vector, Map<Integer, int[]> roots, Map<Integer, String> plate, Map<Integer, Integer> names,
			Map<Integer, String> eol, Map<Integer, Integer> dataRef, Set<Integer> isData, List<Integer> user) throws IOException {
		int base = p << 12, bank = base & ~0xffff, id = word(base), n = word(base + 1);
		if ((p & 15) == 4 || id == 0 || id > 31 || n > 64) {
			// no function table: a second bank, the service ROM, or code only
			if ((p & 15) == 4 && word(base) > 0) roots.put(base, vector.clone());
			if ((p & 15) != 4) bare.add(p);
			println(String.format("Page %s: no function table", at(base)));
			return;
		}
		StringBuilder rom = new StringBuilder();
		for (int k = 0xffe; k >= 0xffb; k--) rom.append(lcd(word(base + k) & 0x3f));
		eol.put(base, "XROM number " + id);
		eol.put(base + 1, n + " functions");
		eol.put(base + 0xffb, "ROM id " + rom + " (stored backwards)");
		for (int k = 0; k < 2; k++) isData.add(base + k);
		int found = 0;
		for (int k = 0; k < n; k++) {
			int h = word(base + 2 + 2 * k), l = word(base + 3 + 2 * k);
			if (h == 0 && l == 0) break;
			int a = bank | (base + ((h & 0xff) << 8 | l & 0xff) & 0xffff);
			if (img[a >>> 12] == null) a &= 0xffff;
			isData.add(base + 2 + 2 * k); isData.add(base + 3 + 2 * k);
			String s;
			if (word(a) < 0) { eol.put(base + 2 + 2 * k, String.format("%02d,%02d at %04X, not loaded", id, k, a & 0xffff)); continue; }
			dataRef.put(base + 2 + 2 * k, a);
			if ((h & 0x200) != 0) {
				user.add(a);
				String[] nm = new String[1];
				int end = userProgram(a, new HashMap<>(), nm);
				for (int q = a; q < end; q++) isData.add(q);
				s = nm[0] == null ? "program" : nm[0];
				plate.put(a, String.format("%s\nXROM %02d,%02d, user program", s, id, k));
				label.putIfAbsent(a, "prgm_" + symbol(s));
			}
			else {
				s = romName(a);
				if (s == null) s = String.format("XROM_%02d_%02d", id, k); else names.put(a, romNameLength(a));
				roots.put(a, function.clone());
				plate.put(a, String.format("%s\nXROM %02d,%02d", s, id, k));
				found++;
			}
			xromName.put(id << 6 | k, s);
			eol.put(base + 2 + 2 * k, String.format("%02d,%02d %s", id, k, s));
		}
		// HP's labels, if they are for this revision: nearly all functions must have one
		TreeMap<Integer, String> best = null;
		String from = null;
		Object[][] sets = { { "SYSTEMLABELS.TXT", 0x5000, 26 }, { "SYSTEMLABELS.TXT", 0x6000, 29 }, { "SYSTEMLABELS.TXT", 0x8000, 25 }, { "XFUNCTIONS-1A.TXT", 0x8000, 25 } };
		for (Object[] s : sets) {
			int b = (Integer) s[1];
			if ((Integer) s[2] != id || b < 0x8000 && b != (base & 0xffff)) continue;
			TreeMap<Integer, String> m = readLabels((String) s[0], b, b + 0x1000, base - b);
			int hit = 0;
			for (int a : roots.keySet()) if (a >>> 12 == p && m.containsKey(a)) hit++;
			if (found > 0 && hit >= found * 0.8) { best = m; from = (String) s[0]; }
		}
		if (best != null) for (int a : best.keySet()) label.put(a, best.get(a));
		for (int a : roots.keySet()) if (a >>> 12 == p && names.containsKey(a)) label.putIfAbsent(a, symbol(romName(a)));
		String[] poll = { "pause", "running", "wake up without a key", "power off", "I/O service", "wake up from deep sleep", "cold start" };
		for (int k = 0; k < 7; k++) {
			int a = base + 0xff4 + k;
			eol.put(a, "polled: " + poll[k]);
			if (word(a) != 0) { roots.put(a, vector.clone()); label.putIfAbsent(a, "poll_" + poll[k].replaceAll("[ /]", "_")); }
		}
		println(String.format("Page %s: XROM %d, ROM id %s, %d functions, labels: %s", at(base), id, rom, found, best == null ? "function names only" : from));
	}

	/** the Raw Binary importer names its block after the address space; call it ROM0, or ROM8 for page 8, like the pages added later */
	void nameImported() throws Exception {
		AddressSpace rom = currentProgram.getAddressFactory().getDefaultAddressSpace();
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (b.getStart().getAddressSpace() != rom || !b.getName().equalsIgnoreCase(rom.getName())) continue;
			long first = b.getStart().getOffset() / 8192, last = b.getEnd().getOffset() / 8192;
			String n = "ROM" + Long.toHexString(first).toUpperCase();
			if (last > first) n += "-" + Long.toHexString(last).toUpperCase();
			b.setName(n);
			println("Named the imported block " + n);
		}
	}

	/** offers to load NUT1 and NUT2 from the folder NUT0 came from */
	void addSiblings() throws Exception {
		Memory mem = currentProgram.getMemory();
		AddressSpace rom = currentProgram.getAddressFactory().getDefaultAddressSpace();
		if (mem.getBlock(rom.getAddress("0")) == null || mem.getBlock(rom.getAddress("1000")) != null) return;
		String path = currentProgram.getExecutablePath();
		if (path == null) return;
		if (path.matches("/[A-Za-z]:.*")) path = path.substring(1);
		File f = new File(path);
		String n = f.getName();
		int k = n.lastIndexOf('0');
		if (k < 0 || f.getParentFile() == null) return;
		for (int p = 1; p < 3; p++) {
			File s = new File(f.getParentFile(), n.substring(0, k) + p + n.substring(k + 1));
			if (!s.isFile() || s.length() != 8192) { println("Not found: " + s + " (use HP41AddModule.java to add it to page " + p + ")"); continue; }
			MemoryBlock b = mem.createInitializedBlock("ROM" + p, rom.getAddress(Integer.toHexString(p << 12)), new ByteArrayInputStream(Files.readAllBytes(s.toPath())), 8192, monitor, false);
			b.setExecute(true); b.setWrite(false);
			println("Added " + s.getName() + " at " + b.getStart());
		}
	}

	void loadImages() throws Exception {
		AddressSpace rom = currentProgram.getAddressFactory().getDefaultAddressSpace();
		space[0] = rom;
		int bank = 1;
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			AddressSpace s = b.getStart().getAddressSpace();
			boolean over = s.isOverlaySpace();
			if (!b.isInitialized() || s != rom && !(over && ((OverlayAddressSpace) s).getOverlayedSpace() == rom)) continue;
			int k = 0;
			if (over) { if (bank > 3) throw new IOException("at most three overlay banks are supported"); k = bank++; space[k] = s; }
			b.setExecute(true); b.setWrite(false);
			byte[] d = new byte[(int) b.getSize()];
			b.getBytes(b.getStart(), d);
			int a = (int) (b.getStart().getOffset() / 2);
			for (int i = 0; i + 1 < d.length; i += 2, a++) {
				int p = k << 4 | a >> 12 & 15;
				if (img[p] == null) { img[p] = new int[4096]; Arrays.fill(img[p], -1); }
				img[p][a & 0xfff] = (d[i] & 255) << 8 | d[i + 1] & 255;
			}
		}
		for (int p = 0; p < 64; p++) {
			if (img[p] == null) continue;
			int s = 0, big = 0;
			for (int w : img[p]) { if (w > 0x3ff) big++; if (w >= 0) { s += w; if (s > 0x3ff) s = (s & 0x3ff) + 1; } }
			if (big > 0) throw new IOException(String.format("page %s: %d words are longer than 10 bits. The file must hold 16-bit words, high byte first (HP41AddModule.java converts other formats)", at(p << 12), big));
			println(String.format("Page %s: checksum %s", at(p << 12), s == 1 ? "correct" : "WRONG"));
		}
	}

	Register reg(String n) { return currentProgram.getRegister(n); }

	void apply(Map<Integer, Integer> owner, Map<Integer, String> plate, Map<Integer, Integer> names, TreeMap<Integer, Integer> arrays,
			Map<Integer, String> eol, Map<Integer, Integer> dataRef, List<Integer> user) throws Exception {
		Listing lst = currentProgram.getListing();
		SymbolTable st = currentProgram.getSymbolTable();
		ReferenceManager rm = currentProgram.getReferenceManager();
		FunctionManager fm = currentProgram.getFunctionManager();
		AddressSet all = new AddressSet();
		for (int p = 0; p < 64; p++) if (img[p] != null) all.add(at(p << 12), at((p << 12) + 0xfff).add(1));

		monitor.setMessage("Clearing");
		for (AddressRange r : all) {
			clearListing(r.getMinAddress(), r.getMaxAddress());
			currentProgram.getProgramContext().remove(r.getMinAddress(), r.getMaxAddress(), reg("contextreg"));
			rm.removeAllReferencesFrom(r.getMinAddress(), r.getMaxAddress());
		}
		for (Symbol s : st.getSymbols(all, SymbolType.LABEL, true)) if (s.getSource() != SourceType.DEFAULT) s.delete();

		registers(st);

		// what is known at each instruction goes into the disassembly context
		ProgramContext ctx = currentProgram.getProgramContext();
		Register cr = reg("contextreg");
		String[] fields = { "decm", "qsel", "cyk", "perif", "nofold", "chip0", "pfm", "ptv", "skp" };
		Register[] fr = new Register[fields.length];
		for (int k = 0; k < fields.length; k++) fr[k] = reg(fields[k]);
		AddressSet starts = new AddressSet(), body = new AddressSet();
		int[] stat = this.stat;
		for (Ins i : code.values()) {
			int[] s = state.get(i.a);
			if (s == null) { s = fill(TOP); s[DEC] = s[SEL] = 0; }
			int pt = s[SEL] == TOP ? TOP : s[s[SEL] == 1 ? Q : P];
			int pf = s[PF] == 0xfd ? 1 : s[PF] == 0xfb ? 2 : s[PF] == 0xfc ? 3 : 0;
			boolean chip0 = s[DADD] >= 0 && (s[DADD] & 0x3f0) == 0;
			if (s[DADD] >= 0 && (s[DADD] & 0x3f0) != 0x010) pf = 0;	// a RAM chip is selected
			if (chip0) pf = 0;
			boolean usesPt = !i.perif && ((i.w & 3) == 2 && ((i.w >> 2 & 7) == 0 || (i.w >> 2 & 7) == 2) || (i.w & 0x3f) == 0x10 || i.w == 0x58 || i.w == 0x98 || i.w == 0xd8 || i.w == 0x3d4 || i.w == 0x3dc);
			if (usesPt) { stat[0]++; if (pt >= 0) stat[1]++; }
			boolean usesDec = !i.perif && (i.w & 3) == 2 && i.w >> 5 >= 9 && i.w >> 5 <= 21;
			if (usesDec) { stat[2]++; if (s[DEC] >= 0) stat[3]++; else eol.merge(i.a, "adder mode differs between callers", (x, y) -> x + "; " + y); }
			if (!i.perif && ((i.w & 0x3f) == 0x28 || (i.w & 0x3f) == 0x38 && i.w != 0x38)) { stat[4]++; if (chip0 || pf != 0) stat[5]++; }
			int fw = i.w & 3, op = i.w >> 5;
			boolean nofold = !i.fold && fw == 2 && (op == 3 || op == 5 || op == 7);
			int[] v = { s[DEC] == 1 ? 1 : 0, s[SEL] == 1 ? 1 : 0, i.cyk ? 1 : 0, i.perif ? 1 : 0, nofold ? 1 : 0, chip0 ? 1 : 0, pf, pt >= 0 ? pt : 15, i.skp };
			RegisterValue rv = new RegisterValue(cr);
			for (int k = 0; k < fr.length; k++) rv = rv.assign(fr[k], new RegisterValue(fr[k], BigInteger.valueOf(v[k])));
			Address a = at(i.a);
			ctx.setRegisterValue(a, a.add(1), rv);
			starts.add(a);
			body.add(a, a.add(2 * i.n - 1));
		}
		monitor.setMessage("Disassembling");
		// one at a time and in order, so that each instruction uses the context set above
		for (Ins i : code.values()) {
			monitor.checkCancelled();
			Address a = at(i.a);
			DisassembleCommand cmd = new DisassembleCommand(new AddressSet(a, a), new AddressSet(a, a.add(2 * i.n - 1)), false);
			cmd.enableCodeAnalysis(false);
			cmd.applyTo(currentProgram, monitor);
			Instruction x = lst.getInstructionAt(a);
			if (x == null || x.getLength() != 2 * i.n) { stat[6]++; if (stat[6] < 10) println("Disassembly differs at " + a + ": " + x); }
		}

		monitor.setMessage("Labels");
		for (int a : label.keySet()) {
			if (word(a) < 0) continue;
			Map.Entry<Integer, Ins> in = code.floorEntry(a);
			if (in != null && in.getKey() != a && in.getKey() + in.getValue().n > a) { inside++; continue; }	// second word of an instruction
			try { st.createLabel(at(a), label.get(a), SourceType.IMPORTED); }
			catch (Exception e) { println("label " + label.get(a) + ": " + e.getMessage()); }
		}
		for (int a : entries) if (!label.containsKey(a)) {
			Map.Entry<Integer, String> e = label.floorEntry(a);
			// unnamed routine: the last name before it and the distance
			if (e != null && e.getKey() >>> 12 == a >>> 12 && a - e.getKey() < 0x100) st.createLabel(at(a), e.getValue() + "+" + Integer.toHexString(a - e.getKey()).toUpperCase(), SourceType.ANALYSIS);
		}

		// data
		for (Map.Entry<Integer, Integer> n : names.entrySet()) {
			int a = n.getKey(), k = n.getValue();
			if (free(a - k, k)) { lst.createData(at(a - k), new ArrayDataType(WordDataType.dataType, k, 2)); lst.getCodeUnitAt(at(a - k)).setComment(CommentType.EOL, "name \"" + romName(a) + "\", backwards"); }
		}
		for (Map.Entry<Integer, Integer> n : arrays.entrySet()) if (free(n.getKey(), n.getValue())) lst.createData(at(n.getKey()), new ArrayDataType(WordDataType.dataType, n.getValue(), 2));
		for (Map.Entry<Integer, Integer> d : dataRef.entrySet()) {
			int a = d.getKey();
			if (!free(a, 1)) continue;
			lst.createData(at(a), WordDataType.dataType);
			if ((a & 0xfff) >= 2 && a >= 0x3000 && free(a + 1, 1)) lst.createData(at(a + 1), WordDataType.dataType);
			rm.addMemoryReference(at(a), at(d.getValue()), RefType.DATA, SourceType.ANALYSIS, 0);
		}
		for (Iterator<Integer> it = inline.keySet().iterator(); it.hasNext(); ) {
			int a = it.next();
			char c = inline.get(a);
			if (c == 't' && !(inline.containsKey(a - 1) && inline.get(a - 1) == 't' && (word(a - 1) & 0x200) == 0)) {
				int e = a;
				while (inline.containsKey(e) && (word(e++) & 0x200) == 0) { }
				if (free(a, e - a)) { lst.createData(at(a), new ArrayDataType(WordDataType.dataType, e - a, 2)); eol.put(a, "\"" + text(a, e) + "\""); }
			}
			else if (c != 't' && free(a, 1)) {
				lst.createData(at(a), WordDataType.dataType);
				int m = 0x1C00 | word(a) & 0xff;
				Integer first = arrays.floorKey(m);
				if (mainframe && word(a) < 0x100 && label.containsKey(m) && m < MSGEND && first != null) { eol.put(a, eol.get(first)); rm.addMemoryReference(at(a), at(m), RefType.DATA, SourceType.ANALYSIS, 0); }
			}
		}
		for (int p = 0; p < 64; p++) if (img[p] != null) for (int k = 0; k < 2; k++) if (eol.getOrDefault((p << 12) + k, "").matches("XROM number.*|.* functions") && free((p << 12) + k, 1)) lst.createData(at((p << 12) + k), WordDataType.dataType);
		for (int a : user) {
			Map<Integer, String> steps = new TreeMap<>();
			int e = userProgram(a, steps, new String[1]);
			List<Integer> k = new ArrayList<>(steps.keySet());
			for (int j = 0; j < k.size(); j++) {
				int from = k.get(j), n = (j + 1 < k.size() ? k.get(j + 1) : e) - from;
				if (!free(from, n)) break;
				lst.createData(at(from), n == 1 ? WordDataType.dataType : new ArrayDataType(WordDataType.dataType, n, 2));
				eol.put(from, steps.get(from));
				userSteps++;
			}
		}
		for (int p = 0; p < 64; p++) if (img[p] != null) {
			int a = (p << 12) + 0xfff;
			if (free(a, 1)) { lst.createData(at(a), WordDataType.dataType); eol.put(a, "checksum"); }
			for (int k = 0; k < 4 && p != 0; k++) if ((p & 15) >= 3 && free(a - 1 - k, 1)) lst.createData(at(a - 1 - k), WordDataType.dataType);
		}

		flow(owner, lst, rm);

		monitor.setMessage("Functions");
		for (int a : entries) {
			monitor.checkCancelled();
			if (lst.getInstructionAt(at(a)) == null) continue;
			AddressSet b = new AddressSet();
			for (Map.Entry<Integer, Integer> o : owner.entrySet()) if (o.getValue() == a) bodyOf.computeIfAbsent(a, z -> new AddressSet()).add(at(o.getKey()), at(o.getKey()).add(2 * code.get(o.getKey()).n - 1));
			b.add(bodyOf.get(a));
			Function f = fm.getFunctionAt(at(a));
			if (f != null) fm.removeFunction(at(a));
			Symbol s = st.getPrimarySymbol(at(a));
			String name = s == null || s.getSource() == SourceType.DEFAULT ? null : s.getName();
			try { fm.createFunction(name, at(a), b, SourceType.IMPORTED); functions++; }
			catch (ghidra.program.database.function.OverlappingFunctionException e) { notes.add(at(a) + ": code overlaps another function, not made a function"); }
		}
		Function er = mainframe ? fm.getFunctionAt(at(ERROR)) : null;
		if (er != null) er.setNoReturn(true);
		er = mainframe ? fm.getFunctionAt(at(ALPDEF)) : null;
		if (er != null) er.setNoReturn(true);
		if (mainframe) for (int[] t : tableAt.values()) {
			ArrayList<Address> dest = new ArrayList<>();
			for (int k = 1; k < t.length; k++) dest.add(at(t[k]));
			Function f = fm.getFunctionContaining(at(t[0]));
			if (f != null) new JumpTable(at(t[0]), dest, true, 0).writeOverride(f);
		}

		for (Map.Entry<Integer, String> c : plate.entrySet()) { CodeUnit u = lst.getCodeUnitContaining(at(c.getKey())); if (u != null) u.setComment(CommentType.PLATE, c.getValue()); }
		for (Map.Entry<Integer, String> c : eol.entrySet()) {
			if (c.getValue() == null || word(c.getKey()) < 0) continue;
			CodeUnit u = lst.getCodeUnitContaining(at(c.getKey()));
			if (u != null) { String o = u.getComment(CommentType.EOL); u.setComment(CommentType.EOL, o == null || o.equals(c.getValue()) ? c.getValue() : o + "; " + c.getValue()); }
		}

		// analyzers that guess would undo the special calls
		Options o = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
		for (String n : new String[] { "Non-Returning Functions - Discovered", "Non-Returning Functions - Known", "Shared Return Calls", "Create Address Tables", "Function Start Search",
			"Decompiler Switch Analysis", "Call-Fixup Installer", "Embedded Media", "ASCII Strings", "Subroutine References" })
			if (o.contains(n)) o.setBoolean(n, false);
	}

	Map<Integer, AddressSet> bodyOf = new HashMap<>();
	int[] stat = new int[8];
	int functions, tails, userSteps, inside;

	boolean free(int a, int n) {
		for (int k = 0; k < n; k++) {
			if (word(a + k) < 0) return false;
			CodeUnit u = currentProgram.getListing().getCodeUnitContaining(at(a + k));
			if (u instanceof Instruction || u instanceof Data && ((Data) u).isDefined()) return false;
		}
		return true;
	}

	/** jumps to other routines become calls, words after calls are stepped over, register numbers get references */
	void flow(Map<Integer, Integer> owner, Listing lst, ReferenceManager rm) {
		AddressSpace regs = currentProgram.getAddressFactory().getAddressSpace("regs");
		for (Ins i : code.values()) {
			Instruction x = lst.getInstructionAt(at(i.a));
			if (x == null) continue;
			if ((i.kind == J || i.kind == CJ) && word(i.tgt) < 0) { x.setFlowOverride(FlowOverride.CALL_RETURN); continue; }	// not loaded
			if ((i.kind == J || i.kind == CJ) && entries.contains(i.tgt) && !i.noact) {
				Integer o = owner.get(i.a);
				if (o == null || o != i.tgt) { x.setFlowOverride(FlowOverride.CALL_RETURN); tails++; }
			}
			if (i.kind == X && i.w == 0x1e0) {
				int[] t = tableAt.get(i.a);
				if (t == null) x.setFlowOverride(FlowOverride.CALL_RETURN);
				else for (int k = 1; k < t.length; k++) rm.addMemoryReference(at(i.a), at(t[k]), RefType.COMPUTED_JUMP, SourceType.ANALYSIS, -1);
			}
			if (i.kind == C && i.stop >= 0) x.setFallThrough(at(i.stop));
			if (i.kind == C && kind(i.tgt) <= K_ERROR) x.setFlowOverride(FlowOverride.CALL_RETURN);
			if (!i.perif && ((i.w & 0x3f) == 0x28 || (i.w & 0x3f) == 0x38 && i.w != 0x38)) {
				int[] s = state.get(i.a);
				if (s != null && s[DADD] >= 0 && (s[DADD] & 0x3f0) == 0 && x.getNumOperands() > 0)
					rm.addMemoryReference(at(i.a), regs.getAddressInThisSpaceOnly((i.w >> 6) * 8L), (i.w & 0x3f) == 0x28 ? RefType.WRITE : RefType.READ, SourceType.ANALYSIS, 0);
			}
		}
	}

	void registers(SymbolTable st) throws Exception {
		AddressSpace regs = currentProgram.getAddressFactory().getAddressSpace("regs");
		Address z = regs.getAddressInThisSpaceOnly(0);
		if (currentProgram.getMemory().getBlock(z) == null) currentProgram.getMemory().createUninitializedBlock("REGS", z, 0x400 * 8, false);
		Listing lst = currentProgram.getListing();
		for (int k = 0; k < 16; k++) {
			Address a = z.add(8 * k);
			if (lst.getDefinedDataAt(a) == null) lst.createData(a, Undefined8DataType.dataType);
			if (st.getPrimarySymbol(a) == null || st.getPrimarySymbol(a).getSource() == SourceType.DEFAULT) st.createLabel(a, STATUS[k], SourceType.IMPORTED);
			lst.getCodeUnitAt(a).setComment(CommentType.EOL, STATUSNOTE[k]);
		}
	}

	void report(int own, int seeds, int skipped) {
		int words = code.values().stream().mapToInt(i -> i.n).sum();
		println(String.format("%d instructions in %d words (%d instructions reached from the ROM's own tables), %d functions, %d jumps to other functions", code.size(), words, own, functions, tails));
		println(String.format("Known at disassembly: pointer in %d of %d places that use it, adder mode in %d of %d, chip or peripheral in %d of %d register accesses", stat[1], stat[0], stat[3], stat[2], stat[5], stat[4]));
		int named = 0;
		for (int a : entries) if (label.containsKey(a)) named++;
		println(String.format("Functions with a documented name: %d of %d. Labels not used: %d. User program steps: %d", named, entries.size(), skipped + inside, userSteps));
		if (stat[6] > 0) println(stat[6] + " instructions differ from the analysis");
		for (int k = 0; k < Math.min(notes.size(), 20); k++) println("Note: " + notes.get(k));
		if (notes.size() > 20) println("... " + (notes.size() - 20) + " more notes");
	}
}

// Sets up HP-41 system and plug-in ROMs: traces the code from the ROM's own tables, follows the pointer,
// the adder mode and the selected chip through all routines, then disassembles, names and comments.
//
// Run it after importing NUT0.ROM (it offers to add NUT1 and NUT2) and again after adding modules.
// It rebuilds everything, but puts back your own names, comments, signatures, code and data (class Keep).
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
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.*;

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

	static final int DEC = 0, SEL = 1, P = 2, Q = 3, DADD = 4, PF = 5, CX = 6,
		CR = 7, CL = 8, SF = 9, NS = 17;		// flags: see flags()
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

	static final String[] FLAG = {
		"", "", "", "", "", "", "", "", "", "", "", "automatic execution", "double wide print", "lower case print", "card overwrite", "HP-IL printer mode", "HP-IL printer mode", "incomplete record", "", "", "",
		"printer enable", "numeric input", "ALPHA input", "range error ignore", "error ignore", "audio enable", "USER mode", "decimal point", "digit grouping",
		"catalog", "date format DMY", "manual I/O", "", "", "", "number of digits", "number of digits", "number of digits", "number of digits", "FIX", "ENG", "GRAD", "RAD",
		"continuous on", "data entry", "partial key sequence", "shift", "ALPHA mode", "low battery", "message", "SST", "PRGM mode", "I/O", "pause", "printer exists" };

	/**
	 * Follows the user and system flags, register 14, through C into ST.  CR: C is register 14, rotated right by that many digits;
	 * CL: digits 1-0 of C are digits CL+1 and CL of register 14; SF+n: the same for bit Sn.  HP calls 0, flags 48-55, status set 0.
	 * A bit that is changed is still the flag if ST then goes back to register 14.  Otherwise the routine only borrows the bit.
	 */
	void flags(Ins i, int[] s) {
		int w = i.w;
		if (i.perif) { s[CR] = s[CL] = TOP; return; }
		if ((w & 3) == 2) {
			int op = w >> 5, f = w >> 2 & 7;
			if (!(op == 2 || op >= 5 && op <= 7 || op >= 15 && op <= 21 || op == 30)) return;
			s[CR] = TOP;
			if (f < 5) s[CL] = TOP;			// not in M, S and XS
			return;
		}
		if ((w & 3) != 0) return;
		int l = w >> 2 & 15, v = w >> 6;
		boolean chip0 = s[DADD] < 0 || (s[DADD] & 0x3f0) == 0;		// unknown counts as chip 0, as HP's own code has it nearly always
		if (w == 0x3b8 && chip0 || w == 0x038 && s[DADD] == 14) { s[CR] = s[CL] = 0; return; }
		if (l == 15 && w != 0x3fc && DIGIT[v] > 0) {
			int d = DIGIT[v];
			boolean clean = s[CR] >= 0 && s[CL] == s[CR];
			s[CL] = s[CR] >= 0 && (clean || d >= 2 && d <= 12) ? (s[CR] + d) % 14 : TOP;
			s[CR] = clean ? (s[CR] + d) % 14 : TOP;
			return;
		}
		if (w == 0x358) { setStatus(s, s[CL]); return; }			// ST=C
		if (w == 0x398) { s[CL] = status(s); return; }			// C=ST
		if (w == 0x3d8) { int t = s[CL]; s[CL] = status(s); setStatus(s, t); return; }	// CST EX
		if (w == 0x3c4 || w == 0x298 || w == 0x2d8) { setStatus(s, TOP); return; }	// CLR ST, SB=F, FEXSB
		if ((l == 1 || l == 2) && v != 15 && DIGIT[v] < 8 && !savesStatus(i)) s[SF + DIGIT[v]] = TOP;
		if (w == 0x270 || w == 0x3f0 || w == 0x2f0 || w == 0x170 || w == 0x158 || w == 0x070 || w == 0x058 || w == 0x260 || w == 0x2a0 || w == 0x0a0 || w == 0x0e0 || w == 0x258
			|| w == 0x3e0 || w == 0x360 || w == 0x3a0 || w == 0x020 || l == 1 || l == 2 || l == 3 || l == 5 || l == 7 || l == 10 || l == 11 || w == 0) return;		// C stays as it is
		s[CR] = s[CL] = TOP;
	}

	static void setStatus(int[] s, int v) { for (int k = 0; k < 8; k++) s[SF + k] = v; }

	static int status(int[] s) { for (int k = 1; k < 8; k++) if (s[SF + k] != s[SF]) return TOP; return s[SF]; }

	Map<Integer, Boolean> saves = new HashMap<>();

	/** does ST go from here to register 14: C=ST or CST EX, then REGN=C 14, before something else gets into ST or C */
	boolean savesStatus(Ins i) {
		Boolean known = saves.get(i.a);
		if (known != null) return known;
		ArrayDeque<int[]> q = new ArrayDeque<>();
		Set<Integer> seen = new HashSet<>();
		q.add(new int[] { i.a + i.n, 0 });
		boolean yes = false;
		while (!q.isEmpty() && !yes && seen.size() < 400) {
			int[] e = q.poll();
			int a = e[0], inC = e[1];
			Ins j = code.get(a);
			if (j == null || !seen.add(a * 2 + inC)) continue;
			int l = j.w >> 2 & 15;
			if (!j.perif && (j.w & 3) == 0 && j.n == 1) {
				if (inC == 1 && j.w == 0x3a8) { yes = true; break; }
				if (inC == 0 && (j.w == 0x398 || j.w == 0x3d8)) inC = 1;
				else if (inC == 0 && (j.w == 0x358 || j.w == 0x3c4 || j.w == 0x298 || j.w == 0x2d8)) continue;
				else if (inC == 1 && (l == 14 || j.w == 0x038 || j.w == 0x198 || j.w == 0x0b0 || j.w == 0x1b0 || j.w == 0x1a0)) continue;
			}
			if (j.kind == J || j.kind == CJ || j.kind == C || j.kind == CC) q.add(new int[] { j.tgt, inC });
			if (j.kind != J && j.kind != R && j.kind != X) q.add(new int[] { j.stop >= 0 ? j.stop : a + j.n, inC });
		}
		saves.put(i.a, yes);
		return yes;
	}

	/** what a status instruction means if ST holds flags */
	String flagNote(int a) {
		Ins i = code.get(a);
		int[] s = state.get(a);
		int l = i.w >> 2 & 15, n = DIGIT[i.w >> 6];
		if (i.perif || i.n != 1 || s == null || (i.w & 3) != 0 || l < 1 || l > 3 || i.w >> 6 == 15 || n < 0 || n > 7 || s[SF + n] < 0 || s[SF + n] > 12) return null;
		if (l < 3 && !savesStatus(i)) return null;
		int f = 55 - 4 * s[SF + n] - n;
		return "S" + n + " = flag " + f + (f < 0 ? null : FLAG[f].isEmpty() ? "" : ", " + FLAG[f]);
	}

	/** effect of one instruction (calls excepted) on the state */
	void step(Ins i, int[] s) {
		flags(i, s);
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

	/** mainframe routines that a module calls in another adder mode than the mainframe does */
	Set<Integer> otherMode = new TreeSet<>();

	static int x0(int[] x) { return x == null ? BOT : x[DEC]; }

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
			// a module may call a mainframe routine in the other adder mode; the mainframe's own calls decide what the
			// routine is written for, and modules only count for routines that the mainframe itself does not call
			Set<Integer> decided = null;
			for (int stage = 0; stage < 2; stage++) {
			if (stage == 1) { decided = new HashSet<>(); for (int f : exits.keySet()) if (entryState.get(f)[DEC] != BOT) decided.add(f); }
			Set<Integer> fixed = decided;
			boolean ch = true;
			while (ch) {
				monitor.checkCancelled();
				boolean[] c = { false };
				for (int f : exits.keySet()) {
					int[] e = entryState.get(f);
					if (e[P] == BOT) continue;
					flow(f, fill(BOT), (t, s) -> {
						int[] x = entryState.get(t), r = resolve(s, e);
						if (e[DEC] == BOT) r[DEC] = apply(s[DEC], BOT);
						if (mainframe && t < 0x3000 && (f & 0xffff) >= 0x3000 && (fixed == null || fixed.contains(t))) {
							if (r[DEC] != x0(x)) otherMode.add(t);
							r[DEC] = BOT;
						}
						if (x != null && merge(x, r)) c[0] = true;
					});
				}
				ch = c[0];
			}
			}
			otherMode.removeIf(t -> entryState.get(t)[DEC] < 0);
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
			int[] e = entryState.get(f)[P] == BOT ? unknown : entryState.get(f);
			if (e[DEC] == BOT) { e = e.clone(); e[DEC] = 0; }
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

	// ------------------------------------------------------------------ what each routine takes in

	/**
	 * Follows every digit of the registers from the start of a routine to the places where it is used.  A digit
	 * that is used before the routine sets it is an input, and the kind of use tells what it is.
	 */
	class Inputs {
		// slots: 14 digits each of A B C M N, two of G, then the pointers, the data address and the status bits
		static final int A = 0, B = 14, C = 28, M = 42, N = 56, G = 70, PT = 72, QT = 73, DA = 74, S0 = 75, SLOTS = 89;
		// kinds of use
		static final int NUM = 1, BIN = 2, ROMADR = 4, DATADR = 8, TEST = 16, STORE = 32, STACK = 64, CHAR = 128, LCD = 256, FLAG = 512, OTHER = 1024, WEAK = 2048, CARRY = 4096, MADE = 8192;
		// CARRY: only a carry from below gets here; MADE: an address made from the input by arithmetic

		/** for each slot the inputs it may hold: unchanged (e0, e1) or worked on (d0, d1) */
		class V {
			long[] e0 = new long[SLOTS], e1 = new long[SLOTS], d0 = new long[SLOTS], d1 = new long[SLOTS];
			V copy() { V v = new V(); v.e0 = e0.clone(); v.e1 = e1.clone(); v.d0 = d0.clone(); v.d1 = d1.clone(); return v; }
			void clear(int k) { e0[k] = e1[k] = d0[k] = d1[k] = 0; }
			void clear(int from, int n) { for (int k = from; k < from + n; k++) clear(k); }
			void set(int k, V v, int j) { e0[k] = v.e0[j]; e1[k] = v.e1[j]; d0[k] = v.d0[j]; d1[k] = v.d1[j]; }
			boolean join(int k, V v, int j) {
				long a = e0[k] | v.e0[j], b = e1[k] | v.e1[j], c = d0[k] | v.d0[j], d = d1[k] | v.d1[j];
				boolean ch = a != e0[k] || b != e1[k] || c != d0[k] || d != d1[k];
				e0[k] = a; e1[k] = b; d0[k] = c; d1[k] = d;
				return ch;
			}
			boolean join(V v) { boolean ch = false; for (int k = 0; k < SLOTS; k++) ch |= join(k, v, k); return ch; }
			/** slot k becomes something computed from what it held and from slot j of v (j < 0: nothing else) */
			void derive(int k, V v, int j) {
				d0[k] |= e0[k]; d1[k] |= e1[k]; e0[k] = e1[k] = 0;
				if (j >= 0) { d0[k] |= v.e0[j] | v.d0[j]; d1[k] |= v.e1[j] | v.d1[j]; }
			}
		}

		V entry() {
			V v = new V();
			for (int k = 0; k < SLOTS; k++) if (k < 64) v.e0[k] = 1L << k; else v.e1[k] = 1L << k - 64;
			return v;
		}

		/** the operating system's main loop and the error exit: they start again from memory, no register is an input */
		final int[] LOOP = { 0x0000, 0x0002, 0x00C2, 0x00C6, 0x00C7, 0x00F0, 0x00F1, 0x0106, 0x0108, 0x011B, 0x011D, 0x0180, 0x0184, 0x018C, 0x01A6, 0x0232, ERROR };

		class Sum { int[] use = new int[SLOTS]; V out; boolean pKnown; int pValue = -1; }
		Map<Integer, Sum> sum = new HashMap<>();
		boolean changed;

		/** slot k is used in a way that depends on its value; worked: also when it is the result of arithmetic on an input */
		void use(Sum f, V v, int k, int kind, boolean worked) {
			mark(f, v.e0[k], 0, kind);
			mark(f, v.e1[k], 64, kind);
			if (!worked) return;
			if ((kind & (ROMADR | DATADR)) != 0) kind = kind & ~(ROMADR | DATADR) | MADE;
			mark(f, v.d0[k], 0, kind);
			mark(f, v.d1[k], 64, kind);
		}

		void mark(Sum f, long bits, int base, int kind) {
			for (; bits != 0; bits &= bits - 1) {
				int k = base + Long.numberOfTrailingZeros(bits);
				if ((f.use[k] | kind) != f.use[k]) { f.use[k] |= kind; changed = true; }
			}
		}

		void uses(Sum f, V v, int from, int n, int kind, boolean worked) { for (int k = from; k < from + n; k++) use(f, v, k, kind, worked); }

		void step(Ins i, V v, Sum f) {
			int w = i.w, x = w >> 6;
			if (i.perif) {
				if ((w & 0x3f) == 0x3a || (w & 0x3f) == 0x3b) v.clear(C, 14);
				if (w == 7) uses(f, v, C, 14, OTHER, false);
				return;
			}
			int[] s = state.get(i.a);
			if (s == null) s = fill(TOP);
			int ptSlot = s[SEL] == 1 ? QT : PT, pt = ptr(s);
			if ((w & 3) == 2) { field(w, v, f, s, pt, ptSlot); if (i.fold) field(i.w2, v, f, s, pt, ptSlot); return; }
			if ((w & 3) != 0) return;
			int l = w >> 2 & 15, d = DIGIT[x];
			V o = v.copy();
			switch (w) {
				case 0x130: v.clear(C, 3); return;
				case 0x158: for (int k = 0; k < 14; k++) v.set(M + k, o, C + k); return;
				case 0x198: for (int k = 0; k < 14; k++) v.set(C + k, o, M + k); return;
				case 0x1d8: for (int k = 0; k < 14; k++) { v.set(C + k, o, M + k); v.set(M + k, o, C + k); } return;
				case 0x070: for (int k = 0; k < 14; k++) v.set(N + k, o, C + k); return;
				case 0x0b0: for (int k = 0; k < 14; k++) v.set(C + k, o, N + k); return;
				case 0x0f0: for (int k = 0; k < 14; k++) { v.set(C + k, o, N + k); v.set(N + k, o, C + k); } return;
				case 0x1a0: v.clear(A, 42); return;
				case 0x370: case 0x3b0: uses(f, v, C, 14, OTHER, false); uses(f, v, A, 14, OTHER, false); for (int k = 0; k < 14; k++) v.derive(C + k, o, A + k); return;
				case 0x358: statusFromC(v, o); return;
				case 0x398: cFromStatus(v, o); return;
				case 0x3d8: statusFromC(v, o); cFromStatus(v, o); return;
				case 0x3c4: v.clear(S0, 8); return;
				case 0x258: uses(f, v, S0, 8, OTHER, true); return;
				case 0x2d8: uses(f, v, S0, 8, OTHER, true); v.clear(S0, 8); return;
				case 0x298: v.clear(S0, 8); return;
				case 0x220: v.clear(C + 3, 2); return;
				case 0x1b0: v.clear(C + 3, 4); return;
				case 0x170: uses(f, v, C + 3, 4, ROMADR, true); return;
				case 0x1e0: uses(f, v, C + 3, 4, ROMADR, true); return;
				case 0x330: uses(f, v, C + 3, 4, ROMADR, true); v.clear(C, 3); return;
				case 0x270: uses(f, v, C, 3, DATADR, true); v.clear(DA); return;
				case 0x3f0: uses(f, v, C, 2, OTHER, true); return;
				case 0x2f0: case 0x038: {
					if (s[DADD] < 0) use(f, v, DA, DATADR, true);
					if (w == 0x038) v.clear(C, 14); else uses(f, v, C, 14, s[DADD] >= 0 && s[DADD] < 5 ? STACK : STORE, false);
					return;
				}
				case 0x3d4: case 0x3dc: v.derive(ptSlot, v, -1); return;
				case 0x120: use(f, v, PT, TEST, true); use(f, v, QT, TEST, true); return;
			}
			if (l == 4) {
				if (pt >= 0) v.clear(C + pt); else use(f, v, ptSlot, OTHER, true);
				v.derive(ptSlot, v, -1);
			}
			else if (l == 7) v.clear(ptSlot);
			else if (l == 5) { if (pt < 0) use(f, v, ptSlot, TEST, true); }
			else if ((l == 1 || l == 2) && d >= 0) v.clear(S0 + d);
			else if (l == 3 && d >= 0) use(f, v, S0 + d, FLAG, false);
			else if (l == 15 && d > 0) for (int k = 0; k < 14; k++) v.set(C + k, o, C + (k + d) % 14);
			else if (l == 0 && w >= 0x200) uses(f, v, C, 2, CHAR, true);
			else if (l == 10 || l == 14) {
				boolean peripheral = s[PF] >= 0xf0 && (s[DADD] < 0 || (s[DADD] & 0x3f0) == 0x010);
				if (!peripheral && s[DADD] < 0) use(f, v, DA, DATADR, true);
				if (l == 14) v.clear(C, 14);
				else if (peripheral) uses(f, v, C, x >= 7 && s[PF] == 0xfd ? 3 : 14, x >= 7 && s[PF] == 0xfd ? LCD : STORE, true);
				else uses(f, v, C, 14, s[DADD] >= 0 && (s[DADD] & 0x3f0) == 0 && x < 5 ? STACK : STORE, false);
			}
			else if (w == 0x058 || w == 0x098 || w == 0x0d8) {
				int lo = pt == 13 ? 0 : pt, hi = pt == 13 ? 13 : pt + 1;
				if (pt < 0) {
					use(f, v, ptSlot, OTHER, true);
					if (w != 0x058) uses(f, v, G, 2, CHAR, true);
					if (w != 0x098) { uses(f, v, C, 14, CHAR | WEAK, true); v.clear(G, 2); }
					return;
				}
				if (w != 0x098) { uses(f, v, C + lo, 1, CHAR, false); uses(f, v, C + hi, 1, CHAR, false); v.set(G, o, C + lo); v.set(G + 1, o, C + hi); }
				if (w != 0x058) { v.set(C + lo, o, G); v.set(C + hi, o, G + 1); }
			}
		}

		void statusFromC(V v, V o) { for (int k = 0; k < 8; k++) v.set(S0 + k, o, C + k / 4); }
		void cFromStatus(V v, V o) { for (int k = 0; k < 2; k++) { v.set(C + k, o, S0 + 4 * k); for (int j = 1; j < 4; j++) v.join(C + k, o, S0 + 4 * k + j); } }

		void field(int w, V v, Sum f, int[] s, int pt, int ptSlot) {
			int op = w >> 5, fl = w >> 2 & 7, lo = 0, hi = 13;
			boolean weak = false;
			if (pt < 0 && (fl == 0 || fl == 2) && s[DEC] != 1) {	// unknown pointer in address arithmetic: HP's convention is 3
				use(f, v, ptSlot, OTHER, true);
				pt = 3;
			}
			switch (fl) {
				case 0: if (pt >= 0) lo = hi = pt; else weak = true; break;
				case 1: hi = 2; break;
				case 2: if (pt >= 0) hi = pt; else weak = true; break;
				case 4: if (s[P] >= 0 && s[Q] >= 0) { lo = s[P]; hi = s[Q] < lo ? 13 : s[Q]; } else weak = true; break;
				case 5: lo = hi = 2; break;
				case 6: lo = 3; hi = 12; break;
				case 7: lo = 13; break;
			}
			if (weak) { if (fl == 4) { use(f, v, PT, OTHER, true); use(f, v, QT, OTHER, true); } else use(f, v, ptSlot, OTHER, true); }
			int wk = weak ? WEAK : 0, ar = (s[DEC] != 0 ? NUM : BIN) | wk;
			V o = v.copy();
			if (op <= 2) { if (!weak) v.clear(op * 14 + lo, hi - lo + 1); return; }
			if (op <= 8) {
				int d = op == 3 || op == 8 ? A : op == 4 || op == 7 ? B : op == 5 ? A : C, e = op == 3 ? B : op == 4 ? A : op == 5 || op == 7 || op == 8 ? C : B;
				boolean both = op == 3 || op == 5 || op == 7;
				for (int k = lo; k <= hi; k++) {
					if (weak) { v.join(d + k, o, e + k); if (both) v.join(e + k, o, d + k); }
					else { v.set(d + k, o, e + k); if (both) v.set(e + k, o, d + k); }
				}
				return;
			}
			if (op <= 21) {
				int d = op <= 14 ? A : C, x = op <= 14 || op == 16 || op == 18 ? A : op == 20 || op == 21 ? -1 : C;
				int y = op == 9 || op == 12 ? B : op == 10 || op == 14 || op == 15 || op == 16 || op == 18 || op >= 20 ? C : -1;
				for (int k = lo; k <= hi; k++) {
					if (x >= 0) use(f, v, x + k, y < 0 && s[DEC] != 1 && k > lo + 3 ? CARRY : ar, false);
					if (y >= 0) use(f, v, y + k, ar, false);
				}
				for (int k = lo; k <= hi; k++) { if (x != d && !weak) v.clear(d + k); if (x >= 0) v.derive(d + k, o, x + k); if (y >= 0) v.derive(d + k, o, y + k); }
				return;
			}
			if (op <= 27) {
				int x = op == 22 ? B : op == 23 ? C : A, y = op == 24 || op == 27 ? C : op == 25 ? B : -1;
				for (int k = lo; k <= hi; k++) { use(f, v, x + k, TEST | wk, false); if (y >= 0) use(f, v, y + k, TEST | wk, false); }
				return;
			}
			int r = op == 28 || op == 31 ? A : op == 29 ? B : C;
			if (weak) { for (int k = lo; k <= hi; k++) for (int j = Math.max(lo, k - 1); j <= Math.min(hi, k + 1); j++) v.join(r + k, o, r + j); return; }
			for (int k = lo; k <= hi; k++) { int j = op == 31 ? k - 1 : k + 1; if (j < lo || j > hi) v.clear(r + k); else v.set(r + k, o, r + j); }
		}

		/** applies a call: what the callee uses, then what it leaves.  Returns null when it does not come back */
		V call(int t, V v, Sum f) {
			if (mainframe && in(LOOP, t)) return null;
			Sum c = sum.get(t);
			if (c == null) {			// not loaded: nothing is known about it
				V r = new V();
				return r;
			}
			for (int k = 0; k < SLOTS; k++) if (c.use[k] != 0) { boolean w = (c.use[k] & (ROMADR | DATADR | MADE | CHAR | LCD)) != 0; use(f, v, k, c.use[k], w || k >= G); }
			if (c.out == null) return null;
			V r = new V();
			for (int k = 0; k < SLOTS; k++) {
				for (int b = 0; b < 2; b++) {
					for (long m = b == 0 ? c.out.e0[k] : c.out.e1[k]; m != 0; m &= m - 1) r.join(k, v, 64 * b + Long.numberOfTrailingZeros(m));
					for (long m = b == 0 ? c.out.d0[k] : c.out.d1[k]; m != 0; m &= m - 1) { V t2 = new V(); t2.derive(0, v, 64 * b + Long.numberOfTrailingZeros(m)); r.join(k, t2, 0); }
				}
			}
			return r;
		}

		void routine(int fn, Sum f) {
			Map<Integer, V> st = new HashMap<>();
			ArrayDeque<Integer> q = new ArrayDeque<>();
			st.put(fn, entry());
			q.add(fn);
			while (!q.isEmpty()) {
				int a = q.poll();
				Ins i = code.get(a);
				if (i == null) continue;
				V v = st.get(a).copy();
				int next = i.stop >= 0 ? i.stop : a + i.n;
				step(i, v, f);
				if (i.kind == R || i.kind == RC) leave(f, v);
				int[] table = i.kind == X ? tableAt.get(a) : null;
				if (table != null) for (int k = 1; k < table.length; k++) tail(table[k], v, f);
				if (i.kind == J || i.kind == CJ) { if (entries.contains(i.tgt) && i.tgt != fn || !code.containsKey(i.tgt)) tail(i.tgt, v, f); else go(st, q, i.tgt, v); }
				if (i.kind == HP41SetupROM.C || i.kind == CC) {
					V r = call(i.tgt, v, f);
					if (i.kind == CC) go(st, q, next, v);
					if (r != null && kind(i.tgt) > K_ERROR) { go(st, q, next, r); if (i.skp > 0) go(st, q, next + i.skp, r); }
					continue;
				}
				if (i.kind != J && i.kind != R && i.kind != X) { if (entries.contains(next) && next != fn) tail(next, v, f); else go(st, q, next, v); }
			}
		}

		void leave(Sum f, V v) { if (f.out == null) { f.out = v.copy(); changed = true; } else if (f.out.join(v)) changed = true; }

		void tail(int t, V v, Sum f) { V r = call(t, v, f); if (r != null && !noReturn.contains(t)) leave(f, r); }

		void go(Map<Integer, V> st, ArrayDeque<Integer> q, int a, V v) {
			if (!code.containsKey(a)) return;
			V o = st.get(a);
			if (o == null) { st.put(a, v.copy()); q.add(a); }
			else if (o.join(v)) q.add(a);
		}

		void run() throws Exception {
			for (int f : exits.keySet()) sum.put(f, new Sum());
			do {
				monitor.checkCancelled();
				changed = false;
				for (int f : sum.keySet()) routine(f, sum.get(f));
			} while (changed);
		}

		// ---------------------------------------------------------------- types and signatures

		Map<String, DataType> type = new HashMap<>();

		/** the data types, in the category HP41 */
		void types() throws Exception {
			DataTypeManager m = currentProgram.getDataTypeManager();
			CategoryPath c = new CategoryPath("/HP41");
			// a register: whole or in parts.  The struct must not name ms as well, or the decompiler splits stores in two
			StructureDataType f = new StructureDataType(c, "nutfields", 8, m);
			f.replaceAtOffset(6, UnsignedShortDataType.dataType, 2, "x", "digits 2-0: exponent, field X");
			UnionDataType u = new UnionDataType(c, "nutreg", m);
			u.add(UnsignedLongLongDataType.dataType, "w", "all 14 digits, field W");
			u.add(UnsignedInteger6DataType.dataType, "ms", "digits 13-3: sign and mantissa");
			u.add(f, "f", "all 14 digits too, with field X by name");
			DataType r = m.addDataType(u, DataTypeConflictHandler.REPLACE_HANDLER);
			type.put("nutreg", r);
			StructureDataType s = new StructureDataType(c, "nutstatus", 0, m);
			s.setPackingEnabled(true);
			for (int k = 7; k >= 0; k--) s.addBitField(ByteDataType.dataType, 1, "S" + k, null);
			type.put("nutstatus", m.addDataType(s, DataTypeConflictHandler.REPLACE_HANDLER));
			Object[][] t = { { r, "hpnum", "hpsignexp", "hpmantissa", "hpval", "hpreg", "memaddr" },
				{ UnsignedLongLongDataType.dataType, "datareg", "alpha7", "hpflags" },
				{ UnsignedShortDataType.dataType, "regaddr", "bin12", "hpbyte" }, { ByteDataType.dataType, "lcdchar", "ptrdigit" } };
			for (Object[] g : t) for (int k = 1; k < g.length; k++)
				type.put((String) g[k], m.addDataType(new TypedefDataType(c, (String) g[k], (DataType) g[0], m), DataTypeConflictHandler.REPLACE_HANDLER));
			DataType w = m.addDataType(new TypedefDataType(c, "romword", UnsignedShortDataType.dataType, m), DataTypeConflictHandler.REPLACE_HANDLER);
			type.put("romaddr", m.addDataType(new TypedefDataType(c, "romaddr", new PointerDataType(w, 2, m), m), DataTypeConflictHandler.REPLACE_HANDLER));
		}

		/** "12-3, 0" for a set of digits */
		String digits(int set) {
			StringBuilder b = new StringBuilder();
			for (int k = 13; k >= 0; k--) {
				if ((set >> k & 1) == 0) continue;
				int e = k;
				while (e > 0 && (set >> e - 1 & 1) != 0) e--;
				b.append(b.length() > 0 ? ", " : "").append(k == e ? "" + k : k + "-" + e);
				k = e;
			}
			return b.toString();
		}

		class In { String reg, type, note; }

		int signatures, params, conflicts;
		TreeMap<String, Integer> count = new TreeMap<>();
		List<String> odd = new ArrayList<>();

		/** the inputs of routine f that come in registers */
		List<In> list(int f) {
			List<In> l = new ArrayList<>();
			if (mainframe && in(LOOP, f)) return l;
			int[] u = sum.get(f).use;
			for (int r = 0; r < 5; r++) {
				char name = "ABCMN".charAt(r);
				int set = 0, kinds = 0, clash = 0;
				for (int hi = 13; hi >= 0; hi--) {			// one run of digits after the other
					if ((u[14 * r + hi] & ~(WEAK | CARRY)) == 0) continue;
					int lo = hi, k = 0, m = 0;
					while (lo >= 0 && (u[14 * r + lo] & ~(WEAK | CARRY)) != 0) { k |= u[14 * r + lo]; m |= 1 << lo; lo--; }
					lo++;
					// the top end of a register that is only carried along in a sum or a store is not an input
					boolean carried = lo > 0 && hi - lo < 11 && (k & ~(STORE | STACK | OTHER | WEAK | CARRY)) == 0;
					if (!carried) { set |= m; kinds |= k; }
					hi = lo;
				}
				if (set == 0) continue;
				for (int d = 0; d < 14; d++) if ((u[14 * r + d] & NUM) != 0 && (u[14 * r + d] & (ROMADR | DATADR)) != 0) clash |= 1 << d;
				In in = new In();
				in.reg = "" + name;
				boolean low = (set & ~7) == 0;
				if ((set & ~3) == 0) in.type = "hpbyte";
				else if (low) in.type = (kinds & (DATADR | MADE)) != 0 ? "regaddr" : "bin12";
				else if ((set & ~0x78) == 0 && (kinds & (ROMADR | MADE)) != 0 && r < 3) in.type = "romaddr";
				else if ((set & 0xf) == 0xf && (set & 0xf0) == 0 && (kinds & NUM) == 0) in.type = "memaddr";
				else {
					int man = 0;
					for (int d = 3; d < 13; d++) man |= u[14 * r + d];
					if ((set & ~0x2007) == 0 && (set & 0x2000) != 0 && (kinds & NUM) != 0) in.type = "hpsignexp";
					else if ((set & ~0x1ff8) == 0 && (man & NUM) != 0) in.type = "hpmantissa";
					else in.type = (man & NUM) != 0 || (set & 0x1ff8) == 0x1ff8 && (kinds & NUM) != 0 ? "hpnum" : (man & STACK) != 0 ? "hpval" : "hpreg";
				}
				if (low) in.reg += "_x";
				else if (in.type.equals("romaddr")) in.reg += "_adr";
				in.note = "digits " + digits(set) + ": " + words(kinds);
				if ((clash & 0x1ff8) != 0) { conflicts++; odd.add(at(f) + " " + label.getOrDefault(f, "") + ": digits " + digits(clash) + " of " + name + " are used as a number and as an address"); in.note += "; used as a number and as an address"; }
				l.add(in);
			}
			if (u[G] != 0 || u[G + 1] != 0) l.add(simple("G", "lcdchar", words(u[G] | u[G + 1])));
			int[] e = entryState.get(f);
			if (u[PT] != 0 && e[P] < 0) l.add(simple("P", "ptrdigit", "pointer"));
			if (u[QT] != 0 && e[HP41SetupROM.Q] < 0) l.add(simple("Q", "ptrdigit", "pointer"));
			return l;
		}

		In simple(String r, String t, String n) { In i = new In(); i.reg = r; i.type = t; i.note = n; return i; }

		String words(int k) {
			String[] n = { "decimal arithmetic", "binary arithmetic", "ROM address", "data address", "tested", "stored", "stored in the stack", "character", "display", "status", "other" };
			StringBuilder b = new StringBuilder();
			if ((k & MADE) != 0 && (k & (ROMADR | DATADR)) == 0) b.append("address");
			for (int i = 0; i < n.length; i++) if ((k >> i & 1) != 0) b.append(b.length() > 0 ? ", " : "").append(n[i]);
			return b.toString();
		}

		/** what is not in the signature: status bits, a pointer that every caller sets alike, the chip */
		String others(int f) {
			if (mainframe && in(LOOP, f)) return "";
			int[] u = sum.get(f).use, e = entryState.get(f);
			StringBuilder b = new StringBuilder();
			for (int k = 0; k < 14; k++) if ((u[S0 + k] & (FLAG | TEST | OTHER)) != 0) b.append(b.length() > 0 ? ", " : "status ").append("S" + k);
			if (u[PT] != 0 && e[P] >= 0) b.append(b.length() > 0 ? "; " : "").append("P = " + e[P]);
			if (u[QT] != 0 && e[HP41SetupROM.Q] >= 0) b.append(b.length() > 0 ? "; " : "").append("Q = " + e[HP41SetupROM.Q]);
			if (u[DA] != 0) b.append(b.length() > 0 ? "; " : "").append(e[HP41SetupROM.DADD] >= 0 && (e[HP41SetupROM.DADD] & 0x3f0) == 0 ? "chip 0 selected" : "the selected data address");
			return b.toString();
		}

		void sign(Function fn, List<In> l) throws Exception {
			List<ParameterImpl> ps = new ArrayList<>();
			for (In i : l) {
				ParameterImpl q = new ParameterImpl(i.reg, type.get(i.type), storage(i.reg), currentProgram);
				q.setComment(i.note);
				ps.add(q);
			}
			fn.updateFunction("__nut", new ReturnParameterImpl(VoidDataType.dataType, currentProgram), ps, Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS);
		}

		/** the instructions that the decompiler sees for routine f, which runs on into the next routine if the code does */
		Set<Integer> reach(int f) {
			ArrayDeque<Integer> q = new ArrayDeque<>(List.of(f));
			Set<Integer> seen = new TreeSet<>();
			while (!q.isEmpty()) {
				int a = q.poll();
				Ins i = code.get(a);
				if (i == null || !seen.add(a)) continue;
				if ((i.kind == J || i.kind == CJ) && (i.tgt == f || !entries.contains(i.tgt))) q.add(i.tgt);
				if (i.kind != J && i.kind != R && i.kind != X) { q.add(i.stop >= 0 ? i.stop : a + i.n); if (i.skp > 0) q.add(a + i.n + i.skp); }
			}
			return seen;
		}

		Map<Integer, List<In>> signed = new TreeMap<>();

		void sign(Function fn, int f) throws Exception {
			if (!sum.containsKey(f)) return;
			List<In> l = list(f);
			sign(fn, l);
			signed.put(f, l);
		}

		/** the decompiler cannot digest a few combinations: leave out the input that upsets it, and say so */
		void check() throws Exception {
			DecompInterface d = new DecompInterface();
			Set<Integer> sites = new HashSet<>();
			try {
				d.openProgram(currentProgram);
				for (Map.Entry<Integer, List<In>> m : new ArrayList<>(signed.entrySet())) {
					monitor.checkCancelled();
					Function fn = currentProgram.getFunctionManager().getFunctionAt(at(m.getKey()));
					List<In> l = m.getValue();
					if (fn == null) continue;
					if (!d.decompileFunction(fn, 30, monitor).decompileCompleted()) {
						String what = null;
						// one call at a time without its arguments, then one input at a time
						for (int a : reach(m.getKey())) {
							Ins c = code.get(a);
							if (what != null) break;
							if (c.tgt < 0 || c.kind == N || !signed.containsKey(c.tgt) || signed.get(c.tgt).isEmpty()) continue;
							HighFunctionDBUtil.writeOverride(fn, at(a), new FunctionDefinitionDataType("noargs"));
							d.flushCache();
							if (d.decompileFunction(fn, 30, monitor).decompileCompleted()) {
								what = "the arguments of the call at " + at(a) + " are not shown";
								Function g = currentProgram.getFunctionManager().getFunctionAt(at(c.tgt));
								if (!sites.add(a) && g != null) {	// an override holds for one routine only, and a second one runs through here
									StringBuilder b = new StringBuilder();
									for (In x : signed.get(c.tgt)) b.append(b.length() > 0 ? ", " : "").append(x.type + " " + x.reg);
									sign(g, new ArrayList<>());
									signed.put(c.tgt, new ArrayList<>());
									CodeUnit u = currentProgram.getListing().getCodeUnitAt(at(c.tgt));
									String o = u.getComment(CommentType.PLATE);
									u.setComment(CommentType.PLATE, (o == null ? "" : o + "\n") + "inputs: " + b + " (not in the signature, because the decompiler fails on a caller with it)");
								}
							}
							else for (Symbol y : currentProgram.getSymbolTable().getSymbols(at(a))) if (y.getName().startsWith("prt")) y.delete();
						}
						for (int k = 0; k < l.size() && what == null; k++) {
							List<In> t = new ArrayList<>(l);
							In gone = t.remove(k);
							sign(fn, t);
							d.flushCache();
							if (d.decompileFunction(fn, 30, monitor).decompileCompleted()) { signed.put(m.getKey(), t); what = "input " + gone.type + " " + gone.reg + " is not in the signature"; }
						}
						if (what == null) { sign(fn, l); what = "does not decompile"; }
						CodeUnit u = currentProgram.getListing().getCodeUnitAt(at(m.getKey()));
						String c = u.getComment(CommentType.PLATE);
						u.setComment(CommentType.PLATE, (c == null ? "" : c + "\n") + what + ", because the decompiler fails with it");
						odd.add(at(m.getKey()) + " " + fn.getName() + ": " + what);
					}
				}
				for (List<In> l : signed.values()) {
					if (!l.isEmpty()) signatures++;
					for (In i : l) { params++; count.merge(i.type, 1, Integer::sum); }
				}
			}
			finally { d.dispose(); }
		}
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

	/** or Ghidra's analysis starts on the changes in the background and makes functions of its own */
	@Override
	public AnalysisMode getScriptAnalysisMode() { return AnalysisMode.DISABLED; }

	@Override
	public void run() throws Exception {
		if (currentProgram == null || !currentProgram.getLanguageID().getIdAsString().startsWith("Nut:")) {
			popup("Open a program with the language Nut first (File > Import File, Raw Binary, language Nut, base address 0).");
			return;
		}
		Keep keep = new Keep();
		keep.save();
		nameImported();
		removeAbsent(currentProgram, -1);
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
			if (img[4] != null) { label.put(DIAG, "DIAGNOSTIC"); plate.put(DIAG, DIAGNOTE); }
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
				if (f < 0x10) setStatus(e, 0);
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
		int[] fromLabel = unknown.clone();		// nobody is known to call it: says nothing about the adder mode
		fromLabel[DEC] = BOT;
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
			if (trace(List.of(a), true)) { roots.put(a, fromLabel.clone()); seeds++; }
			else skipped++;
		}
		// a page without a function table (a second bank): start from its port-dependent calls, which are hard to mistake
		int guessed = 0;
		for (int p : bare) for (int pass = 0; pass < 2; pass++) for (int a = p << 12; a < (p << 12) + 0xffd; a++) {
			if (code.containsKey(a) || inline.containsKey(a)) continue;
			Ins i = decode(a, false, false);
			if (i.n != 3 || i.tgt >>> 12 != p) continue;
			for (int t : new int[] { i.tgt, a }) if (!code.containsKey(t) && trace(List.of(t), true)) { roots.put(t, fromLabel.clone()); guessed++; }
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

		inputs = new Inputs();
		inputs.run();
		for (int f : otherMode) plate.merge(f, "a module calls this in the other adder mode", (x, y) -> x + "\n" + y);
		for (int f : inputs.sum.keySet()) {
			String o = inputs.others(f);
			if (!o.isEmpty()) plate.merge(f, "also reads: " + o, (x, y) -> x + "\n" + y);
		}

		apply(owner, plate, names, arrays, eol, dataRef, user);
		keep.restore();
		report(own, seeds, skipped);
		println(keep.report);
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
				int[] e = function.clone();
				setStatus(e, 0);		// 0FBF, 24C0 and 2FBD load flags 48-55 into ST before they jump to the function
				roots.put(a, e);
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
		// the Program Trees window has its own copy of the name, which does not follow the block
		Listing listing = currentProgram.getListing();
		for (String tree : listing.getTreeNames()) for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (b.getStart().getAddressSpace() != rom) continue;
			ProgramFragment g = listing.getFragment(tree, b.getStart());
			if (g == null || !g.getName().equalsIgnoreCase(rom.getName()) || listing.getFragment(tree, b.getName()) != null) continue;
			g.setName(b.getName());
			println("Named the folder in " + tree + " " + b.getName());
		}
	}

	static final int DIAG = 0x4000;
	static final String DIAGNOTE = "entry point of a ROM at page 4 that takes over the calculator, such as HP's service module\n" +
		"called at every wake-up, from light sleep (0180) and from deep sleep (01AD), and before going back to light sleep\n" +
		"no ROM at page 4: the word here reads as 0, and the call returns at once";

	/** Ghidra names a call only if there is memory at its target: one word for each known entry point of a page that is not loaded */
	void nameAbsent(ReferenceManager rm, FunctionManager fm, Listing lst) throws Exception {
		TreeMap<Integer, String> known = new TreeMap<>();
		if (img[6] == null) known.putAll(readLabels("SYSTEMLABELS.TXT", 0x6fd1, 0x6fee, 0));
		if (img[4] == null) known.put(DIAG, "DIAGNOSTIC");
		int n = 0;
		for (Map.Entry<Integer, String> k : known.entrySet()) {
			Address a = at(k.getKey());
			if (!rm.hasReferencesTo(a) || currentProgram.getMemory().getBlock(a) != null) continue;
			MemoryBlock b = currentProgram.getMemory().createUninitializedBlock("ROM" + Integer.toHexString(k.getKey()).toUpperCase() + ABSENT, a, 2, false);
			b.setExecute(true); b.setWrite(false);
			b.setComment("Page not loaded; only here to give the entry point a name");
			fm.createFunction(k.getValue(), a, new AddressSet(a, a.add(1)), SourceType.IMPORTED);
			lst.getCodeUnitAt(a).setComment(CommentType.PLATE, k.getKey() == DIAG ? DIAGNOTE : "in the printer ROM, page 6, which is not loaded");
			n++;
		}
		if (n > 0) println("Named " + n + " entry points in pages that are not loaded");
	}

	static final String ABSENT = "_absent";

	/** takes out what nameAbsent added, in one page or, for -1, in all of them */
	static void removeAbsent(Program program, int page) throws Exception {
		for (MemoryBlock b : program.getMemory().getBlocks())
			if (!b.isInitialized() && b.getName().endsWith(ABSENT) && (page < 0 || b.getStart().getOffset() / 8192 == page))
				program.getMemory().removeBlock(b, ghidra.util.task.TaskMonitor.DUMMY);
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

	static final String CPU = "ABCMN";

	Address cpu(int k) { return currentProgram.getAddressFactory().getAddressSpace("cpu").getAddressInThisSpaceOnly(8 * k + 8); }

	/** where A, B_x, G and so on are kept: A, B, C, M and N in the space cpu, see nut.slaspec */
	VariableStorage storage(String n) throws Exception {
		int k = n.length() == 1 || n.charAt(1) == '_' ? CPU.indexOf(n.charAt(0)) : -1;
		if (k < 0) return new VariableStorage(currentProgram, reg(n));
		if (n.length() == 1) return new VariableStorage(currentProgram, cpu(k), 8);
		return new VariableStorage(currentProgram, cpu(k).add(n.endsWith("_adr") ? 4 : 6), 2);		// digits 6-3 or 2-0
	}

	/** gives A, B, C, M, N and ST their name and type */
	void cpu(SymbolTable st) throws Exception {
		MemoryBlock b = currentProgram.getMemory().getBlock(cpu(0));
		if (b != null && b.getSize() < 8 * CPU.length() + 1) { currentProgram.getMemory().removeBlock(b, monitor); b = null; }		// older version, without ST
		if (b == null) currentProgram.getMemory().createUninitializedBlock("CPU", cpu(0), 8 * CPU.length() + 1, false);
		// what is not writable is constant to the decompiler
		currentProgram.getMemory().getBlock(cpu(0)).setWrite(true);
		Listing lst = currentProgram.getListing();
		for (int k = 0; k <= CPU.length(); k++) {
			Address a = cpu(k);
			boolean status = k == CPU.length();
			lst.clearCodeUnits(a, a.add(status ? 0 : 7), false);
			lst.createData(a, inputs.type.get(status ? "nutstatus" : "nutreg"));
			if (st.getPrimarySymbol(a) == null || st.getPrimarySymbol(a).getSource() == SourceType.DEFAULT) st.createLabel(a, status ? "ST" : CPU.substring(k, k + 1), SourceType.IMPORTED);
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
		// all functions, also those from Ghidra's analysis: one that is left makes the new ones that it overlaps fail
		List<Address> old = new ArrayList<>();
		for (Function f : fm.getFunctions(all, true)) old.add(f.getEntryPoint());
		for (Address a : old) fm.removeFunction(a);
		for (AddressRange r : all) {
			clearListing(r.getMinAddress(), r.getMaxAddress());
			currentProgram.getProgramContext().remove(r.getMinAddress(), r.getMaxAddress(), reg("contextreg"));
			rm.removeAllReferencesFrom(r.getMinAddress(), r.getMaxAddress());
		}
		for (Symbol s : st.getSymbols(all, SymbolType.LABEL, true)) if (s.getSource() != SourceType.DEFAULT) s.delete();

		int flagged = 0, statusOps = 0;
		for (Ins i : code.values()) {
			int l = i.w >> 2 & 15;
			if (!i.perif && i.n == 1 && (i.w & 3) == 0 && l >= 1 && l <= 3 && i.w >> 6 != 15 && DIGIT[i.w >> 6] < 8) statusOps++;
			String n = flagNote(i.a);
			if (n != null) { flagged++; pre.put(i.a, n); }
		}
		println(String.format("Status bits S0-S7 known to be a user or system flag: %d of %d places", flagged, statusOps));

		inputs.types();
		registers(st);
		cpu(st);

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
			try { inputs.sign(fm.createFunction(name, at(a), b, SourceType.IMPORTED), a); functions++; }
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
		// before the line: the decompiler shows these
		for (Map.Entry<Integer, String> c : pre.entrySet()) { CodeUnit u = lst.getCodeUnitAt(at(c.getKey())); if (u != null) u.setComment(CommentType.PRE, c.getValue()); }
		for (Map.Entry<Integer, String> c : eol.entrySet()) {
			if (c.getValue() == null || word(c.getKey()) < 0) continue;
			CodeUnit u = lst.getCodeUnitContaining(at(c.getKey()));
			if (u != null) { String o = u.getComment(CommentType.EOL); u.setComment(CommentType.EOL, o == null || o.equals(c.getValue()) ? c.getValue() : o + "; " + c.getValue()); }
		}

		if (mainframe) nameAbsent(rm, fm, lst);

		monitor.setMessage("Checking signatures");
		inputs.check();

		// analyzers that guess would undo the special calls
		Options o = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
		for (String n : new String[] { "Non-Returning Functions - Discovered", "Non-Returning Functions - Known", "Shared Return Calls", "Create Address Tables", "Function Start Search",
			"Decompiler Switch Analysis", "Call-Fixup Installer", "Embedded Media", "ASCII Strings", "Subroutine References" })
			if (o.contains(n)) o.setBoolean(n, false);
	}

	Inputs inputs;
	Map<Integer, String> pre = new TreeMap<>();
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
		currentProgram.getMemory().getBlock(z).setWrite(true);
		Listing lst = currentProgram.getListing();
		for (int k = 0; k < 16; k++) {
			Address a = z.add(8 * k);
			DataType t = inputs.type.get(k >= 5 && k < 9 ? "alpha7" : k == 14 ? "hpflags" : "datareg");
			Data d = lst.getDefinedDataAt(a);
			if (d == null || d.getDataType() instanceof Undefined8DataType || d.getDataType().getCategoryPath().equals(new CategoryPath("/HP41"))) { lst.clearCodeUnits(a, a.add(7), false); lst.createData(a, t); }
			if (st.getPrimarySymbol(a) == null || st.getPrimarySymbol(a).getSource() == SourceType.DEFAULT) st.createLabel(a, STATUS[k], SourceType.IMPORTED);
			lst.getCodeUnitAt(a).setComment(CommentType.EOL, STATUSNOTE[k]);
		}
	}

	/**
	 * What the user has added.  Names, signatures and variables are marked by Ghidra as the user's.  Comments, code and
	 * data are not, so the setup leaves a record of its own in the program and everything else must be the user's.
	 */
	class Keep {
		static final String COMMENTS = "HP41 setup comments", UNITS = "HP41 setup code and data";
		String report;

		class Name { String name; boolean primary, function, only; }
		class Var { String name, comment; DataType type; VariableStorage at; int first; }
		class Sign { Var ret; List<Var> params = new ArrayList<>(); boolean custom, varargs; String conv; }
		class Unit { int length; RegisterValue context; DataType type; }

		Map<Address, List<Name>> names = new TreeMap<>();
		Map<Address, Map<CommentType, String>> comments = new TreeMap<>();
		Map<Address, Sign> signs = new TreeMap<>();
		Map<Address, List<Var>> locals = new TreeMap<>();
		Map<Address, Unit> units = new TreeMap<>();
		boolean recorded;

		Listing lst() { return currentProgram.getListing(); }

		/** Ghidra keeps overrides of calls and jumps as names in a namespace "override" */
		boolean override(Symbol s) {
			for (Namespace n = s.getParentNamespace(); n != null && !n.isGlobal(); n = n.getParentNamespace()) if (n.getName().equals("override")) return true;
			return false;
		}

		Var var(Variable v, DataType t) {
			Var r = new Var();
			r.name = v.getName(); r.comment = v.getComment(); r.type = t; r.at = v.getVariableStorage(); r.first = v.getFirstUseOffset();
			return r;
		}

		void save() throws Exception {
			monitor.setMessage("Saving your names and comments");
			AddressSetView mem = currentProgram.getMemory();
			SymbolTable st = currentProgram.getSymbolTable();
			for (Symbol s : st.getSymbolIterator()) {
				if (s.getSource() != SourceType.USER_DEFINED || !mem.contains(s.getAddress())) continue;
				if (s.getSymbolType() != SymbolType.LABEL && s.getSymbolType() != SymbolType.FUNCTION || override(s)) continue;
				Name n = new Name();
				n.name = s.getName(); n.primary = s.isPrimary(); n.function = s.getSymbolType() == SymbolType.FUNCTION;
				n.only = true;
				for (Symbol o : st.getSymbols(s.getAddress())) if (o.getSource() != SourceType.USER_DEFINED && o.getSource() != SourceType.DEFAULT) n.only = false;
				names.computeIfAbsent(s.getAddress(), z -> new ArrayList<>()).add(n);
			}
			StringPropertyMap old = currentProgram.getUsrPropertyManager().getStringPropertyMap(COMMENTS);
			AddressSetPropertyMap done = currentProgram.getAddressSetPropertyMap(UNITS);
			recorded = old != null && done != null;
			for (Address a : (Iterable<Address>) () -> lst().getCommentAddressIterator(mem, true)) {
				String was = recorded ? old.getString(a) : null;
				for (CommentType t : CommentType.values()) {
					String c = lst().getComment(t, a);
					if (c != null && (was == null || !was.contains(mark(t, c)))) comments.computeIfAbsent(a, z -> new EnumMap<>(CommentType.class)).put(t, c);
				}
			}
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				if (f.getSignatureSource() == SourceType.USER_DEFINED) {
					Sign g = new Sign();
					g.ret = var(f.getReturn(), f.getReturn().getFormalDataType());
					for (Parameter q : f.getParameters()) if (!q.isAutoParameter()) g.params.add(var(q, q.getFormalDataType()));
					g.custom = f.hasCustomVariableStorage(); g.varargs = f.hasVarArgs(); g.conv = f.getCallingConventionName();
					signs.put(f.getEntryPoint(), g);
				}
				for (Variable v : f.getLocalVariables()) if (v.getSource() == SourceType.USER_DEFINED) locals.computeIfAbsent(f.getEntryPoint(), z -> new ArrayList<>()).add(var(v, v.getDataType()));
			}
			if (!recorded) return;
			AddressSet other = new AddressSet();
			for (MemoryBlock b : currentProgram.getMemory().getBlocks()) if (b.isInitialized()) other.add(b.getStart(), b.getEnd());
			other.delete(done.getAddressSet());
			for (CodeUnit u : lst().getCodeUnits(other, true)) {
				if (u instanceof Data && !((Data) u).isDefined()) continue;
				Unit n = new Unit();
				n.length = u.getLength();
				if (u instanceof Data) n.type = ((Data) u).getDataType();
				else n.context = currentProgram.getProgramContext().getRegisterValue(reg("contextreg"), u.getMinAddress());
				units.put(u.getMinAddress(), n);
			}
		}

		String mark(CommentType t, String c) { return " " + t + "=" + Integer.toHexString(c.hashCode()) + "/" + c.length() + " "; }

		/** remembers what the setup itself has written */
		void record() throws Exception {
			PropertyMapManager pm = currentProgram.getUsrPropertyManager();
			pm.removePropertyMap(COMMENTS);
			StringPropertyMap m = pm.createStringPropertyMap(COMMENTS);
			for (Address a : (Iterable<Address>) () -> lst().getCommentAddressIterator(currentProgram.getMemory(), true)) {
				StringBuilder b = new StringBuilder();
				for (CommentType t : CommentType.values()) { String c = lst().getComment(t, a); if (c != null) b.append(mark(t, c)); }
				m.add(a, b.toString());
			}
			AddressSet done = new AddressSet();
			for (MemoryBlock b : currentProgram.getMemory().getBlocks()) if (b.isInitialized())
				for (CodeUnit u : lst().getCodeUnits(new AddressSet(b.getStart(), b.getEnd()), true)) if (u instanceof Instruction || ((Data) u).isDefined()) done.add(u.getMinAddress(), u.getMaxAddress());
			currentProgram.deleteAddressSetPropertyMap(UNITS);
			currentProgram.createAddressSetPropertyMap(UNITS).set(done);
		}

		/** the types under HP41 have been made again */
		DataType type(DataType t) {
			DataType n = currentProgram.getDataTypeManager().getDataType(t.getCategoryPath(), t.getName());
			return n != null ? n : t;
		}

		void restore() throws Exception {
			monitor.setMessage("Restoring your names and comments");
			record();
			FunctionManager fm = currentProgram.getFunctionManager();
			SymbolTable st = currentProgram.getSymbolTable();
			int nu = 0, nn = 0, nc = 0, ns = 0, nv = 0;
			List<String> lost = new ArrayList<>();
			for (Map.Entry<Address, Unit> e : units.entrySet()) {
				Address a = e.getKey();
				Unit u = e.getValue();
				boolean clear = true;
				for (Address x = a; clear && x.compareTo(a.add(u.length - 1)) <= 0; x = x.add(1)) {
					CodeUnit c = lst().getCodeUnitContaining(x);
					if (c == null || c instanceof Instruction || ((Data) c).isDefined()) clear = false;
				}
				if (!clear) continue;		// the setup knows this place now
				try {
					if (u.type != null) lst().createData(a, type(u.type), u.length);
					else {
						if (u.context != null) currentProgram.getProgramContext().setRegisterValue(a, a.add(1), u.context);
						DisassembleCommand cmd = new DisassembleCommand(new AddressSet(a, a), new AddressSet(a, a.add(u.length - 1)), false);
						cmd.enableCodeAnalysis(false);
						cmd.applyTo(currentProgram, monitor);
					}
					nu++;
				}
				catch (Exception x) { lost.add("code or data at " + a); }
			}
			for (Map.Entry<Address, List<Name>> e : names.entrySet()) {
				Address a = e.getKey();
				for (Name n : e.getValue()) {
					try {
						if (n.function && fm.getFunctionAt(a) == null && lst().getInstructionAt(a) != null) new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
						Function f = fm.getFunctionAt(a);
						Symbol p = st.getPrimarySymbol(a), s = null;
						for (Symbol o : st.getSymbols(a)) if (o.getName().equals(n.name)) s = o;
						if (s != null) { if (n.primary && !s.isPrimary()) s.setPrimary(); }
						else if (n.primary && f != null) f.setName(n.name, SourceType.USER_DEFINED);
						else if (n.primary && n.only && p != null && p.getSource() != SourceType.DEFAULT) p.setName(n.name, SourceType.USER_DEFINED);
						else { Symbol l = st.createLabel(a, n.name, SourceType.USER_DEFINED); if (n.primary) l.setPrimary(); }
						nn++;
					}
					catch (Exception x) { lost.add("name " + n.name + " at " + a + ": " + x.getMessage()); }
				}
			}
			for (Map.Entry<Address, Map<CommentType, String>> e : comments.entrySet()) for (Map.Entry<CommentType, String> c : e.getValue().entrySet()) {
				String now = lst().getComment(c.getKey(), e.getKey()), mine = c.getValue();
				if (mine.equals(now)) continue;
				// without a record it may be the user's or that of an older version of this script: keep both
				if (!recorded && now != null && !mine.contains(now)) mine = now + "\n" + mine;
				lst().setComment(e.getKey(), c.getKey(), mine);
				nc++;
			}
			for (Map.Entry<Address, Sign> e : signs.entrySet()) {
				Function f = fm.getFunctionAt(e.getKey());
				Sign g = e.getValue();
				try {
					if (f == null) throw new Exception("no longer a function");
					List<ParameterImpl> ps = new ArrayList<>();
					for (Var v : g.params) {
						if (g.custom) valid(v.at);
						ParameterImpl q = g.custom ? new ParameterImpl(v.name, type(v.type), v.at, currentProgram) : new ParameterImpl(v.name, type(v.type), currentProgram);
						q.setComment(v.comment);
						ps.add(q);
					}
					ReturnParameterImpl r = g.custom ? new ReturnParameterImpl(type(g.ret.type), g.ret.at, currentProgram) : new ReturnParameterImpl(type(g.ret.type), currentProgram);
					f.updateFunction(g.conv, r, ps, g.custom ? Function.FunctionUpdateType.CUSTOM_STORAGE : Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true, SourceType.USER_DEFINED);
					f.setVarArgs(g.varargs);
					ns++;
				}
				catch (Exception x) { lost.add("signature at " + e.getKey() + ": " + x.getMessage()); }
			}
			for (Map.Entry<Address, List<Var>> e : locals.entrySet()) for (Var v : e.getValue()) {
				Function f = fm.getFunctionAt(e.getKey());
				try {
					if (f == null) throw new Exception("no longer a function");
					valid(v.at);
					LocalVariableImpl l = new LocalVariableImpl(v.name, v.first, type(v.type), v.at, currentProgram);
					l.setComment(v.comment);
					f.addLocalVariable(l, SourceType.USER_DEFINED);
					nv++;
				}
				catch (Exception x) { lost.add("variable " + v.name + " at " + e.getKey() + ": " + x.getMessage()); }
			}
			report = String.format("Kept of yours: %d names, %d comments, %d signatures, %d variables, %d places with code or data", nn, nc, ns, nv, nu);
			for (String l : lost) report += "\n  could not keep " + l;
		}

		/** up to December 2026 the registers A to N were elsewhere */
		void valid(VariableStorage s) throws Exception {
			for (ghidra.program.model.pcode.Varnode v : s.getVarnodes())
				if (v.getAddress().isRegisterAddress() && currentProgram.getRegister(v.getAddress(), v.getSize()) == null) throw new Exception("made with an older version of the module");
		}
	}

	void report(int own, int seeds, int skipped) {
		int words = code.values().stream().mapToInt(i -> i.n).sum();
		println(String.format("%d instructions in %d words (%d instructions reached from the ROM's own tables), %d functions, %d jumps to other functions", code.size(), words, own, functions, tails));
		println(String.format("Known at disassembly: pointer in %d of %d places that use it, adder mode in %d of %d, chip or peripheral in %d of %d register accesses", stat[1], stat[0], stat[3], stat[2], stat[5], stat[4]));
		int named = 0;
		for (int a : entries) if (label.containsKey(a)) named++;
		println(String.format("Functions with a documented name: %d of %d. Labels not used: %d. User program steps: %d", named, entries.size(), skipped + inside, userSteps));
		println(String.format("Inputs: %d in %d functions, by type %s. Contradictory uses: %d", inputs.params, inputs.signatures, inputs.count, inputs.conflicts));
		for (int k = 0; k < Math.min(inputs.odd.size(), 10); k++) println("  " + inputs.odd.get(k));
		if (stat[6] > 0) println(stat[6] + " instructions differ from the analysis");
		for (int k = 0; k < Math.min(notes.size(), 20); k++) println("Note: " + notes.get(k));
		if (notes.size() > 20) println("... " + (notes.size() - 20) + " more notes");
	}
}

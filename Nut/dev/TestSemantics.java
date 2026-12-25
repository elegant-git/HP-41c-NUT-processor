// Runs every register instruction in Ghidra's emulator with random registers and compares the result with
// a second model that works on single digits.  Run headless on any program with the language Nut.
//
// SPDX-License-Identifier: MIT
//@category HP41.dev

import java.math.BigInteger;
import java.util.*;

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.pcode.Varnode;

public class TestSemantics extends GhidraScript {
	static final int[] T = { 3, 4, 5, 10, 8, 6, 11, -1, 2, 9, 7, 13, 1, 12, 0, -1 };
	Random rnd = new Random(41);

	// ---- the digit model
	static class M {
		int[] a, b, c, m, n;
		int g, st, fo, p, q;
		int[] s = new int[14];
		boolean cy, dec, qs;
		int pt() { return qs ? q : p; }
		void pt(int v) { v = (v + 14) % 14; if (qs) q = v; else p = v; }
	}

	static int[] sub(int[] x, int[] y, int lo, int hi, int base, int bw, boolean[] out) {
		int[] r = new int[14];
		for (int i = lo; i <= hi; i++) { int d = (x == null ? 0 : x[i]) - (y == null ? 0 : y[i]) - bw; bw = d < 0 ? 1 : 0; r[i] = d < 0 ? d + base : d; }
		out[0] = bw != 0;
		return r;
	}

	static int[] add(int[] x, int[] y, int lo, int hi, int base, int c, boolean[] out) {
		int[] r = new int[14];
		for (int i = lo; i <= hi; i++) { int d = x[i] + (y == null ? 0 : y[i]) + c; c = d >= base ? 1 : 0; r[i] = d >= base ? d - base : d; }
		out[0] = c != 0;
		return r;
	}

	static void put(int[] d, int[] r, int lo, int hi) { for (int i = lo; i <= hi; i++) d[i] = r[i]; }
	static void swap(int[] x, int[] y, int lo, int hi) { for (int i = lo; i <= hi; i++) { int t = x[i]; x[i] = y[i]; y[i] = t; } }
	static boolean ne(int[] x, int[] y, int lo, int hi) { for (int i = lo; i <= hi; i++) if (x[i] != (y == null ? 0 : y[i])) return true; return false; }

	/** false when the word is not covered here */
	static boolean model(int w, M z) {
		boolean[] o = { false };
		z.cy = false;
		int v = w >> 6, d = T[v], pt = z.pt();
		if ((w & 3) == 2) {
			int lo, hi, base = z.dec ? 10 : 16;
			switch (w >> 2 & 7) {
				case 0: lo = hi = pt; break;
				case 1: lo = 0; hi = 2; break;
				case 2: lo = 0; hi = pt; break;
				case 3: lo = 0; hi = 13; break;
				case 4: lo = z.p; hi = z.q; if (lo > hi) return false; break;
				case 5: lo = hi = 2; break;
				case 6: lo = 3; hi = 12; break;
				default: lo = hi = 13;
			}
			int[] nil = new int[14];
			switch (w >> 5) {
				case 0: put(z.a, nil, lo, hi); break;
				case 1: put(z.b, nil, lo, hi); break;
				case 2: put(z.c, nil, lo, hi); break;
				case 3: swap(z.a, z.b, lo, hi); break;
				case 4: put(z.b, z.a, lo, hi); break;
				case 5: swap(z.a, z.c, lo, hi); break;
				case 6: put(z.c, z.b, lo, hi); break;
				case 7: swap(z.b, z.c, lo, hi); break;
				case 8: put(z.a, z.c, lo, hi); break;
				case 9: put(z.a, add(z.a, z.b, lo, hi, base, 0, o), lo, hi); break;
				case 10: put(z.a, add(z.a, z.c, lo, hi, base, 0, o), lo, hi); break;
				case 11: put(z.a, add(z.a, null, lo, hi, base, 1, o), lo, hi); break;
				case 12: put(z.a, sub(z.a, z.b, lo, hi, base, 0, o), lo, hi); break;
				case 13: put(z.a, sub(z.a, null, lo, hi, base, 1, o), lo, hi); break;
				case 14: put(z.a, sub(z.a, z.c, lo, hi, base, 0, o), lo, hi); break;
				case 15: put(z.c, add(z.c, z.c, lo, hi, base, 0, o), lo, hi); break;
				case 16: put(z.c, add(z.a, z.c, lo, hi, base, 0, o), lo, hi); break;
				case 17: put(z.c, add(z.c, null, lo, hi, base, 1, o), lo, hi); break;
				case 18: put(z.c, sub(z.a, z.c, lo, hi, base, 0, o), lo, hi); break;
				case 19: put(z.c, sub(z.c, null, lo, hi, base, 1, o), lo, hi); break;
				case 20: put(z.c, sub(null, z.c, lo, hi, base, 0, o), lo, hi); break;
				case 21: put(z.c, sub(null, z.c, lo, hi, base, 1, o), lo, hi); break;
				case 22: o[0] = ne(z.b, null, lo, hi); break;
				case 23: o[0] = ne(z.c, null, lo, hi); break;
				case 24: sub(z.a, z.c, lo, hi, base, 0, o); break;
				case 25: sub(z.a, z.b, lo, hi, base, 0, o); break;
				case 26: o[0] = ne(z.a, null, lo, hi); break;
				case 27: o[0] = ne(z.a, z.c, lo, hi); break;
				case 28: case 29: case 30: { int[] r = w >> 5 == 28 ? z.a : w >> 5 == 29 ? z.b : z.c; for (int i = lo; i < hi; i++) r[i] = r[i + 1]; r[hi] = 0; break; }
				case 31: for (int i = hi; i > lo; i--) z.a[i] = z.a[i - 1]; z.a[lo] = 0; break;
			}
			z.cy = o[0];
			return true;
		}
		if ((w & 3) != 0) return false;
		int h = pt == 13 ? 13 : pt + 1, l = pt == 13 ? 0 : pt;
		switch (w) {
			case 0x058: z.g = z.c[l] | z.c[h] << 4; return true;
			case 0x098: z.c[l] = z.g & 15; z.c[h] = z.g >> 4; return true;
			case 0x0d8: { int t = z.g; z.g = z.c[l] | z.c[h] << 4; z.c[l] = t & 15; z.c[h] = t >> 4; return true; }
			case 0x158: z.m = z.c.clone(); return true;
			case 0x198: z.c = z.m.clone(); return true;
			case 0x1d8: { int[] t = z.c; z.c = z.m; z.m = t; return true; }
			case 0x070: z.n = z.c.clone(); return true;
			case 0x0b0: z.c = z.n.clone(); return true;
			case 0x0f0: { int[] t = z.c; z.c = z.n; z.n = t; return true; }
			case 0x258: z.fo = z.st; return true;
			case 0x298: z.st = z.fo; return true;
			case 0x2d8: { int t = z.fo; z.fo = z.st; z.st = t; return true; }
			case 0x358: z.st = z.c[0] | z.c[1] << 4; return true;
			case 0x398: z.c[0] = z.st & 15; z.c[1] = z.st >> 4; return true;
			case 0x3d8: { int t = z.st; z.st = z.c[0] | z.c[1] << 4; z.c[0] = t & 15; z.c[1] = t >> 4; return true; }
			case 0x3c4: z.st = 0; return true;
			case 0x1a0: z.a = new int[14]; z.b = new int[14]; z.c = new int[14]; return true;
			case 0x370: for (int i = 0; i < 14; i++) z.c[i] |= z.a[i]; return true;
			case 0x3b0: for (int i = 0; i < 14; i++) z.c[i] &= z.a[i]; return true;
			case 0x120: z.cy = z.p == z.q; return true;
			case 0x3d4: z.pt(pt - 1); return true;
			case 0x3dc: z.pt(pt + 1); return true;
			case 0x000: return true;
		}
		int sub = w >> 2 & 15;
		if (sub == 4) { z.c[pt] = v; z.pt(pt - 1); return true; }
		if (d < 0) return false;
		if (sub == 1) { if (d < 8) z.st &= ~(1 << d); else z.s[d] = 0; return true; }
		if (sub == 2) { if (d < 8) z.st |= 1 << d; else z.s[d] = 1; return true; }
		if (sub == 3) { z.cy = d < 8 ? (z.st >> d & 1) != 0 : z.s[d] != 0; return true; }
		if (sub == 5) { z.cy = pt == d; return true; }
		if (sub == 7) { z.pt(d); return true; }
		if (sub == 15) { int[] r = new int[14]; for (int i = 0; i < 14; i++) r[i] = z.c[(i + d) % 14]; z.c = r; return true; }
		return false;
	}

	// ---- registers as Ghidra keeps them: digit 13, 12-3 and 2-0 with four zero bits above each part
	static BigInteger enc(int[] d) { long v = 0; for (int i = 13; i >= 0; i--) { v = v << 4 | d[i]; if (i == 3) v <<= 4; } return new BigInteger(Long.toUnsignedString(v)); }
	static int[] dig(long v) { int[] d = new int[14]; for (int i = 0; i < 14; i++) d[i] = (int) (v >>> 4 * (i < 3 ? i : i + 1)) & 15; return d; }
	static long val(int[] d) { return enc(d).longValue(); }

	EmulatorHelper emu;

	void op(String name, java.util.function.Function<long[], Long> f) {
		emu.registerCallOtherCallback(name, new BreakCallBack() {
			@Override
			public boolean pcodeCallback(PcodeOpRaw o) {
				MemoryState ms = emulate.getMemoryState();
				long[] in = new long[o.getNumInputs() - 1];
				for (int i = 0; i < in.length; i++) in[i] = ms.getValue(o.getInput(i + 1));
				Varnode r = o.getOutput();
				long v = f.apply(in);
				if (r != null) ms.setValue(r, r.getSize() == 8 ? v : v & (1L << 8 * r.getSize()) - 1);
				return true;
			}
		});
	}

	static long num(long x, long y, long n, int base, boolean minus) {	// plain n-digit numbers
		long r = 0; int c = 0;
		for (int i = 0; i < n; i++) {
			int a = (int) (x >>> 4 * i) & 15, b = (int) (y >>> 4 * i) & 15, d = minus ? a - b - c : a + b + c;
			c = minus ? (d < 0 ? 1 : 0) : d >= base ? 1 : 0;
			r |= (long) (minus ? (d < 0 ? d + base : d) : d >= base ? d - base : d) << 4 * i;
		}
		return r;
	}

	static long pack(long v) { return v & 0xfff | v >>> 4 & ~0xfffL; }
	static long unpack(long v) { return v & 0xfff | (v & 0xfffffffffff000L) << 4; }

	static long get(long r, long lo, long hi) { int[] d = dig(r); long v = 0; for (long i = hi; i >= lo; i--) v = v << 4 | d[(int) i]; return v; }
	static long set(long r, long lo, long hi, long v) { int[] d = dig(r); for (long i = lo; i <= hi; i++, v >>>= 4) d[(int) i] = (int) v & 15; return val(d); }

	@SuppressWarnings("removal")
	void newEmulator() {
		emu = new EmulatorHelper(currentProgram);
		op("add_w", a -> unpack(num(pack(a[0]), pack(a[1]), 14, 16, false)));
		op("sub_w", a -> unpack(num(pack(a[0]), pack(a[1]), 14, 16, true)));
		op("shl_w", a -> unpack(pack(a[0]) << 4 & 0xffffffffffffffL));
		op("shr_w", a -> unpack(pack(a[0]) >>> 4));
		op("bcd_add", a -> num(a[0], a[1], a[2], 10, false));
		op("bcd_add_w", a -> unpack(num(pack(a[0]), pack(a[1]), 14, 10, false)));
		op("bcd_sub", a -> num(a[0], a[1], a[2], 10, true));
		op("bcd_sub_w", a -> unpack(num(pack(a[0]), pack(a[1]), 14, 10, true)));
		op("bcd_not", a -> num(0x99999999999999L, a[0], a[1], 10, true));
		op("hex_add", a -> num(a[0], a[1], a[2], 16, false));
		op("hex_sub", a -> num(a[0], a[1], a[2], 16, true));
		op("hex_not", a -> num(0xffffffffffffffL, a[0], a[1], 16, true));
		op("get_digit", a -> get(a[0], a[1], a[1]));
		op("set_digit", a -> set(a[0], a[1], a[1], a[2]));
		op("get_low_digits", a -> get(a[0], 0, a[1]));
		op("set_low_digits", a -> set(a[0], 0, a[1], a[2]));
		op("get_digits", a -> get(a[0], a[1], a[2]));
		op("set_digits", a -> set(a[0], a[1], a[2], a[3]));
		op("inc_pt", a -> (a[0] + 1) % 14);
		op("dec_pt", a -> (a[0] + 13) % 14);
	}

	@Override
	public void run() throws Exception {
		newEmulator();
		AddressSpace rom = currentProgram.getAddressFactory().getDefaultAddressSpace();
		Address base = rom.getAddressInThisSpaceOnly(0xA000 * 2L);
		if (currentProgram.getMemory().getBlock(base) == null) currentProgram.getMemory().createInitializedBlock("test", base, 8192, (byte) 0, monitor, false);
		Register cr = currentProgram.getRegister("contextreg");
		ProgramContextHelper ctx = new ProgramContextHelper(cr);
		int cases = 0, bad = 0, words = 0;
		Set<Integer> failed = new TreeSet<>();
		int slot = 0;
		for (int w = 0; w < 1024; w++) {
			if (!model(w, random())) { if ((w & 0x1f) != 0x12 || !model(w, ordered())) continue; }
			words++;
			boolean ptr = (w & 3) == 2 && ((w >> 2 & 7) == 0 || (w >> 2 & 7) == 2) || (w & 0x3f) == 0x10 || w == 0x58 || w == 0x98 || w == 0xd8 || w == 0x3d4 || w == 0x3dc;
			int nd = (w & 3) == 2 && w >> 5 >= 9 && w >> 5 <= 21 ? 2 : 1;
			for (int dec = 0; dec < nd; dec++) for (int k = 0; k < (ptr ? 28 : 6); k++) for (int q = 0; q < 2; q++) {
				M z = (w & 0x1f) == 0x12 ? ordered() : random();
				z.dec = dec == 1; z.qs = q == 1;
				if (dec == 1) for (int[] r : new int[][] { z.a, z.b, z.c }) for (int i = 0; i < 14; i++) r[i] %= 10;
				if (ptr) z.pt(k % 14);
				// second half of the pointer cases: value not known when disassembled.  G at digit 13 has no such form
				boolean known = !ptr || k < 14;
				if (!known && (w == 0x58 || w == 0x98 || w == 0xd8) && k == 27) continue;
				// the emulator remembers what it decoded at an address, so none is used twice
				if (slot == 1024) { emu.dispose(); newEmulator(); slot = 0; }
				Address at = base.add(8L * slot++);
				emu.writeMemory(at, new byte[] { (byte) (w >> 8), (byte) w, 0, 0, 0, 0 });
				ctx.set(z.dec, z.qs, known && ptr ? z.pt() : 15);
				put("A", z.a); put("B", z.b); put("C", z.c); put("M", z.m); put("N", z.n);
				emu.writeRegister("G", z.g); emu.writeMemoryValue(cpu("ST"), 1, z.st); emu.writeRegister("FO", z.fo); emu.writeRegister("P", z.p); emu.writeRegister("Q", z.q);
				for (int i = 8; i < 14; i++) emu.writeRegister(status(i), z.s[i]);
				emu.writeRegister("CARRY", 0);
				emu.setContextRegister(ctx.value());
				emu.writeRegister(emu.getPCRegister(), at.getAddressableWordOffset());
				String before = show(z);
				model(w, z);
				cases++;
				if (!emu.step(monitor)) { bad++; if (failed.add(w)) println(String.format("%03X: %s", w, emu.getLastError())); continue; }
				M r = new M();
				r.a = dig(reg("A")); r.b = dig(reg("B")); r.c = dig(reg("C")); r.m = dig(reg("M")); r.n = dig(reg("N"));
				r.g = (int) reg("G"); r.st = (int) reg("ST"); r.fo = (int) reg("FO"); r.p = (int) reg("P"); r.q = (int) reg("Q"); r.cy = reg("CARRY") != 0;
				for (int i = 8; i < 14; i++) r.s[i] = (int) reg(status(i));
				boolean clean = true;		// the padding must stay zero
				for (String n : new String[] { "A", "B", "C", "M", "N" }) if ((reg(n) & 0xf00000000000f000L) != 0) clean = false;
				if (!clean || !show(r).equals(show(z))) {
					bad++;
					if (failed.add(w)) println(String.format("%03X dec=%d q=%d known=%b\n  before %s\n  model  %s\n  ghidra %s%s", w, dec, q, known, before, show(z), show(r), clean ? "" : " padding not zero"));
				}
			}
		}
		println(String.format("%d words, %d cases, %d wrong in %d words", words, cases, bad, failed.size()));
		emu.dispose();
	}

	class ProgramContextHelper {
		Register cr; RegisterValue v;
		ProgramContextHelper(Register r) { cr = r; }
		void set(boolean dec, boolean q, int pt) {
			v = new RegisterValue(cr, BigInteger.ZERO);
			for (Object[] f : new Object[][] { { "decm", dec ? 1 : 0 }, { "qsel", q ? 1 : 0 }, { "nofold", 1 }, { "ptv", pt } }) {
				Register r = currentProgram.getRegister((String) f[0]);
				v = v.assign(r, new RegisterValue(r, BigInteger.valueOf((Integer) f[1])));
			}
		}
		RegisterValue value() { return v; }
	}

	static String status(int i) { return i < 10 ? "S" + i : new String[] { "S10_ROM", "S11_push", "S12_private", "S13_running" }[i - 10]; }

	/** A, B, C, M and N are in the space cpu, the rest are registers */
	Address cpu(String n) {
		int k = n.equals("ST") ? 5 : "ABCMN".indexOf(n);
		return n.length() > 1 && k != 5 || k < 0 ? null : currentProgram.getAddressFactory().getAddressSpace("cpu").getAddressInThisSpaceOnly(8 * k + 8);
	}
	void put(String n, int[] d) { emu.writeMemoryValue(cpu(n), 8, val(d)); }
	long reg(String n) { return cpu(n) == null ? emu.readRegister(n).longValue() : new BigInteger(1, emu.readMemory(cpu(n), n.equals("ST") ? 1 : 8)).longValue(); }

	M random() {
		M z = new M();
		int[][] r = new int[5][14];
		for (int[] x : r) for (int i = 0; i < 14; i++) x[i] = rnd.nextInt(3) == 0 ? new int[] { 0, 15, 9 }[rnd.nextInt(3)] : rnd.nextInt(16);
		if (rnd.nextInt(3) == 0) r[2] = r[0].clone();
		if (rnd.nextInt(4) == 0) r[1] = r[0].clone();
		if (rnd.nextInt(5) == 0) { r[0] = new int[14]; r[2] = new int[14]; }
		z.a = r[0]; z.b = r[1]; z.c = r[2]; z.m = r[3]; z.n = r[4];
		z.g = rnd.nextInt(256); z.st = rnd.nextInt(256); z.fo = rnd.nextInt(256); z.p = rnd.nextInt(14); z.q = rnd.nextInt(14);
		for (int i = 8; i < 14; i++) z.s[i] = rnd.nextInt(2);
		return z;
	}

	M ordered() { M z = random(); if (z.p > z.q) { int t = z.p; z.p = z.q; z.q = t; } return z; }

	static String show(M z) {
		StringBuilder s = new StringBuilder();
		for (int[] r : new int[][] { z.a, z.b, z.c, z.m, z.n }) { for (int i = 13; i >= 0; i--) s.append(Integer.toHexString(r[i])); s.append(' '); }
		return s + String.format("G=%02x ST=%02x FO=%02x P=%d Q=%d S=%s carry=%b", z.g, z.st, z.fo, z.p, z.q, Arrays.toString(Arrays.copyOfRange(z.s, 8, 14)), z.cy);
	}
}

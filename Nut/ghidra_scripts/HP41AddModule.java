// Adds a plug-in ROM (or the other mainframe pages) to the open program, then runs the setup again.
//
// Asks for the ROM file, the 4K page it goes to (hexadecimal, usually 8; 3 for the HP-41CX extended
// functions, 5 for the timer) and the bank.  Bank 1 is the normal one; a bank 2-4 becomes an overlay.
// A file with several pages goes to consecutive pages.
//
// Formats: 16-bit words, either byte order (8192 bytes a page), or packed 10-bit words (5120 bytes a page).
// Headless arguments: file page [bank], repeated for more modules.
//
// SPDX-License-Identifier: MIT
//@category HP41
//@menupath Tools.HP41.Add Module

import java.io.*;
import java.nio.file.Files;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;

public class HP41AddModule extends GhidraScript {

	/** or Ghidra's analysis starts on the changes in the background and makes functions of its own */
	@Override
	public AnalysisMode getScriptAnalysisMode() { return AnalysisMode.DISABLED; }

	@Override
	public void run() throws Exception {
		if (currentProgram == null || !currentProgram.getLanguageID().getIdAsString().startsWith("Nut:")) {
			popup("Open a program with the language Nut first.");
			return;
		}
		String[] a = getScriptArgs();
		if (a.length >= 2) {
			for (int i = 0; i + 1 < a.length; ) {
				File f = new File(a[i]);
				int page = Integer.parseInt(a[i + 1], 16), bank = 1;
				i += 2;
				if (i < a.length && a[i].matches("[1-4]")) bank = Integer.parseInt(a[i++]);
				add(f, page, bank);
			}
		}
		else {
			File f = askFile("ROM image to add", "Add");
			int page = Integer.parseInt(askString("Page", "Page, hexadecimal: 8-F for the ports, 3 for HP-41CX extended functions, 5 for the timer", "8").trim(), 16);
			int bank = askInt("Bank", "Bank: 1, or 2-4 for the other banks of a bank-switched ROM (enter 1 if unsure)");
			add(f, page, bank);
		}
		runScript("HP41SetupROM.java");
	}

	void add(File f, int page, int bank) throws Exception {
		byte[] d = words(Files.readAllBytes(f.toPath()), f.getName());
		int pages = d.length / 8192;
		if (page < 0 || page + pages > 16) throw new IOException(f.getName() + " does not fit at page " + Integer.toHexString(page).toUpperCase());
		Memory mem = currentProgram.getMemory();
		AddressSpace rom = currentProgram.getAddressFactory().getDefaultAddressSpace();
		String name = f.getName().replaceFirst("\\.[^.]*$", "").replaceAll("[^A-Za-z0-9_.-]", "_");
		if (bank > 1) name += "_bank" + bank;
		for (int p = 0; p < pages; p++) {
			Address at = rom.getAddressInThisSpaceOnly((long) (page + p) * 8192);
			// one-word blocks that HP41SetupROM made to name the entry points of a missing page
			for (MemoryBlock b : mem.getBlocks())
				if (!b.isInitialized() && b.getName().endsWith("_absent") && b.getStart().getAddressSpace() == rom && b.getStart().getOffset() / 8192 == page + p) mem.removeBlock(b, monitor);
			if (bank == 1 && mem.getBlock(at) != null) throw new IOException("page " + Integer.toHexString(page + p).toUpperCase() + " is already in use by " + mem.getBlock(at).getName());
			MemoryBlock b = mem.createInitializedBlock(pages == 1 ? name : name + "_" + p, at, new ByteArrayInputStream(d, p * 8192, 8192), 8192, monitor, bank > 1);
			b.setExecute(true);
			b.setWrite(false);
			println("Added " + f.getName() + " at " + b.getStart());
		}
	}

	/** converts to 16-bit words, high byte first */
	static byte[] words(byte[] d, String n) throws IOException {
		if (d.length > 0 && d.length % 8192 == 0) {
			boolean hi = true, lo = true;
			for (int i = 0; i < d.length; i += 2) { if ((d[i] & 0xfc) != 0) hi = false; if ((d[i + 1] & 0xfc) != 0) lo = false; }
			if (hi) return d;
			if (!lo) throw new IOException(n + ": not a file of 10-bit words");
			byte[] r = new byte[d.length];
			for (int i = 0; i < d.length; i += 2) { r[i] = d[i + 1]; r[i + 1] = d[i]; }
			return r;
		}
		if (d.length > 0 && d.length % 5120 == 0) {			// four words in five bytes, first word in the low bits
			byte[] r = new byte[d.length / 5 * 8];
			for (int i = 0, o = 0; i < d.length; i += 5) {
				long v = 0;
				for (int k = 4; k >= 0; k--) v = v << 8 | d[i + k] & 255;
				for (int k = 0; k < 4; k++, v >>= 10) { r[o++] = (byte) (v >> 8 & 3); r[o++] = (byte) v; }
			}
			return r;
		}
		throw new IOException(n + ": " + d.length + " bytes is not a whole number of ROM pages (8192 or 5120 bytes each)");
	}
}

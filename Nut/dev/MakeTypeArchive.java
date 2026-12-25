// Writes data/typeinfo/hp41.gdt, the HP41 data types as an archive.  Argument: the file to write.
// The names and base types must match Inputs.types() in HP41SetupROM.java.
//
// SPDX-License-Identifier: MIT
//@category HP41.dev

import java.io.File;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;

public class MakeTypeArchive extends GhidraScript {
	@Override
	public void run() throws Exception {
		File file = new File(getScriptArgs()[0]);
		file.delete();
		FileDataTypeManager m = FileDataTypeManager.createFileArchive(file);
		int t = m.startTransaction("types");
		CategoryPath c = new CategoryPath("/HP41");
		StructureDataType f = new StructureDataType(c, "nutfields", 8, m);
		f.replaceAtOffset(6, UnsignedShortDataType.dataType, 2, "x", "digits 2-0: exponent, field X");
		UnionDataType u = new UnionDataType(c, "nutreg", m);
		u.add(UnsignedLongLongDataType.dataType, "w", "all 14 digits, field W");
		u.add(UnsignedInteger6DataType.dataType, "ms", "digits 13-3: sign and mantissa");
		u.add(f, "f", "all 14 digits too, with field X by name");
		DataType r = m.addDataType(u, null);
		StructureDataType s = new StructureDataType(c, "nutstatus", 0, m);
		s.setPackingEnabled(true);
		for (int k = 7; k >= 0; k--) s.addBitField(ByteDataType.dataType, 1, "S" + k, null);
		m.addDataType(s, null);
		for (String n : "hpnum hpsignexp hpmantissa hpval hpreg memaddr".split(" ")) m.addDataType(new TypedefDataType(c, n, r, m), null);
		for (String n : "datareg alpha7 hpflags".split(" ")) m.addDataType(new TypedefDataType(c, n, UnsignedLongLongDataType.dataType, m), null);
		for (String n : "regaddr bin12 hpbyte".split(" ")) m.addDataType(new TypedefDataType(c, n, UnsignedShortDataType.dataType, m), null);
		for (String n : "lcdchar ptrdigit".split(" ")) m.addDataType(new TypedefDataType(c, n, ByteDataType.dataType, m), null);
		DataType w = m.addDataType(new TypedefDataType(c, "romword", UnsignedShortDataType.dataType, m), null);
		m.addDataType(new TypedefDataType(c, "romaddr", new PointerDataType(w, 2, m), m), null);
		m.endTransaction(t, true);
		m.save();
		println(m.getDataTypeCount(true) + " types in " + file);
		m.close();
	}
}

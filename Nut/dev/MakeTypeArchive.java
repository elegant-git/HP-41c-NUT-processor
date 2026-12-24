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
		File f = new File(getScriptArgs()[0]);
		f.delete();
		FileDataTypeManager m = FileDataTypeManager.createFileArchive(f);
		int t = m.startTransaction("types");
		CategoryPath c = new CategoryPath("/HP41");
		for (String n : "hpnum hpsignexp hpmantissa hpval hpreg memaddr alpha7 hpflags".split(" ")) m.addDataType(new TypedefDataType(c, n, UnsignedLongLongDataType.dataType, m), null);
		for (String n : "regaddr bin12 hpbyte".split(" ")) m.addDataType(new TypedefDataType(c, n, UnsignedShortDataType.dataType, m), null);
		for (String n : "lcdchar ptrdigit".split(" ")) m.addDataType(new TypedefDataType(c, n, ByteDataType.dataType, m), null);
		DataType w = m.addDataType(new TypedefDataType(c, "romword", UnsignedShortDataType.dataType, m), null);
		m.addDataType(new TypedefDataType(c, "romaddr", new PointerDataType(w, 2, m), m), null);
		m.endTransaction(t, true);
		m.save();
		println(m.getDataTypeCount(true) + " types in " + f);
		m.close();
	}
}

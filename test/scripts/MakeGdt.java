// Pre-script: <out dir> <header>. Writes windows_teb_32.gdt or _64.gdt for the pointer size of the current program,
// and the offsets as they are in the finished archive, for test/src/teb_live.c.
import java.io.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;

public class MakeGdt extends GhidraScript {
	@Override
	protected void run() throws Exception {
		int bits = currentProgram.getDefaultPointerSize() * 8;
		File gdt = new File(getScriptArgs()[0], "windows_teb_" + bits + ".gdt");
		gdt.delete();
		FileDataTypeManager m = FileDataTypeManager.createFileArchive(gdt, currentProgram.getLanguageID(),
			currentProgram.getCompilerSpec().getCompilerSpecID());
		int tx = m.startTransaction("types");
		undeffix.WindowsTypes.addTo(m);
		m.endTransaction(tx, true);
		m.save();
		m.close();
		m = FileDataTypeManager.openFileArchive(gdt, false);
		try (PrintWriter w = new PrintWriter(new File(getScriptArgs()[1]))) {
			for (var it = m.getAllStructures(); it.hasNext();) {
				Structure s = it.next();
				w.println("#define SIZE_" + s.getName() + " " + s.getLength());
				for (DataTypeComponent c : s.getDefinedComponents()) {
					w.println("#define " + s.getName() + "_" + c.getFieldName() + " " + c.getOffset());
				}
			}
		}
		println("MakeGdt: " + gdt + " " + m.getDataTypeCount(true) + " types, pointer size " +
			m.getDataOrganization().getPointerSize() + ", " + m.getProgramArchitectureSummary());
		m.close();
	}
}

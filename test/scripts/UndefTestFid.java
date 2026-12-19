// Post-script: gives a constructor the name of an unrelated class, as a wrong Function ID match does,
// and checks that the fixer puts it right. Also checks that names set by the user stay.
// args: <constructor> <class it belongs to> <wrong class> <second constructor, named by the user>
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import undeffix.TypeFixer;

public class UndefTestFid extends GhidraScript {
	private Function wrong(String at, String cls, SourceType src) throws Exception {
		Function f = getFunctionAt(toAddr(at));
		Namespace ns = currentProgram.getSymbolTable().getNamespace(cls, null);
		f.setName(cls, src);
		f.setParentNamespace(ns);
		return f;
	}

	@Override
	protected void run() throws Exception {
		String[] a = getScriptArgs();
		Function f = wrong(a[0], a[2], SourceType.ANALYSIS), u = wrong(a[3], a[2], SourceType.USER_DEFINED);
		TypeFixer t = new TypeFixer(currentProgram, new TypeFixer.Settings(), monitor, null);
		t.run(currentProgram.getMemory());
		println("UndefTest FID name: " + f.getName(true) + (f.getName(true).equals(a[1] + "::" + a[1]) ? " OK" : " WRONG") +
			"; user's name: " + u.getName(true) + (u.getName(true).equals(a[2] + "::" + a[2]) ? " kept" : " LOST"));
	}
}

// Pre-script: key:value arguments. pdb:false (also DWARF) fixer:false report:<file> fallback:true opt:<analysis option>=<value>
import ghidra.app.script.GhidraScript;

public class UndefTestOptions extends GhidraScript {
	@Override
	protected void run() throws Exception {
		for (String a : getScriptArgs()) {
			int i = a.indexOf(':');
			String k = a.substring(0, i), v = a.substring(i + 1);
			switch (k) {
				case "pdb" -> {
					setAnalysisOption(currentProgram, "PDB Universal", v);
					setAnalysisOption(currentProgram, "PDB MSDIA", v);
					setAnalysisOption(currentProgram, "DWARF", v); // debug info of MinGW programs counts as truth too
				}
				case "paramid" -> setAnalysisOption(currentProgram, "Decompiler Parameter ID", v);
				case "teb" -> setAnalysisOption(currentProgram, "Windows x86 Thread Environment Block (TEB) Analyzer", v);
				case "fixer" -> setAnalysisOption(currentProgram, "Undefined Type Fixer", v);
				case "report" -> setAnalysisOption(currentProgram,
					"Undefined Type Fixer.Report file", v);
				case "fallback" -> setAnalysisOption(currentProgram,
					"Undefined Type Fixer.Use integers when nothing is known", v);
				case "opt" -> { int e = v.indexOf('='); setAnalysisOption(currentProgram, v.substring(0, e), v.substring(e + 1)); }
				default -> throw new IllegalArgumentException(a);
			}
		}
	}
}

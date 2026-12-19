// Replaces undefined parameter, return, local and global types with types inferred from p-code
// data flow. Works on the selection if there is one, otherwise on the whole program. Choose
// "Preview" to only list what would change.
//@category Data Types

import java.io.PrintWriter;
import java.util.List;

import ghidra.app.script.GhidraScript;
import undeffix.TypeFixer;

public class FixUndefinedTypes extends GhidraScript {

	@Override
	protected void run() throws Exception {
		TypeFixer.Settings cfg = new TypeFixer.Settings();
		String mode = askChoice("Fix undefined types", "Mode", List.of("Preview", "Apply"),
			"Preview");
		cfg.dryRun = mode.equals("Preview");
		PrintWriter out = new PrintWriter(writer, true);
		TypeFixer fixer = new TypeFixer(currentProgram, cfg, monitor, out);
		fixer.run(currentSelection != null && !currentSelection.isEmpty() ? currentSelection
				: currentProgram.getMemory());
		println((cfg.dryRun ? "Preview: " : "") + fixer.stats);
	}
}

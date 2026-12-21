// Pre-script for raw code: it starts with its entry point
import ghidra.app.script.GhidraScript;

public class EntryAtStart extends GhidraScript {
	@Override
	protected void run() throws Exception {
		disassemble(currentProgram.getMinAddress());
		createFunction(currentProgram.getMinAddress(), "start");
	}
}

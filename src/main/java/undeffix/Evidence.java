package undeffix;

import ghidra.program.model.data.DataType;

/** One reason to believe a value has a type. */
record Evidence(DataType type, double strength, String why) {
}

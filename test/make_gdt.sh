# make_gdt.sh   writes data/typeinfo/win32/windows_teb_{32,64}.gdt and checks them against live processes.
# Needs the sample binaries (build_bins.ps1), an up to date dist/*.zip and MSVC.
cd "$(dirname "$0")/.." || exit 1
vc="${VC:-C:\\Program Files (x86)\\Microsoft Visual Studio\\18\\BuildTools\\VC\\Auxiliary\\Build}"
one() {
	b=$1; a=$2; w="$PWD/test/work/gdt$b"; rm -rf "$w"; mkdir -p "$w/s" "$w/p" "$w/a/Roaming/ghidra/$(basename "$GHIDRA_INSTALL_DIR")/Extensions"
	unzip -q dist/*.zip -d "$w/a/Roaming/ghidra/$(basename "$GHIDRA_INSTALL_DIR")/Extensions"; cp test/scripts/MakeGdt.java "$w/s/"
	W=$(cygpath -w "$w"); APPDATA="$W\\a\\Roaming" LOCALAPPDATA="$W\\a" "$GHIDRA_INSTALL_DIR/support/analyzeHeadless.bat" "$W\\p" t \
		-import "$(cygpath -w "$PWD/test/bins/types_${a}_O2/types_${a}_O2.exe")" -noanalysis -deleteProject -scriptPath "$W\\s" \
		-postScript MakeGdt.java "$(cygpath -w "$PWD/data/typeinfo/win32")" "$W\\offsets.h" > "$w/log" 2>&1
	grep "MakeGdt:\|ERROR\|xception" "$w/log" | cut -c1-300
	printf '@call "%s\\vcvars%s.bat" >nul 2>&1\r\n@cd /d "%s"\r\n@cl /nologo /W3 /DOFFSETS=\\"offsets.h\\" /I. "%s" >cl.log 2>&1 || type cl.log\r\n@.\\teb_live.exe\r\n' \
		"$vc" "$b" "$W" "$(cygpath -w "$PWD/test/src/teb_live.c")" > "$w/b.bat"
	cmd //c "$W\\b.bat"
}
one 32 x86 & one 64 x64 & wait
ls -la data/typeinfo/win32

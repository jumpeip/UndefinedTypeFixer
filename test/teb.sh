# teb.sh   builds test/src/peb.c and checks how FS and GS come out: Ghidra's TEB analyzer off, on, and as raw shellcode.
# One of the 6 functions uses a variable offset and has to stay untyped, so 5 of 6 is right (fewer are found in raw code)
cd "$(dirname "$0")/.." || exit 1
vc="${VC:-C:\\Program Files (x86)\\Microsoft Visual Studio\\18\\BuildTools\\VC\\Auxiliary\\Build}"
build() {
	d=test/bins/peb_$2; mkdir -p $d; W=$(cygpath -w "$PWD/$d")
	printf '@call "%s\\vcvars%s.bat" >nul 2>&1\r\n@cd /d "%s"\r\n@cl /nologo /O2 /GS- /Fe:peb_%s.exe "%s" /link /NODEFAULTLIB /ENTRY:start /SUBSYSTEM:CONSOLE >cl.log 2>&1 || type cl.log\r\n' \
		"$vc" "$1" "$W" "$2" "$(cygpath -w "$PWD/test/src/peb.c")" > $d/b.bat
	cmd //c "$W\\b.bat"
	python - "$d/peb_$2" <<'P'
import struct,sys
b=open(sys.argv[1]+'.exe','rb').read(); pe=struct.unpack_from('<I',b,0x3c)[0]
n,=struct.unpack_from('<H',b,pe+6); o,=struct.unpack_from('<H',b,pe+20)
for i in range(n):
    s=pe+24+o+40*i; vs,va,rs,ro=struct.unpack_from('<4I',b,s+8)
    if b[s:s+5]==b'.text': open(sys.argv[1]+'.bin','wb').write(b[ro:ro+min(vs,rs)])
P
}
run() {                                   # tag file teb:true|false [import options]
	t=$1; f=$2; o=$3; shift 3; w="$PWD/test/work/teb_$t"; x="$w/a/Roaming/ghidra/$(basename "$GHIDRA_INSTALL_DIR")/Extensions"
	rm -rf "$w"; mkdir -p "$w/s" "$w/p" "$x"; unzip -q dist/*.zip -d "$x"; cp test/scripts/*.java "$w/s/"; W=$(cygpath -w "$w")
	APPDATA="$W\\a\\Roaming" LOCALAPPDATA="$W\\a" "$GHIDRA_INSTALL_DIR/support/analyzeHeadless.bat" "$W\\p" t -import "$(cygpath -w "$PWD/$f")" "$@" \
		-scriptPath "$W\\s" -preScript UndefTestOptions.java "$o" "report:$W\\report.tsv" -postScript UndefTestTeb.java -deleteProject > "$w/log" 2>&1
	echo "== $t: $(grep -o 'typed [0-9]* pointers[^;(]*' "$w/log" | head -1)"; grep "SCRIPT ERROR\|WARN.*undeffix\|^FAILED" "$w/log" "$w/report.tsv" | cut -c1-300
	sed -n '/^@@/,/^@end/p' "$w/log" > "$w/c.txt"; tail -1 "$w/c.txt"
}
build 32 x86 & build 64 x64 & wait
raw="-loader BinaryLoader -loader-baseAddr 0x1000"
for a in "x86 x86:LE:32:default" "x64 x86:LE:64:default"; do set -- $a
	run $1_off test/bins/peb_$1/peb_$1.exe teb:false &
	run $1_on test/bins/peb_$1/peb_$1.exe teb:true &
	run $1_raw test/bins/peb_$1/peb_$1.bin teb:true -processor $2 -cspec windows $raw -preScript EntryAtStart.java &
done
[ -n "$1" ] && for f in $EXTRA; do run "$(basename $f .exe)" "$f" teb:true & done
wait

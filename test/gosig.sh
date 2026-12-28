# gosig.sh <tag>...  Go programs: dumps what the decompiler shows, register by register, before (base) and after
# the fixer (fix), from the project of a run_test.ps1 -Mode base run, then writes the DWARF reference and scores.
# ZIP=<extension zip> picks another build than the newest one in dist.
cd "$(dirname "$0")/.."; H="$GHIDRA_INSTALL_DIR/support/analyzeHeadless.bat"; zip=${ZIP:-$(ls -t dist/*.zip | head -1)}
one() {
	t=$1; for m in base fix; do
		w=test/work/$t.gosig.$m; rm -rf $w; mkdir -p $w/p $w/s $w/a/ghidra/ghidra_12.2_PUBLIC/Extensions $w/tmp; W=$(cygpath -wa $w)
		cp -r test/work/$t.base/proj/* $w/p/; cp test/scripts/UndefTestGoSig.java test/scripts/UndefTestDump.java $w/s/
		fix=; [ $m = fix ] && { cp test/scripts/UndefTestFix.java $w/s/; unzip -q $zip -d $w/a/ghidra/ghidra_12.2_PUBLIC/Extensions; fix="-postScript UndefTestFix.java report:$W\\r.tsv fallback:False once default"; }
		TMP="$W\\tmp" TEMP="$W\\tmp" APPDATA="$W\\a" LOCALAPPDATA="$W\\a" "$H" "$W\\p" $t -process -noanalysis -readOnly -scriptPath "$W\\s" $fix \
			-postScript UndefTestGoSig.java "out:$(cygpath -wa test/work/$t.$m)\\gosig.tsv" > $w/log 2>&1
		grep "SCRIPT ERROR\|Exception\|UndefTestGoSig:" $w/log | head -3
	done
	test/work/gotruth.exe test/bins/$t/$t.exe > test/work/$t.truth.tsv
}
for t in "$@"; do one $t & done; wait
for t in "$@"; do python test/goscore.py $t; done

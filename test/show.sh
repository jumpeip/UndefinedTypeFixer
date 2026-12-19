# show.sh <tag> <addr>...  decompiles functions of the untouched baseline project
t=$1; shift; w=$(cygpath -w "$PWD/test/work/$t.show"); mkdir -p "$w/s" "$w/p" "$w/a"
cp test/scripts/UndefTestShow.java "$w/s/"; rm -rf "$w/p/"*; cp -r test/work/$t.base/proj/* "$w/p/"
cd "$w"; APPDATA="$w\\a" LOCALAPPDATA="$w\\a" "$GHIDRA_INSTALL_DIR/support/analyzeHeadless.bat" "$w\\p" $t -process -noanalysis -readOnly -scriptPath "$w\\s" -postScript UndefTestShow.java "$@" 2>&1 | sed -n '/^@@/,/^INFO/p'

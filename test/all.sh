# all.sh <mode> <sample>...   np_<sample> = the same without Decompiler Parameter ID. Runs them in parallel.
m=$1; shift
for t in "$@"; do
	e=${t#np_}; x=; [ $e != $t ] && x=-NoParamId
	powershell -NoProfile -ExecutionPolicy Bypass -File test/run_test.ps1 -Exe test/bins/$e/$e.exe -Tag $t -Mode $m $x | grep "^\[\|fixed\|CHANGED\|safety\|preview\|second\|WARN.*undeffix\|SCRIPT ERROR\|Exception [^H]" | cut -c1-520 &
done; wait

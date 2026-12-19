# rt.sh <mode> <tag>...   runs the tags in parallel
m=$1; shift
for t in "$@"; do powershell -NoProfile -ExecutionPolicy Bypass -File test/run_test.ps1 -Exe test/bins/$t/$t.exe -Tag $t -Mode $m | grep -v "SCRIPT:\|REPORT:\|Exception Handling" | cut -c1-600 & done; wait

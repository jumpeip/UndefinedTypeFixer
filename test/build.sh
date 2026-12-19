cd "$(dirname "$0")/.." || exit 1; rm -f dist/*.zip; gradle -q 2>&1 | grep -A3 "error:"; ls dist/*.zip >/dev/null 2>&1

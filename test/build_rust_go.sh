# Builds test/src/rustdemo (Rust, MSVC x64/x86 with PDB) and test/src/godemo (Go x64/386 with DWARF) into test/bins.
# Needs rustup with the i686/x86_64-pc-windows-msvc targets, and a Go toolchain: GO=<go.exe> (default: go).
set -e; cd "$(dirname "$0")"; B=$PWD/bins; R=$PWD/work/rustbuild; GO=${GO:-go}
for a in x86_64:x64 i686:x86; do
	t=${a%%:*}-pc-windows-msvc; n=rust_${a##*:}_O2; mkdir -p $B/$n
	(cd src/rustdemo && cargo build -q --release --target $t --target-dir "$R")
	cp $R/$t/release/rustdemo.exe $B/$n/$n.exe; cp $R/$t/release/rustdemo.pdb $B/$n/
done
for a in amd64:x64 386:x86; do
	n=go_${a##*:}; mkdir -p $B/$n
	(cd src/godemo && GOOS=windows GOARCH=${a%%:*} GOFLAGS=-trimpath GOTOOLCHAIN=local "$GO" build -o "$B/$n/$n.exe" .)
done
echo built

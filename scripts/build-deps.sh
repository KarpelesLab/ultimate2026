#!/bin/sh
# Build the pinned native dependencies used by the ultimate2026 reference implementations.
# Needs: a C toolchain, cmake, ninja, curl, and valgrind headers (libntruprime tests).
# Everything is installed under third_party/prefix (gitignored).
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TP="$ROOT/third_party"
PREFIX="$TP/prefix"
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 4)}

LIBOQS_REPO=https://github.com/open-quantum-safe/liboqs.git
LIBOQS_COMMIT=7a3ace82dff5e2f70a70da49fa382eef4106c086   # tag 0.17.0-rc1
CPUCYCLES=libcpucycles-20260901
RANDOMBYTES=librandombytes-20240318
NTRUPRIME=libntruprime-20260717

mkdir -p "$TP/src" "$PREFIX"
export CPATH="$PREFIX/include${CPATH:+:$CPATH}" LIBRARY_PATH="$PREFIX/lib${LIBRARY_PATH:+:$LIBRARY_PATH}" LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cd "$TP/src"

# --- liboqs -------------------------------------------------------------
if [ ! -d liboqs ]; then
	git clone -q "$LIBOQS_REPO" liboqs
fi
(cd liboqs && git fetch -q origin "$LIBOQS_COMMIT" && git checkout -q "$LIBOQS_COMMIT")
cmake -S liboqs -B liboqs/build -G Ninja \
	-DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
	-DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON -DOQS_USE_OPENSSL=OFF \
	-DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
	-DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_INSTALL_LIBDIR=lib >/dev/null
cmake --build liboqs/build -j "$JOBS" >/dev/null
cmake --install liboqs/build >/dev/null

# --- libntruprime (sntrup1277) and its dependencies ----------------------
for pkg in "$CPUCYCLES:https://cpucycles.cr.yp.to/$CPUCYCLES.tar.gz:c914c7275952ed00bb188e1170409c83b61abfd0b828cdb2b5a87275be43344e" \
           "$RANDOMBYTES:https://randombytes.cr.yp.to/$RANDOMBYTES.tar.gz:fae6fb839096e54ce8abb6dc8ae46ed67b02034474e83cbda088eddd2e584641" \
           "$NTRUPRIME:https://libntruprime.cr.yp.to/$NTRUPRIME.tar.gz:768350cd57a9395d80545d2091ed27cd7ccf93c09b41671e4e50e053bcb0bff1"; do
	name=${pkg%%:*}; rest=${pkg#*:}; url=${rest%:*}; sum=${rest##*:}
	[ -f "$name.tar.gz" ] || curl -fsSL -o "$name.tar.gz" "$url"
	echo "$sum  $name.tar.gz" | sha256sum -c - >/dev/null || { echo "checksum mismatch: $name" >&2; exit 1; }
	[ -d "$name" ] || tar xzf "$name.tar.gz"
	(cd "$name" && ./configure --prefix="$PREFIX" >/dev/null && make -j "$JOBS" >/dev/null && make install >/dev/null)
done

echo "dependencies installed in $PREFIX"

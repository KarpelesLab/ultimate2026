#!/bin/sh
# Builds the WebAssembly package of the u26 library.
#   ./wasm/build.sh [web|nodejs|bundler]   (default: web)  → rust/target/pkg-<target>/
# Needs the wasm32-unknown-unknown target and wasm-bindgen-cli 0.2.121
# (cargo install wasm-bindgen-cli --version 0.2.121).
set -eu
cd "$(dirname "$0")/.."
TARGET="${1:-web}"
cargo build --lib --target wasm32-unknown-unknown --no-default-features --features wasm --release
OUT="target/pkg-$TARGET"
rm -rf "$OUT"
wasm-bindgen --target "$TARGET" --out-dir "$OUT" target/wasm32-unknown-unknown/release/ultimate2026.wasm
# purecrypto's wasm OsRng (used e.g. for RSA blinding) imports
# `purecrypto.random_get(ptr, len)` from the host. Serve it from inside the glue
# with crypto.getRandomValues on the module's own memory (len ≤ 65536 always).
SHIM='{ random_get(ptr, len) { globalThis.crypto.getRandomValues(new Uint8Array(wasm.memory.buffer, ptr, len)); } }'
JS="$OUT/ultimate2026.js"
sed -i \
  -e "s|^const \([a-z0-9_]*\) = require(\"purecrypto\");|const \1 = $SHIM;|" \
  -e "s|^import \* as \([a-z0-9_]*\) from \"purecrypto\";\{0,1\}$|const \1 = $SHIM;|" \
  "$JS"
if grep -q '"purecrypto"' "$JS" && ! grep -q 'random_get(ptr, len)' "$JS"; then
  echo "build.sh: could not patch the purecrypto import in $JS" >&2
  exit 1
fi
ls -la "$OUT"

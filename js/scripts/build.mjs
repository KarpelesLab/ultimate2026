#!/usr/bin/env node
// Builds dist/ from the Rust crate: cargo (wasm32-unknown-unknown, feature
// `wasm`) + wasm-bindgen --target web, then serves purecrypto's
// `purecrypto.random_get` host import from inside the glue.
// Needs: rustup target wasm32-unknown-unknown, wasm-bindgen-cli 0.2.121.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, rmSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const js = path.resolve(here, "..");
const rust = path.resolve(js, "../rust");
const dist = path.join(js, "dist");
const run = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, stdio: "inherit" });

run("cargo", ["build", "--lib", "--target", "wasm32-unknown-unknown", "--no-default-features", "--features", "wasm", "--release"], rust);
rmSync(dist, { recursive: true, force: true });
run("wasm-bindgen", ["--target", "web", "--out-dir", dist, path.join(rust, "target/wasm32-unknown-unknown/release/ultimate2026.wasm")], js);

// purecrypto's wasm OsRng (RSA blinding etc.) imports `purecrypto.random_get(ptr, len)`
// (len ≤ 65536). Serve it with crypto.getRandomValues on the module's memory.
const glue = path.join(dist, "ultimate2026.js");
let src = readFileSync(glue, "utf8");
const re = /^import \* as (\w+) from ["']purecrypto["'];?$/m;
if (!re.test(src)) throw new Error("build: purecrypto import not found in the wasm-bindgen glue");
src = src.replace(re, (_, name) =>
  `const ${name} = { random_get(ptr, len) { globalThis.crypto.getRandomValues(new Uint8Array(wasm.memory.buffer, ptr, len)); } };`);
writeFileSync(glue, src);
for (const f of ["ultimate2026_bg.wasm", "ultimate2026.js"]) {
  console.log(`dist/${f}: ${statSync(path.join(dist, f)).size} bytes`);
}

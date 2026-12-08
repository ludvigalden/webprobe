// Runs a wasm32-wasip1 build of webprobe-vet-cases under Node's WASI,
// as cargo's target runner: `node wasi-run.mjs PROGRAM.wasm ARGS...`.
//
// The corpus directory is preopened as /corpus and the goldens as
// /golden, and PWD is set to /corpus: the C library under Rust's std
// takes the initial working directory from PWD, so `current_dir` in the
// program is the corpus directory. The program's stdout and stderr are
// this process's, and its exit status is returned as ours.
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { WASI } from "node:wasi";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const [program, ...args] = process.argv.slice(2);
if (program === undefined) {
  console.error("wasi-run: usage: wasi-run.mjs PROGRAM.wasm [ARGS...]");
  process.exit(3);
}
const wasi = new WASI({
  version: "preview1",
  args: ["webprobe-vet-cases", ...args],
  env: { PWD: "/corpus" },
  preopens: {
    "/corpus": here("../../fixtures/vet/library"),
    "/golden": here("../../fixtures/wasi"),
  },
  returnOnExit: true,
});
const module = await WebAssembly.compile(await readFile(program));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
process.exitCode = wasi.start(instance);

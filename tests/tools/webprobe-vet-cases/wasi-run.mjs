// Runs a wasm32-wasip1 build of webprobe-vet-cases under Node's WASI,
// as cargo's target runner:
// `node wasi-run.mjs [--map GUEST=PATH]... [--pwd GUEST] PROGRAM.wasm ARGS...`.
//
// Each `--map` preopens the host directory PATH, relative to this file,
// as GUEST; with none, the library cases' corpus is /corpus and the
// goldens /golden. PWD is set to --pwd, else /corpus: the C library
// under Rust's std takes the initial working directory from PWD, so
// `current_dir` in the program is that directory. The program's stdout
// and stderr are this process's, and its exit status is returned as ours.
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { WASI } from "node:wasi";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const argv = process.argv.slice(2);
const preopens = {};
let pwd = "/corpus";
while (argv[0] === "--map" || argv[0] === "--pwd") {
  const flag = argv.shift();
  const value = argv.shift();
  if (value === undefined) {
    console.error(`wasi-run: ${flag} needs a value`);
    process.exit(3);
  }
  if (flag === "--pwd") {
    pwd = value;
    continue;
  }
  const at = value.indexOf("=");
  if (at < 1) {
    console.error(`wasi-run: --map ${value} is not GUEST=PATH`);
    process.exit(3);
  }
  preopens[value.slice(0, at)] = here(value.slice(at + 1));
}
const [program, ...args] = argv;
if (program === undefined) {
  console.error("wasi-run: usage: wasi-run.mjs [--map GUEST=PATH]... PROGRAM.wasm [ARGS...]");
  process.exit(3);
}
if (Object.keys(preopens).length === 0) {
  preopens["/corpus"] = here("../../fixtures/vet/library");
  preopens["/golden"] = here("../../fixtures/wasi");
}
// Node's WASI cannot preopen a directory read-only, so /golden is as
// writable to the program as the host directory is; the runner only
// reads it.
const wasi = new WASI({
  version: "preview1",
  args: ["webprobe-vet-cases", ...args],
  env: { PWD: pwd },
  preopens,
  returnOnExit: true,
});
const module = await WebAssembly.compile(await readFile(program));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
process.exitCode = wasi.start(instance);

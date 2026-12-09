// One cold vet under Node's WASI, timed: a fresh process compiles the
// wasm, instantiates it, and the runner compiles the schema and vets the
// documents of one directory. Not part of any action; the cold-start
// measurement in the loam prerequisites (W3) is made with it.
//
//   node wasi-time.mjs DIR PROGRAM.wasm
//
// DIR (a host path) is preopened as /corpus and holds the documents and
// an expect.txt. The runner is started as `--dir /corpus --timing`, so
// its stderr carries `TIMING schema_compile_ms N` and `TIMING vet_ms N`;
// this launcher adds one `MARKS {...}` line: milliseconds from process
// start (`performance.now()`) at the launcher's start, after reading the
// wasm, after compiling it, after instantiating it and when the program
// returned. Wall time of the whole process is the caller's to take.
import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";

const marks = { script_start: performance.now() };
const [dir, program] = process.argv.slice(2);
if (dir === undefined || program === undefined) {
  console.error("wasi-time: usage: wasi-time.mjs DIR PROGRAM.wasm");
  process.exit(3);
}
const wasi = new WASI({
  version: "preview1",
  args: ["webprobe-vet-cases", "--dir", "/corpus", "--timing"],
  env: { PWD: "/corpus" },
  preopens: { "/corpus": dir },
  returnOnExit: true,
});
const bytes = await readFile(program);
marks.read = performance.now();
const module = await WebAssembly.compile(bytes);
marks.compile = performance.now();
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
marks.instantiate = performance.now();
const code = wasi.start(instance);
marks.done = performance.now();
console.error(`MARKS ${JSON.stringify(marks)}`);
process.exitCode = code;

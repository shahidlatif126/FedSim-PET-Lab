// Compile the Noir circuit to JSON with the WebAssembly compiler (no nargo install needed).
import { compile_program, createFileManager } from '@noir-lang/noir_wasm';
import { writeFileSync } from 'node:fs';
const fm = createFileManager(new URL('../circuits/norm_bound/', import.meta.url).pathname);
const out = await compile_program(fm);
const program = out.program;
writeFileSync(new URL('../src/crypto/norm_bound.json', import.meta.url), JSON.stringify(program));
console.log('compiled; bytecode chars:', program.bytecode.length, 'noir_version:', program.noir_version);

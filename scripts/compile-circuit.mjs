// Compile the Noir circuits to JSON with the WebAssembly compiler (no nargo install needed).
// Usage: node scripts/compile-circuit.mjs            (all circuits)
//        node scripts/compile-circuit.mjs update_norm (one circuit)
import { compile_program, createFileManager } from '@noir-lang/noir_wasm';
import { writeFileSync } from 'node:fs';

const ALL = ['norm_bound', 'update_norm', 'update_maxabs'];
const names = process.argv.slice(2).length ? process.argv.slice(2) : ALL;
for (const name of names) {
  const fm = createFileManager(new URL(`../circuits/${name}/`, import.meta.url).pathname);
  const { program } = await compile_program(fm);
  writeFileSync(new URL(`../src/crypto/${name}.json`, import.meta.url), JSON.stringify(program));
  console.log(`${name}: compiled; bytecode ${program.bytecode.length} chars; noir ${program.noir_version}`);
}

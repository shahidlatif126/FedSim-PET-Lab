// run-node.mjs — run every self-test in Node.js: `npm test`. GitHub Actions runs this before
// each deployment, so a broken build never reaches the website.
import { tests as fedsimTests } from './fedsim-tests.js';
import { tests as petTests, libraryTests } from './pet-tests.js';
import * as paillier from 'paillier-bigint';
import SEAL from 'node-seal';
import { Noir } from '@noir-lang/noir_js';
import { readFileSync } from 'node:fs';

const circuit = JSON.parse(readFileSync(new URL('../src/crypto/norm_bound.json', import.meta.url), 'utf8'));
const digits = new Uint8Array(readFileSync(new URL('../src/data/digits.bin', import.meta.url)));
const load = (n) => new Noir(JSON.parse(readFileSync(new URL(`../src/crypto/${n}.json`, import.meta.url), 'utf8')));
const libs = { paillier, seal: await SEAL(), noir: new Noir(circuit), digits, noirUpdate: { norm: load('update_norm'), maxabs: load('update_maxabs') } };

let passed = 0, failed = 0;
async function run(name, fn) {
  try {
    const detail = await fn(libs);
    passed++;
    console.log('PASS', name, detail ? `— ${detail}` : '');
  } catch (e) {
    failed++;
    console.log('FAIL', name, '—', e.message);
  }
}
for (const [name, fn] of [...fedsimTests, ...petTests, ...libraryTests]) await run(name, fn);
console.log(failed === 0 ? `\nAll ${passed} tests passed` : `\n${failed} failed, ${passed} passed`);
process.exit(failed === 0 ? 0 : 1);

// tests-page.js — runs every self-test in the browser (tests.html).
import { tests as fedsimTests } from '../tests/fedsim-tests.js';
import { tests as petTests, libraryTests } from '../tests/pet-tests.js';
import * as paillier from 'paillier-bigint';
import { loadSeal } from './crypto/seal-loader.js';
import { Noir } from '@noir-lang/noir_js';
import initACVM from '@noir-lang/acvm_js';
import initNoirC from '@noir-lang/noirc_abi';
import acvmWasm from '@noir-lang/acvm_js/web/acvm_js_bg.wasm?url';
import noircWasm from '@noir-lang/noirc_abi/web/noirc_abi_wasm_bg.wasm?url';
import circuit from './crypto/norm_bound.json';
import digitsUrl from './data/digits.bin?url';
import updateNorm from './crypto/update_norm.json';
import updateMaxabs from './crypto/update_maxabs.json';

const list = document.getElementById('results');
const summary = document.getElementById('summary');
let passed = 0, failed = 0;

function report(name, ok, detail) {
  const li = document.createElement('li');
  li.className = ok ? 'pass' : 'fail';
  li.textContent = name;
  if (detail) {
    const span = document.createElement('span');
    span.className = 'detail';
    span.textContent = ` — ${detail}`;
    li.append(span);
  }
  list.append(li);
}

async function run(name, fn, libs) {
  try {
    const detail = await fn(libs);
    passed++;
    report(name, true, detail);
  } catch (e) {
    failed++;
    report(name, false, e.message);
  }
  summary.textContent = `Running… ${passed} passed, ${failed} failed`;
  await new Promise((r) => setTimeout(r, 0));
}

(async () => {
  for (const [name, fn] of [...fedsimTests, ...petTests]) await run(name, fn);
  summary.textContent = 'Loading the cryptography libraries (WebAssembly)…';
  const [seal, , , digitsBuf] = await Promise.all([loadSeal(), initACVM(fetch(acvmWasm)), initNoirC(fetch(noircWasm)), fetch(digitsUrl).then((r) => r.arrayBuffer())]);
  const libs = { paillier, seal, noir: new Noir(circuit), digits: new Uint8Array(digitsBuf), noirUpdate: { norm: new Noir(updateNorm), maxabs: new Noir(updateMaxabs) } };
  for (const [name, fn] of libraryTests) await run(name, fn, libs);
  summary.textContent = failed === 0 ? `All ${passed} tests passed` : `${failed} failed, ${passed} passed`;
  document.title = summary.textContent;
})();

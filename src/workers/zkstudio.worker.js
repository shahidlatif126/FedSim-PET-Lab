// zkstudio.worker.js — the ZKP Studio's prover and verifier, kept alive between clicks.
// Requests { id, cmd: 'gallery' | 'prove', args } → replies { id, result } or { id, error }; progress as { progress }.
import { Noir } from '@noir-lang/noir_js';
import { Barretenberg, UltraHonkBackend, Crs } from '@aztec/bb.js';
import initACVM from '@noir-lang/acvm_js';
import initNoirC from '@noir-lang/noirc_abi';
import acvmWasm from '@noir-lang/acvm_js/web/acvm_js_bg.wasm?url';
import noircWasm from '@noir-lang/noirc_abi/web/noirc_abi_wasm_bg.wasm?url';
import normCircuit from '../crypto/update_norm.json';
import maxCircuit from '../crypto/update_maxabs.json';
import digitsUrl from '../data/digits.bin?url';
import { parseDigits, splitDigits } from '../data/digits.js';
import { makePartition } from '../fl/fedavg.js';
import { attackUpdate } from '../fl/poison.js';
import { zeros } from '../fl/logreg.js';
import { makeRng } from '../fedsim/fl-core.js';
import { encodeUpdate, mirrorCheck, executeStatement, circuitInputs } from '../crypto/zk-update.js';

const CIRCUITS = { norm: normCircuit, maxabs: maxCircuit };
const SRS_POINTS = 2 ** 17; // both circuits fit in 2^16; the prover reads the setup in 2^17-point blocks
let base = null, api = null;
const noirs = {}, backends = {};

async function loadBase() {
  if (!base) {
    base = (async () => {
      await Promise.all([initACVM(fetch(acvmWasm)), initNoirC(fetch(noircWasm))]);
      const buf = await (await fetch(digitsUrl)).arrayBuffer();
      const { train } = splitDigits(parseDigits(new Uint8Array(buf)));
      const { parts } = makePartition(train, 10, '0.5', 1);
      return { train, parts };
    })();
    base.catch(() => { base = null; });
  }
  return base;
}
const noirFor = (st) => (noirs[st] ??= new Noir(CIRCUITS[st]));

async function backendFor(st, progress) {
  if (!api) {
    progress('Loading the Barretenberg prover and downloading its public setup (about 4 MB)…');
    const threads = self.crossOriginIsolated ? Math.min(navigator.hardwareConcurrency || 1, 8) : 1;
    const a = await Barretenberg.new({ threads, skipSrsInit: true });
    const crs = await Crs.new(SRS_POINTS);
    await a.srsInitSrs({ pointsBuf: crs.getG1Data(), numPoints: crs.numPoints, g2Point: crs.getG2Data() });
    api = a;
  }
  return (backends[st] ??= new UltraHonkBackend(CIRCUITS[st].bytecode, api));
}

/** The update a gallery client would send in round 1 (global model all zeros). Client 3 holds the data. */
async function clientUpdate(kind, params) {
  const { train, parts } = await loadBase();
  const behaviour = ['forged', 'loose', 'borrowed'].includes(kind) ? 'honest' : kind;
  return attackUpdate(behaviour, { global: zeros(64, 10), train, idx: parts[2], rng: makeRng(5), epochs: 2, lr: 0.5, params });
}

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

self.onmessage = async ({ data: { id, cmd, args } }) => {
  const progress = (text) => self.postMessage({ id, progress: text });
  try {
    await loadBase();
    let result;
    if (cmd === 'gallery') {
      // Statement checks for every behaviour, by running the real circuit (no proof needed to see if one is possible).
      result = {};
      for (const kind of args.kinds) {
        const q = encodeUpdate(await clientUpdate(kind, args.params));
        result[kind] = {};
        for (const st of ['norm', 'maxabs']) {
          const m = mirrorCheck(st, q, args.params);
          try { await executeStatement(noirFor(st), st, q, args.params); result[kind][st] = { ok: true, value: m.value }; }
          catch (e) { result[kind][st] = { ok: false, value: m.value, message: cleanMsg(e) }; }
        }
      }
    } else if (cmd === 'prove') {
      const { statement: st, kind, params } = args;
      const q = encodeUpdate(await clientUpdate(kind, params));
      const mirror = mirrorCheck(st, q, params);
      const out = { statement: st, kind, value: mirror.value, limit: mirror.limit };
      progress('Client: running the circuit on its private update…');
      // A "loose bound" cheat proves a weaker statement than the server asked for.
      const proveParams = kind === 'loose' ? { B: params.B * 10, c: params.c * 10 } : params;
      let t = performance.now();
      let exec;
      try { exec = await executeStatement(noirFor(st), st, q, proveParams); }
      catch (e) {
        Object.assign(out, { executed: false, executeMs: performance.now() - t, message: cleanMsg(e), verdict: 'rejected', reason: 'The client could not build a proof: its update breaks the statement.' });
        self.postMessage({ id, result: out });
        return;
      }
      out.executed = true;
      out.executeMs = performance.now() - t;
      const backend = await backendFor(st, progress);
      progress('Client: generating the zero-knowledge proof…');
      t = performance.now();
      const proof = await backend.generateProof(exec.witness);
      out.proveMs = performance.now() - t;
      out.proofBytes = proof.proof.length;
      out.proofPreview = hex(proof.proof.slice(0, 24));
      out.commitment = exec.commitment;
      out.publicInputs = proof.publicInputs;
      let sent = proof;
      let posted = exec.commitment; // the commitment the client posts alongside its masked update
      if (kind === 'forged') {
        sent = { proof: Uint8Array.from(proof.proof), publicInputs: [...proof.publicInputs] };
        sent.proof[Math.floor(sent.proof.length / 2)] ^= 0xff;
      }
      if (kind === 'borrowed') {
        // the cheater attaches this valid proof but posts the commitment to its own (boosted) update
        // Its real commitment: both circuits commit the same way, so run the per-weight circuit with a bound
        // loose enough (c = 16) to accept any encodable update, just to obtain the commitment.
        const own = encodeUpdate(await clientUpdate('boost', params));
        posted = (await executeStatement(noirFor('maxabs'), 'maxabs', own, { c: 16 })).commitment;
        out.postedCommitment = posted;
      }
      progress('Server: verifying the proof…');
      t = performance.now();
      const valid = await backend.verifyProof(sent).catch(() => false);
      out.verifyMs = performance.now() - t;
      // The server also checks the public inputs: the bound it requires, and the client's posted commitment.
      const expected = circuitInputs(st, q, params);
      const required = BigInt(st === 'norm' ? expected.bound_sq : expected.c_q);
      const boundOk = BigInt(sent.publicInputs[0]) === required;
      const commitOk = BigInt(sent.publicInputs[sent.publicInputs.length - 1]) === BigInt(posted);
      Object.assign(out, { valid, boundOk, commitOk, verdict: valid && boundOk && commitOk ? 'accepted' : 'rejected' });
      out.reason = !valid ? 'The proof does not verify: it was altered or made up.'
        : !boundOk ? 'The proof is genuine, but for a weaker statement (a bound 10 times looser than the server requires).'
          : !commitOk ? 'The proof is genuine, but it belongs to a different update than the one this client committed to.'
            : 'The proof verifies, proves the bound the server requires, and matches the client’s commitment.';
    } else throw new Error(`unknown command "${cmd}"`);
    self.postMessage({ id, result });
  } catch (err) {
    self.postMessage({ id, error: cleanMsg(err) });
  }
};

function cleanMsg(e) {
  return String(e && e.message ? e.message : e).replace(/^Circuit execution failed:\s*/, '');
}

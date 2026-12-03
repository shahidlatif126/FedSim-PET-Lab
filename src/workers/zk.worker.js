// zk.worker.js — builds and checks the norm-bound zero-knowledge proof off the main thread.
import { Noir } from '@noir-lang/noir_js';
import { Barretenberg, UltraHonkBackend, Crs, GrumpkinCrs } from '@aztec/bb.js';
import initACVM from '@noir-lang/acvm_js';
import initNoirC from '@noir-lang/noirc_abi';
import acvmWasm from '@noir-lang/acvm_js/web/acvm_js_bg.wasm?url';
import noircWasm from '@noir-lang/noirc_abi/web/noirc_abi_wasm_bg.wasm?url';
import circuit from '../crypto/norm_bound.json';
import { makeUpdates } from '../data/updates.js';
import { previewFromBytes, previewFromHex } from '../eventlog.js';
import { VECTOR_LENGTH, executeNorm, circuitSquaredNorm, boundSquared } from '../crypto/zk-norm.js';

// The circuit has 28,680 gates (2^15 after padding). The prover decompresses the setup in blocks of
// 2^17 points (4 MB), so 2^17 is the smallest download it accepts.
const SRS_POINTS = 2 ** 17;
let ready = null;
async function setup(send) {
  if (!ready) {
    ready = (async () => {
      send('progress', { text: 'Loading the Noir runtime (WebAssembly)…' });
      await Promise.all([initACVM(fetch(acvmWasm)), initNoirC(fetch(noircWasm))]);
      const noir = new Noir(circuit);
      send('progress', { text: 'Loading the Barretenberg prover and downloading its public setup (about 4 MB)…' });
      const threads = self.crossOriginIsolated ? Math.min(navigator.hardwareConcurrency || 1, 8) : 1;
      const t0 = performance.now();
      const api = await Barretenberg.new({ threads, skipSrsInit: true });
      // Download only the setup this circuit needs: 2^17 points (4 MB) instead of the library's
      // default 2^19 points (16 MB) plus a Grumpkin setup that UltraHonk proofs do not use.
      const crs = await Crs.new(SRS_POINTS);
      await api.srsInitSrs({ pointsBuf: crs.getG1Data(), numPoints: crs.numPoints, g2Point: crs.getG2Data() });
      const backend = new UltraHonkBackend(circuit.bytecode, api);
      return { noir, backend, api, threads, setupMs: performance.now() - t0 };
    })();
    ready.catch(() => { ready = null; });
  }
  return ready;
}

// UltraHonk proofs use only the BN254 setup. If a future prover version also asks for the
// Grumpkin setup, download it (4 MB) once and retry.
let grumpkinLoaded = false;
async function prove(api, backend, witness, send) {
  try {
    return await backend.generateProof(witness);
  } catch (err) {
    if (grumpkinLoaded || !/grumpkin|crs|srs/i.test(String(err.message || err))) throw err;
    send('progress', { text: 'Downloading the additional Grumpkin setup (4 MB)…' });
    const g = await GrumpkinCrs.new(2 ** 16);
    await api.srsInitGrumpkinSrs({ pointsBuf: g.getG1Data(), numPoints: g.numPoints });
    grumpkinLoaded = true;
    return backend.generateProof(witness);
  }
}

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

self.onmessage = async ({ data }) => {
  const send = (type, payload) => self.postMessage({ type, ...payload });
  try {
    const { bound, cheatFactor, seed } = data;
    const { noir, backend, api, threads, setupMs } = await setup(send);
    const values = data.values ? Float64Array.from(data.values) : makeUpdates(1, VECTOR_LENGTH, seed)[0];
    const norm = Math.sqrt(values.reduce((s, v) => s + v * v, 0));
    const result = { threads, setupMs, bound, norm, vectorLength: VECTOR_LENGTH };

    // Honest client: execute (witness + commitment), prove, send proof; server verifies.
    send('progress', { text: 'Honest client: building the witness…' });
    let t0 = performance.now();
    const honest = await executeNorm(noir, values, bound);
    result.executeMs = performance.now() - t0;
    result.commitment = honest.commitment;
    result.squaredNormUnits = circuitSquaredNorm(honest.q);
    result.boundUnits = boundSquared(bound);
    send('event', { event: { from: 'client-1', to: 'server', kind: 'commitment', technique: 'zk', label: 'commitment to Δ₁ (hash)', bytes: 32, readableBy: [], preview: previewFromHex(honest.commitment), step: 1 } });

    send('progress', { text: 'Honest client: generating the proof…' });
    t0 = performance.now();
    const proof = await prove(api, backend, honest.witness, send);
    result.proveMs = performance.now() - t0;
    result.proofBytes = proof.proof.length;
    result.proofPreview = hex(proof.proof.slice(0, 24));
    send('event', { event: { from: 'client-1', to: 'server', kind: 'proof', technique: 'zk', label: '‖Δ₁‖ ≤ B proof', bytes: proof.proof.length, readableBy: [], preview: previewFromBytes(proof.proof, 64), step: 2 } });

    send('progress', { text: 'Server: verifying the proof…' });
    t0 = performance.now();
    result.honestVerified = await backend.verifyProof(proof);
    result.verifyMs = performance.now() - t0;
    // The proof's public outputs must contain the client's posted commitment.
    result.commitmentMatches = proof.publicInputs.some((x) => BigInt(x) === BigInt(honest.commitment));
    send('event', { event: { from: 'server', to: 'server', kind: 'result', technique: 'zk', label: result.honestVerified ? 'proof checked: accepted' : 'proof checked: rejected', bytes: 0, readableBy: ['everyone'], step: 2 } });

    // Tampered proof: flip one byte; the server must reject it.
    const bad = { proof: Uint8Array.from(proof.proof), publicInputs: [...proof.publicInputs] };
    bad.proof[Math.floor(bad.proof.length / 2)] ^= 0xff;
    result.tamperedVerified = await backend.verifyProof(bad).catch(() => false);

    // Swapped commitment: the proof is for a different update than the one posted.
    const swapped = { proof: proof.proof, publicInputs: proof.publicInputs.map((x, i, a) => (i === a.length - 1 ? '0x' + '1'.padStart(64, '0') : x)) };
    result.swappedVerified = await backend.verifyProof(swapped).catch(() => false);

    // Cheating client: scales its update far past the bound and tries to prove it anyway.
    send('progress', { text: 'Cheating client: trying to prove an oversized update…' });
    const cheat = values.map((v) => v * cheatFactor);
    result.cheatNorm = Math.sqrt(cheat.reduce((s, v) => s + v * v, 0));
    try {
      await executeNorm(noir, cheat, bound);
      result.cheatBlocked = false;
    } catch (e) {
      result.cheatBlocked = true;
      result.cheatMessage = String(e.message || e).slice(0, 80);
    }
    send('event', { event: { from: 'client-2', to: 'server', kind: 'proof', technique: 'zk', label: result.cheatBlocked ? 'no valid proof possible (norm too large)' : 'proof?', bytes: 0, readableBy: [], step: 3 } });
    send('done', { result });
  } catch (err) {
    send('error', { message: err.message || String(err) });
  }
};

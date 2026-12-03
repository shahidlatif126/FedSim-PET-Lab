// aggregators.js — the server's "sum the client updates" step, in three versions that share one
// interface, so a training loop can switch protection without changing anything else:
//   const agg = await makeAggregator('ckks', libs, { clients, d, onEvent });
//   const { sum, timings, ... } = await agg.aggregate(updates, round);
//   agg.free();
// Keys and contexts are set up once (setupMs) and reused every round, as in a real deployment.
import { packingLayout, pack, unpackSum, ciphertextBytes } from './paillier-agg.js';
import { previewFromBigInt, previewFromBytes, previewFromValues } from '../eventlog.js';

export const MODES = {
  plain: 'No protection',
  paillier: 'Paillier',
  ckks: 'CKKS',
};

const tick = () => new Promise((r) => setTimeout(r, 0));

/**
 * mode: 'plain' | 'paillier' | 'ckks'
 * libs: { paillier, seal } (only the one the mode needs)
 * opts: { clients, d, keyBits = 2048, polyDegree = 8192, onEvent }
 */
export async function makeAggregator(mode, libs, { clients, d, keyBits = 2048, polyDegree = 8192, onEvent = () => {} }) {
  if (mode === 'plain') return plainAggregator(d, onEvent);
  if (mode === 'paillier') return paillierAggregator(libs.paillier, clients, d, keyBits, onEvent);
  if (mode === 'ckks') return ckksAggregator(libs.seal, d, polyDegree, onEvent);
  throw new Error(`unknown mode "${mode}"`);
}

function plainAggregator(d, onEvent) {
  return {
    mode: 'plain', setupMs: 0, setupBytes: 0,
    async aggregate(updates, round = 0) {
      const t0 = performance.now();
      const sum = new Float64Array(d);
      updates.forEach((u, c) => {
        for (let j = 0; j < d; j++) sum[j] += u[j];
        onEvent({ round, from: `client-${c + 1}`, to: 'server', kind: 'plaintext', technique: 'none', label: `Δ${c + 1}, round ${round}`, bytes: d * 4, readableBy: ['server', 'eavesdropper'], preview: previewFromValues(u, 0.05) });
      });
      const addMs = performance.now() - t0;
      onEvent({ round, from: 'server', to: 'server', kind: 'result', technique: 'none', label: `ΣΔ, round ${round}`, bytes: 0, readableBy: ['server'] });
      return { sum, timings: { encryptMs: 0, addMs, decryptMs: 0 }, bytesPerClient: d * 4, ciphertextsPerClient: 0, clientView: { kind: 'plaintext', values: Array.from(updates[0]) } };
    },
    free() {},
  };
}

async function paillierAggregator(paillier, clients, d, keyBits, onEvent) {
  const t0 = performance.now();
  const { publicKey, privateKey } = await paillier.generateRandomKeys(keyBits);
  const setupMs = performance.now() - t0;
  const layout = packingLayout(publicKey.bitLength, clients);
  const ctBytes = ciphertextBytes(publicKey);
  onEvent({ round: 0, from: 'key-holder', to: 'all-clients', kind: 'key', technique: 'paillier', label: 'Public key', bytes: Math.ceil(publicKey.bitLength / 8), readableBy: ['everyone'], preview: previewFromBigInt(publicKey.n) });
  return {
    mode: 'paillier', setupMs, setupBytes: Math.ceil(publicKey.bitLength / 8), layout,
    async aggregate(updates, round = 0) {
      let t = performance.now();
      const encrypted = [];
      for (let c = 0; c < updates.length; c++) {
        const cts = pack(updates[c], layout).map((p) => publicKey.encrypt(p));
        encrypted.push(cts);
        onEvent({ round, from: `client-${c + 1}`, to: 'server', kind: 'ciphertext', technique: 'paillier', label: `Enc(Δ${c + 1}), round ${round}`, bytes: cts.length * ctBytes, readableBy: ['key-holder'], preview: previewFromBigInt(cts[0]) });
        await tick();
      }
      const encryptMs = performance.now() - t;
      t = performance.now();
      const sums = encrypted[0].map((_, k) => publicKey.addition(...encrypted.map((cts) => cts[k])));
      const addMs = performance.now() - t;
      onEvent({ round, from: 'server', to: 'key-holder', kind: 'ciphertext', technique: 'paillier', label: `Enc(ΣΔ), round ${round}`, bytes: sums.length * ctBytes, readableBy: ['key-holder'], preview: previewFromBigInt(sums[0]) });
      t = performance.now();
      const sum = unpackSum(sums.map((c) => privateKey.decrypt(c)), d, updates.length, layout);
      const decryptMs = performance.now() - t;
      onEvent({ round, from: 'key-holder', to: 'server', kind: 'result', technique: 'paillier', label: `ΣΔ, round ${round}`, bytes: d * 4, readableBy: ['server', 'key-holder'] });
      return {
        sum, timings: { encryptMs, addMs, decryptMs },
        bytesPerClient: encrypted[0].length * ctBytes, ciphertextsPerClient: encrypted[0].length,
        clientView: { kind: 'ciphertext', bytes: previewFromBigInt(encrypted[0][0]) },
      };
    },
    free() {},
  };
}

async function ckksAggregator(seal, d, polyDegree, onEvent) {
  const t0 = performance.now();
  const bitSizes = polyDegree >= 16384 ? [60, 50, 50, 50, 60] : polyDegree >= 8192 ? [60, 40, 40, 60] : [40, 30, 40];
  const scale = 2 ** (polyDegree >= 8192 ? 40 : 30);
  const parms = new seal.EncryptionParameters(seal.SchemeType.ckks);
  parms.setPolyModulusDegree(polyDegree);
  parms.setCoeffModulus(seal.CoeffModulus.Create(polyDegree, Int32Array.from(bitSizes)));
  const context = new seal.SEALContext(parms, true, seal.SecLevelType.tc128);
  if (!context.parametersSet()) throw new Error('SEAL rejected these parameters as not 128-bit secure.');
  const keygen = new seal.KeyGenerator(context);
  const publicKey = keygen.createPublicKey();
  const secretKey = keygen.secretKey();
  const encoder = new seal.CKKSEncoder(context);
  const encryptor = new seal.Encryptor(context, publicKey);
  const evaluator = new seal.Evaluator(context);
  const decryptor = new seal.Decryptor(context, secretKey);
  const setupMs = performance.now() - t0;
  const slots = encoder.slotCount();
  const chunks = Math.ceil(d / slots);
  const raw = (obj) => obj.saveToArray(seal.ComprModeType.none);
  const pkBytes = raw(publicKey).length;
  onEvent({ round: 0, from: 'key-holder', to: 'all-clients', kind: 'key', technique: 'ckks', label: 'Public key', bytes: pkBytes, readableBy: ['everyone'], preview: previewFromBytes(raw(publicKey), 1024) });

  const encryptVector = (v) => {
    const out = [];
    for (let k = 0; k < chunks; k++) {
      const part = new Float64Array(slots);
      part.set(v.subarray(k * slots, Math.min((k + 1) * slots, d)));
      const pt = new seal.Plaintext();
      encoder.encode(part, scale, pt);
      const ct = new seal.Ciphertext();
      encryptor.encrypt(pt, ct);
      pt.delete();
      out.push(ct);
    }
    return out;
  };

  return {
    mode: 'ckks', setupMs, setupBytes: pkBytes, slots,
    async aggregate(updates, round = 0) {
      let t = performance.now();
      const encrypted = [];
      let ctBytes = 0, view = null;
      for (let c = 0; c < updates.length; c++) {
        const cts = encryptVector(Float64Array.from(updates[c]));
        if (c === 0) { const r = raw(cts[0]); ctBytes = r.length; view = previewFromBytes(r, 1024); }
        encrypted.push(cts);
        onEvent({ round, from: `client-${c + 1}`, to: 'server', kind: 'ciphertext', technique: 'ckks', label: `Enc(Δ${c + 1}), round ${round}`, bytes: chunks * ctBytes, readableBy: ['key-holder'], preview: c === 0 ? view : undefined });
        await tick();
      }
      const encryptMs = performance.now() - t;
      t = performance.now();
      const sums = encrypted[0];
      for (let c = 1; c < encrypted.length; c++) for (let k = 0; k < chunks; k++) evaluator.addInplace(sums[k], encrypted[c][k]);
      const addMs = performance.now() - t;
      onEvent({ round, from: 'server', to: 'key-holder', kind: 'ciphertext', technique: 'ckks', label: `Enc(ΣΔ), round ${round}`, bytes: chunks * ctBytes, readableBy: ['key-holder'] });
      t = performance.now();
      const sum = new Float64Array(d);
      for (let k = 0; k < chunks; k++) {
        const pt = new seal.Plaintext();
        decryptor.decrypt(sums[k], pt);
        const vals = encoder.decodeFloat64(pt);
        pt.delete();
        sum.set(Array.from(vals).slice(0, Math.min(slots, d - k * slots)), k * slots);
      }
      const decryptMs = performance.now() - t;
      onEvent({ round, from: 'key-holder', to: 'server', kind: 'result', technique: 'ckks', label: `ΣΔ, round ${round}`, bytes: d * 4, readableBy: ['server', 'key-holder'] });
      encrypted.forEach((cts) => cts.forEach((ct) => ct.delete()));
      return {
        sum, timings: { encryptMs, addMs, decryptMs },
        bytesPerClient: chunks * ctBytes, ciphertextsPerClient: chunks,
        clientView: { kind: 'ciphertext', bytes: view },
      };
    },
    free() { [publicKey, secretKey, encoder, encryptor, evaluator, decryptor, keygen, context, parms].forEach((o) => o && o.delete && o.delete()); },
  };
}

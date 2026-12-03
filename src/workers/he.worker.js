// he.worker.js — runs homomorphic-encryption aggregation off the main thread.
import * as paillier from 'paillier-bigint';
import { loadSeal } from '../crypto/seal-loader.js';
import { makeUpdates, plainSum, maxAbsError } from '../data/updates.js';
import { paillierAggregate } from '../crypto/paillier-agg.js';
import { ckksAggregate } from '../crypto/ckks-agg.js';

// paillier-bigint's prime search spawns helper workers through `window.URL`, which a worker lacks.
globalThis.window ??= globalThis;

let sealPromise = null;

self.onmessage = async ({ data }) => {
  const send = (type, payload) => self.postMessage({ type, ...payload });
  try {
    const { scheme, clients, d, keyBits, polyDegree, seed } = data;
    const updates = data.updates ? data.updates.map((u) => Float64Array.from(u)) : makeUpdates(clients, d, seed);
    const expected = plainSum(updates);
    const opts = { onEvent: (e) => send('event', { event: e }), onProgress: (text) => send('progress', { text }) };
    let res;
    if (scheme === 'paillier') {
      // With fewer than 3 CPU threads the parallel prime search has no helpers, so search on this thread.
      const lib = (navigator.hardwareConcurrency || 1) > 2 ? paillier
        : { generateRandomKeys: async (bits) => paillier.generateRandomKeysSync(bits) };
      res = await paillierAggregate(lib, updates, { keyBits, ...opts });
    } else {
      send('progress', { text: 'Loading Microsoft SEAL (WebAssembly)…' });
      const t0 = performance.now();
      if (!sealPromise) sealPromise = loadSeal();
      const seal = await sealPromise;
      const loadMs = performance.now() - t0;
      const bitSizes = polyDegree >= 16384 ? [60, 50, 50, 50, 60] : polyDegree >= 8192 ? [60, 40, 40, 60] : [40, 30, 40];
      const scaleBits = polyDegree >= 8192 ? 40 : 30;
      res = await ckksAggregate(seal, updates, { polyDegree, bitSizes, scaleBits, ...opts });
      res.timings.loadMs = loadMs;
    }
    const { sum, ...rest } = res;
    send('done', { result: { ...rest, maxError: maxAbsError(sum, expected), d, clients } });
  } catch (err) {
    send('error', { message: err.message || String(err) });
  }
};

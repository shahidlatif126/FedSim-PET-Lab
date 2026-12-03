// train.worker.js — federated training on the digits data with plain, Paillier or CKKS aggregation.
// Every mode uses the same data split and the same random training order, so any difference in
// accuracy can only come from the protection itself.
import * as paillier from 'paillier-bigint';
import { loadSeal } from '../crypto/seal-loader.js';
import digitsUrl from '../data/digits.bin?url';
import { parseDigits, splitDigits } from '../data/digits.js';
import { makePartition, runFedAvg } from '../fl/fedavg.js';
import { makeAggregator, MODES } from '../crypto/aggregators.js';

// paillier-bigint's prime search spawns helper workers through `window.URL`, which a worker lacks.
globalThis.window ??= globalThis;

let dataPromise = null;
let sealPromise = null;

self.onmessage = async ({ data: job }) => {
  const send = (type, payload) => self.postMessage({ type, ...payload });
  try {
    if (!dataPromise) dataPromise = fetch(digitsUrl).then((r) => r.arrayBuffer()).then((b) => splitDigits(parseDigits(new Uint8Array(b))));
    const { train, test } = await dataPromise;
    const { parts, counts } = makePartition(train, job.clients, job.split, job.seed);
    send('partition', { sizes: parts.map((p) => p.length), counts });

    for (const mode of job.modes) {
      send('progress', { text: `${MODES[mode]}: setting up keys…` });
      const libs = {};
      if (mode === 'paillier') {
        libs.paillier = (navigator.hardwareConcurrency || 1) > 2 ? paillier
          : { generateRandomKeys: async (bits) => paillier.generateRandomKeysSync(bits) };
      }
      if (mode === 'ckks') { sealPromise ??= loadSeal(); libs.seal = await sealPromise; }
      const agg = await makeAggregator(mode, libs, {
        clients: job.clients, d: 650, keyBits: job.keyBits, polyDegree: job.polyDegree,
        onEvent: (e) => send('event', { event: e }),
      });
      send('setup', { mode, setupMs: agg.setupMs });
      const t0 = performance.now();
      const { history, firstView } = await runFedAvg({
        train, test, parts, aggregator: agg, rounds: job.rounds, epochs: job.epochs, lr: job.lr, seed: job.seed,
        onRound: (rec) => {
          send('round', { mode, rec });
          send('progress', { text: `${MODES[mode]}: round ${rec.round} of ${job.rounds} · test accuracy ${(rec.accuracy * 100).toFixed(1)}%` });
          return new Promise((r) => setTimeout(r, 0));
        },
      });
      agg.free();
      send('mode-done', { mode, totalMs: performance.now() - t0, setupMs: agg.setupMs, history, firstView });
    }
    send('done', { result: true });
  } catch (err) {
    send('error', { message: err.message || String(err) });
  }
};

// pipeline.worker.js — runs one Pipeline Builder training run (Lab 7) off the main thread.
import digitsUrl from '../data/digits.bin?url';
import { parseDigits, splitDigits } from '../data/digits.js';
import { makePartition } from '../fl/fedavg.js';
import { runPipeline } from '../fl/pipeline.js';
import { loadSeal } from '../crypto/seal-loader.js';

let dataPromise = null, sealPromise = null;
self.onmessage = async ({ data: cfg }) => {
  const send = (type, payload) => self.postMessage({ type, ...payload });
  try {
    dataPromise ??= fetch(digitsUrl).then((r) => r.arrayBuffer()).then((b) => splitDigits(parseDigits(new Uint8Array(b))));
    const { train, test } = await dataPromise;
    const { parts } = makePartition(train, cfg.clients, cfg.split, 1);
    const libs = {};
    if (cfg.aggregator === 'ckks') { send('progress', { text: 'Loading Microsoft SEAL…' }); sealPromise ??= loadSeal(); libs.seal = await sealPromise; }
    const t0 = performance.now();
    const res = await runPipeline({
      train, test, parts, cfg, libs,
      onProgress: (text) => send('progress', { text }),
      onRound: (rec) => { send('round', { rec }); return new Promise((r) => setTimeout(r, 0)); },
    });
    send('done', { result: { ...res, wallMs: performance.now() - t0 } });
  } catch (err) {
    send('error', { message: err.message || String(err) });
  }
};

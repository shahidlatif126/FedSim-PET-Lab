// secagg.worker.js — runs one SecAgg or SecAgg+ round off the main thread.
import { runSecAgg, unitCosts } from '../crypto/secagg.js';
import { makeUpdates } from '../data/updates.js';

self.onmessage = async ({ data: job }) => {
  const send = (type, payload) => self.postMessage({ type, ...payload });
  try {
    const updates = makeUpdates(job.n, job.d, job.seed, 0.01);
    const t0 = performance.now();
    const res = await runSecAgg({ ...job, updates, onProgress: (text) => send('progress', { text }) });
    const { sum, ...rest } = res;
    send('done', { result: { ...rest, wallMs: performance.now() - t0, units: unitCosts(res) } });
  } catch (err) {
    send('error', { message: err.message || String(err) });
  }
};

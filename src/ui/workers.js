// workers.js — starts the crypto workers and relays their progress and events.
// Vite only bundles a worker when `new Worker(new URL(...))` is written as one expression.
export const heWorker = () => new Worker(new URL('../workers/he.worker.js', import.meta.url), { type: 'module' });
export const smpcWorker = () => new Worker(new URL('../workers/smpc.worker.js', import.meta.url), { type: 'module' });
export const zkWorker = () => new Worker(new URL('../workers/zk.worker.js', import.meta.url), { type: 'module' });
export const trainWorker = () => new Worker(new URL('../workers/train.worker.js', import.meta.url), { type: 'module' });
export const secaggWorker = () => new Worker(new URL('../workers/secagg.worker.js', import.meta.url), { type: 'module' });
export const poisonWorker = () => new Worker(new URL('../workers/poison.worker.js', import.meta.url), { type: 'module' });
export const pipelineWorker = () => new Worker(new URL('../workers/pipeline.worker.js', import.meta.url), { type: 'module' });

/**
 * Run one job in a fresh worker. onEvent(e) receives each event-log record; status lines go to
 * `statusEl`; `button` is disabled while it runs; any other message type goes to onMessage.
 * Resolves with the worker's result.
 */
export function runWorker(makeWorker, message, { statusEl, button, onEvent = () => {}, onMessage = () => {} }) {
  return new Promise((resolve, reject) => {
    const worker = makeWorker();
    if (button) button.disabled = true;
    if (statusEl) statusEl.className = 'status';
    const finish = () => { worker.terminate(); if (button) button.disabled = false; };
    worker.onmessage = ({ data }) => {
      if (data.type === 'progress') { if (statusEl) statusEl.textContent = data.text; }
      else if (data.type === 'event') onEvent(data.event);
      else if (data.type === 'done') { finish(); if (statusEl) statusEl.textContent = ''; resolve(data.result); }
      else if (data.type === 'error') { finish(); reject(new Error(data.message)); }
      else onMessage(data);
    };
    worker.onerror = (e) => { finish(); reject(new Error(e.message || 'The worker failed to start.')); };
    worker.postMessage(message);
  });
}

/** Friendlier wording for a failed zero-knowledge setup download. */
export function zkErrorText(err) {
  return /crs|fetch|network|load/i.test(err.message)
    ? `The prover could not download its public setup (${err.message}). Check your connection, or that crs.aztec-cdn.foundation is not blocked, then try again.`
    : err.message;
}

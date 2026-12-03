// smpc.worker.js — runs Shamir secret-shared aggregation off the main thread.
import { makeUpdates, plainSum, maxAbsError } from '../data/updates.js';
import { shamirAggregate, FRAC_BITS } from '../crypto/shamir.js';

self.onmessage = async ({ data }) => {
  const send = (type, payload) => self.postMessage({ type, ...payload });
  try {
    const { clients, d, n, t, dropouts, seed } = data;
    const updates = data.updates ? data.updates.map((u) => Float64Array.from(u)) : makeUpdates(clients, d, seed);
    const expected = plainSum(updates);
    const res = await shamirAggregate(updates, {
      n, t, dropouts,
      onEvent: (e) => send('event', { event: e }),
      onProgress: (text) => send('progress', { text }),
    });
    const { sum, colluderGuess, ...rest } = res;
    // How close is the colluders' guess to client 1's real update? (It should be no better than random.)
    const truth = updates[0];
    const guessError = maxAbsError(colluderGuess, truth);
    send('done', {
      result: {
        ...rest, d, clients,
        maxError: maxAbsError(sum, expected),
        quantStep: 1 / 2 ** FRAC_BITS,
        colluderSample: Array.from(colluderGuess.slice(0, 5)),
        truthSample: Array.from(truth.slice(0, 5)),
        guessError,
      },
    });
  } catch (err) {
    send('error', { message: err.message || String(err) });
  }
};

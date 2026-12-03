// fedavg.js — federated averaging where the server's summing step is pluggable (plain or encrypted).
// Each round: every client trains locally from the global model; its update Δk = wk − w is scaled
// by its share of the data (nk / N), so the SUM of the scaled updates is exactly the FedAvg step.
// The server only ever needs that sum, which is why additively homomorphic encryption fits FedAvg.
import { makeRng, partitionIID, partitionDirichlet, classCounts } from '../fedsim/fl-core.js';
import { zeros, trainLocal, evaluate } from './logreg.js';
import { FEATURES, CLASSES } from '../data/digits.js';

/** Split the training set over clients: 'iid' or a Dirichlet alpha (smaller = more uneven). */
export function makePartition(train, clients, split, seed) {
  const rng = makeRng(seed);
  const parts = split === 'iid'
    ? partitionIID(train.y.length, clients, rng)
    : partitionDirichlet(train.y, CLASSES, clients, Number(split), rng);
  return { parts, counts: classCounts(parts, train.y, CLASSES) };
}

/**
 * Run `rounds` rounds of FedAvg. `aggregator` comes from makeAggregator (crypto/aggregators.js).
 * onRound(record) is called after every round with accuracy, timings, bytes and the difference
 * between the protected sum and the exact plain sum (so precision can be checked, not assumed).
 */
export async function runFedAvg({ train, test, parts, aggregator, rounds = 10, epochs = 2, lr = 0.5, seed = 1, onRound = () => {} }) {
  const trainRng = makeRng(seed + 1);
  const N = parts.reduce((s, p) => s + p.length, 0);
  let global = zeros(FEATURES, CLASSES);
  const history = [];
  let firstView = null;
  for (let r = 1; r <= rounds; r++) {
    let t = performance.now();
    const updates = parts.map((idx) => {
      const w = trainLocal(global, train, idx, { features: FEATURES, classes: CLASSES, epochs, lr, rng: trainRng });
      const share = idx.length / N;
      return Float64Array.from(w, (v, q) => (v - global[q]) * share);
    });
    const trainMs = (performance.now() - t) / parts.length;

    const exact = new Float64Array(global.length);
    updates.forEach((u) => { for (let q = 0; q < u.length; q++) exact[q] += u[q]; });

    const res = await aggregator.aggregate(updates, r);
    let aggError = 0;
    for (let q = 0; q < exact.length; q++) aggError = Math.max(aggError, Math.abs(res.sum[q] - exact[q]));
    global = Float64Array.from(global, (v, q) => v + res.sum[q]);

    if (r === 1) firstView = { ...res.clientView, share: parts[0].length / N };
    const { accuracy, loss } = evaluate(global, test, FEATURES, CLASSES);
    const rec = {
      round: r, accuracy, loss, aggError, trainMs,
      encryptMs: res.timings.encryptMs / parts.length, addMs: res.timings.addMs, decryptMs: res.timings.decryptMs,
      bytesPerClient: res.bytesPerClient, ciphertextsPerClient: res.ciphertextsPerClient,
    };
    history.push(rec);
    await onRound(rec);
  }
  return { history, global, firstView };
}

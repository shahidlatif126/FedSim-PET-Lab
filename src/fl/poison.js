// poison.js — FedAvg with poisoning clients, where the server cannot see updates (they arrive under
// secure aggregation) and can only accept or reject each client by its zero-knowledge statement.
// The statement check uses the JavaScript mirror of the circuits (zk-update.js): the exact integer
// arithmetic a valid proof certifies. Generating a real proof per client per round would take minutes;
// the ZKP Studio measures that cost with the real prover.
import { makeRng } from '../fedsim/fl-core.js';
import { zeros, trainLocal, evaluate } from './logreg.js';
import { FEATURES, CLASSES } from '../data/digits.js';
import { encodeUpdate, mirrorCheck } from '../crypto/zk-update.js';

export const ATTACKS = {
  honest: { name: 'Honest', desc: 'Trains normally and sends its true update.' },
  boost: { name: 'Boosted reversal', desc: 'Sends its update reversed and multiplied by 10, to drag the model backwards (a model-replacement attack).' },
  concentrate: { name: 'Concentrated push', desc: 'Spends its whole length budget on a handful of weights: the bias and five pixel weights of digit 0, to make the model answer "0".' },
  flip: { name: 'Quiet reversal', desc: 'Sends its update reversed but at the normal size.' },
  labelflip: { name: 'Label flipping', desc: 'Trains on deliberately wrong labels (every digit labelled as the next one), producing a normal-looking update.' },
};

export const DEFENCES = {
  none: { name: 'No check', statements: [] },
  norm: { name: 'Length proof', statements: ['norm'] },
  maxabs: { name: 'Per-weight proof', statements: ['maxabs'] },
  both: { name: 'Both proofs', statements: ['norm', 'maxabs'] },
};

/** Indices of digit 0's bias and five central pixel weights (rows are class × 64 pixels; biases at the end). */
const TARGET = [CLASSES * FEATURES + 0, 27, 28, 35, 36, 20];

/** Build the update a client sends, given its honest local training. */
export function attackUpdate(kind, { global, train, idx, rng, epochs, lr, params }) {
  const opts = { features: FEATURES, classes: CLASSES, epochs, lr, rng };
  if (kind === 'labelflip') {
    const flipped = { x: train.x, y: train.y.map((y) => (y + 1) % CLASSES) };
    const w = trainLocal(global, flipped, idx, opts);
    return Float64Array.from(w, (v, q) => v - global[q]);
  }
  const w = trainLocal(global, train, idx, opts);
  const honest = Float64Array.from(w, (v, q) => v - global[q]);
  if (kind === 'honest') return honest;
  if (kind === 'boost') return honest.map((v) => -10 * v);
  if (kind === 'flip') return honest.map((v) => -v);
  if (kind === 'concentrate') {
    const a = (0.95 * params.B) / Math.sqrt(TARGET.length); // stays just inside the length bound
    const out = new Float64Array(honest.length);
    TARGET.forEach((i) => { out[i] = a; });
    return out;
  }
  throw new Error(`unknown attack "${kind}"`);
}

/** Does the server accept this update under the given defence? */
export function accepted(delta, defence, params) {
  const q = encodeUpdate(delta);
  const checks = DEFENCES[defence].statements.map((s) => ({ statement: s, ...mirrorCheck(s, q, params) }));
  return { ok: checks.every((c) => c.ok), checks };
}

/**
 * Run FedAvg for `rounds` rounds. Clients in `attackers` (1-based ids) use `attack`; the server
 * accepts only clients whose statements hold, then averages the accepted updates by data size.
 */
export async function runPoisoned({ train, test, parts, attackers, attack, defence, params, rounds = 10, epochs = 2, lr = 0.5, seed = 1, onRound = () => {} }) {
  const rng = makeRng(seed + 1);
  let global = zeros(FEATURES, CLASSES);
  const history = [];
  for (let r = 1; r <= rounds; r++) {
    const step = new Float64Array(global.length);
    let weight = 0;
    const rejected = [], acceptedIds = [];
    parts.forEach((idx, k) => {
      const id = k + 1;
      const kind = attackers.has(id) ? attack : 'honest';
      const delta = attackUpdate(kind, { global, train, idx, rng, epochs, lr, params });
      const verdict = accepted(delta, defence, params);
      if (!verdict.ok) { rejected.push(id); return; }
      acceptedIds.push(id);
      for (let q = 0; q < step.length; q++) step[q] += delta[q] * idx.length;
      weight += idx.length;
    });
    if (weight > 0) global = Float64Array.from(global, (v, q) => v + step[q] / weight);
    const { accuracy } = evaluate(global, test, FEATURES, CLASSES);
    // how often the model answers "0" on test digits that are not 0 (the concentrated attack's goal)
    const rec = {
      round: r, accuracy, rejected, accepted: acceptedIds,
      caught: rejected.filter((id) => attackers.has(id)).length,
      wronglyRejected: rejected.filter((id) => !attackers.has(id)).length,
      zeroRate: zeroRate(global, test),
    };
    history.push(rec);
    await onRound(rec);
  }
  return { history };
}

function zeroRate(w, test) {
  let hits = 0, n = 0;
  test.x.forEach((x, i) => {
    if (test.y[i] === 0) return;
    n++;
    let best = 0, bestV = -Infinity;
    for (let c = 0; c < CLASSES; c++) {
      let s = w[CLASSES * FEATURES + c];
      for (let j = 0; j < FEATURES; j++) s += w[c * FEATURES + j] * x[j];
      if (s > bestV) { bestV = s; best = c; }
    }
    if (best === 0) hits++;
  });
  return hits / n;
}

// updates.js — synthetic client model updates for the crypto spikes.
// Each client update is a vector of small real numbers, like the weight changes produced by
// one round of local training (the FedSim Studio engine can supply real ones later).
import { makeRng } from '../fedsim/fl-core.js';

/** Standard normal sample. */
function normal(rng) {
  let u = 0;
  while (u === 0) u = rng();
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * rng());
}

/** `clients` update vectors of length `d`, entries ~ N(0, sd²), reproducible from the seed. */
export function makeUpdates(clients, d, seed = 42, sd = 0.01) {
  const rng = makeRng(seed);
  return Array.from({ length: clients }, () => Float64Array.from({ length: d }, () => normal(rng) * sd));
}

/** Plain (unprotected) element-wise sum, used to check the protected results. */
export function plainSum(updates) {
  const out = new Float64Array(updates[0].length);
  updates.forEach((u) => { for (let j = 0; j < out.length; j++) out[j] += u[j]; });
  return out;
}

/** Largest absolute difference between two vectors. */
export function maxAbsError(a, b) {
  let m = 0;
  for (let j = 0; j < a.length; j++) m = Math.max(m, Math.abs(a[j] - b[j]));
  return m;
}

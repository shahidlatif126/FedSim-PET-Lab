// pipeline.js — one federated training run that combines privacy techniques (Lab 7's Pipeline Builder).
// Each round, for every client that has not dropped out:
//   1. train locally (attackers apply their attack instead of behaving honestly)
//   2. DP: honest clients clip their update to length S
//   3. ZK: the client proves "‖update‖ ≤ B" (with DP, B = S: the proof shows the client really clipped);
//      clients whose statement is false cannot prove it and are excluded
//   4. distributed DP: honest clients add their share of the Gaussian noise
//   5. aggregation: plain, CKKS (one key holder) or SecAgg / SecAgg+ (masks, real dropout recovery)
//   6. central DP: the server adds the noise to the sum; robust rules (plain only) replace the mean
// Cryptography is real (Microsoft SEAL, WebCrypto). Zero-knowledge checks use the circuits' exact
// arithmetic (zk-update.js); proof time and size are the costs measured in the ZKP Studio.
import { makeRng, shuffle } from '../fedsim/fl-core.js';
import { computeEpsilon, clipToNorm } from '../fedsim/privacy.js';
import { aggregate as robustAggregate } from '../fedsim/defenses.js';
import { zeros, evaluate } from './logreg.js';
import { FEATURES, CLASSES } from '../data/digits.js';
import { attackUpdate } from './poison.js';
import { encodeUpdate, mirrorCheck } from '../crypto/zk-update.js';
import { makeAggregator } from '../crypto/aggregators.js';
import { runSecAgg } from '../crypto/secagg.js';
import { coverage, stackWarnings } from '../threats.js';

export const DELTA = 1e-5;
/** Proof cost for the 650-weight length statement (63,133 gates → 2^16 rows), single thread. */
export const ZK_COST = { proofBytes: 14_900, proveMs: 6500, verifyMs: 1000 };

export const AGGREGATORS = {
  plain: { name: 'No protection', tech: [] },
  ckks: { name: 'CKKS encryption (one key holder)', tech: ['he'] },
  secagg: { name: 'SecAgg (everyone is a neighbour)', tech: ['secagg'] },
  secaggplus: { name: 'SecAgg+ (sparse neighbours)', tech: ['secagg'] },
};
export const DP_MODES = { none: 'No DP', central: 'Central DP (server adds noise)', distributed: 'Distributed DP (clients add noise)' };
export const ROBUST = { none: 'Mean (FedAvg)', median: 'Coordinate-wise median', trimmed: 'Trimmed mean', krum: 'Multi-Krum' };

/** The Threat Model Builder techniques a pipeline uses (TLS is always assumed). */
export function pipelineStack(cfg) {
  const s = ['tls', ...AGGREGATORS[cfg.aggregator].tech];
  if (cfg.dp === 'central') s.push('cdp');
  if (cfg.dp === 'distributed') s.push('ddp');
  if (cfg.zk) s.push('zknorm');
  if (cfg.robust !== 'none') s.push('robust');
  return s;
}

/** Problems with a configuration: hard errors stop the run, warnings are shown. */
export function checkConfig(cfg) {
  const errors = [], warnings = stackWarnings(pipelineStack(cfg)).filter((w) => w.type === 'note').map((w) => w.text);
  if (cfg.robust !== 'none' && cfg.aggregator !== 'plain') {
    errors.push(`${ROBUST[cfg.robust]} must see every update, but ${AGGREGATORS[cfg.aggregator].name} hides them. Use ZK norm proofs instead, or switch to no protection.`);
  }
  if (cfg.robust !== 'none' && cfg.dp !== 'none') errors.push('Robust rules here are not combined with DP: the DP guarantee assumes a plain average of clipped updates.');
  return { errors, warnings };
}

/**
 * Run the pipeline. cfg: { aggregator, dp, sigma, clip, zk, B, robust, attack, attackers (array of ids), dropout,
 *   rounds, epochs, lr, seed, clients }. libs: { seal } for CKKS.
 */
export async function runPipeline({ train, test, parts, cfg, libs = {}, onRound = () => {}, onProgress = () => {} }) {
  const { errors } = checkConfig(cfg);
  if (errors.length) throw new Error(errors[0]);
  const n = parts.length, d = FEATURES * CLASSES + CLASSES;
  const rng = makeRng(cfg.seed + 1), noiseRng = makeRng(cfg.seed + 7), dropRng = makeRng(cfg.seed + 13);
  const attackers = new Set(cfg.attackers || []);
  const dp = cfg.dp !== 'none';
  // With DP, the proof shows the client clipped: B = S, plus 2% for fixed-point rounding of a vector clipped to exactly S.
  const B = dp ? cfg.clip * 1.02 : cfg.B;
  const sizes = parts.map((p) => p.length);
  let global = zeros(FEATURES, CLASSES);
  let ckks = null;
  if (cfg.aggregator === 'ckks') ckks = await makeAggregator('ckks', libs, { clients: n, d });
  const gauss = (rr) => { let u = 0; while (u === 0) u = rr(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * rr()); };
  const history = [];

  for (let r = 1; r <= cfg.rounds; r++) {
    onProgress(`Round ${r} of ${cfg.rounds}…`);
    const dropped = new Set(shuffle(Array.from({ length: n }, (_, i) => i + 1), dropRng).slice(0, Math.round(cfg.dropout * n)));
    // 1–3: local training, clipping, proofs
    let t = performance.now();
    const candidates = []; // { id, delta }
    const rejected = [];
    parts.forEach((idx, k) => {
      const id = k + 1;
      const bad = attackers.has(id);
      let delta = attackUpdate(bad ? cfg.attack : 'honest', { global, train, idx, rng, epochs: cfg.epochs, lr: cfg.lr, params: { B: B, c: 1 } });
      if (dp && !bad) delta = Float64Array.from(clipToNorm(delta, cfg.clip).v);
      if (cfg.zk && !mirrorCheck('norm', encodeUpdate(delta), { B }).ok) { rejected.push(id); return; }
      candidates.push({ id, delta });
    });
    const localMs = (performance.now() - t) / n;
    // 4: distributed DP noise (shared among the clients that passed)
    if (cfg.dp === 'distributed') {
      const sd = (cfg.sigma * cfg.clip) / Math.sqrt(Math.max(1, candidates.length));
      candidates.forEach((c) => { if (!attackers.has(c.id)) c.delta = c.delta.map((v) => v + sd * gauss(noiseRng)); });
    }
    // weights: equal with DP (each client's influence bounded by S), by data size otherwise
    const weightOf = (id) => (dp ? 1 : sizes[id - 1]);
    // 5: aggregation
    let sum = new Float64Array(d), totalWeight = 0, contributors = [];
    let cryptoClientMs = 0, serverMs = 0, upBytes = 4 * d, aggError = 0;
    const sending = candidates.filter((c) => cfg.aggregator === 'secagg' || cfg.aggregator === 'secaggplus' || !dropped.has(c.id));
    if (cfg.robust !== 'none') {
      t = performance.now();
      const ups = sending.map((c) => c.delta);
      const res = robustAggregate(cfg.robust === 'krum' ? 'multikrum' : cfg.robust, ups, sending.map((c) => sizes[c.id - 1]), { f: Math.max(1, attackers.size), trim: 0.2 });
      contributors = sending.map((c) => c.id);
      sum = Float64Array.from(res.delta);
      totalWeight = 1;
      serverMs = performance.now() - t;
    } else if (cfg.aggregator === 'plain') {
      sending.forEach((c) => { const w = weightOf(c.id); for (let j = 0; j < d; j++) sum[j] += c.delta[j] * w; totalWeight += w; });
      contributors = sending.map((c) => c.id);
    } else if (cfg.aggregator === 'ckks') {
      const scaled = sending.map((c) => c.delta.map((v) => v * weightOf(c.id)));
      if (scaled.length) {
        const res = await ckks.aggregate(scaled, r);
        sum = res.sum;
        cryptoClientMs = res.timings.encryptMs / scaled.length;
        serverMs = res.timings.addMs + res.timings.decryptMs;
        upBytes = res.bytesPerClient;
        const exact = new Float64Array(d);
        scaled.forEach((u) => { for (let j = 0; j < d; j++) exact[j] += u[j]; });
        for (let j = 0; j < d; j++) aggError = Math.max(aggError, Math.abs(sum[j] - exact[j]));
      }
      contributors = sending.map((c) => c.id);
      totalWeight = contributors.reduce((s, id) => s + weightOf(id), 0);
    } else {
      // SecAgg / SecAgg+: everyone who passed the proof check shares keys; the round's dropouts then vanish.
      const ids = sending.map((c) => c.id);
      const dropIdx = ids.map((id, i) => (dropped.has(id) ? i + 1 : 0)).filter(Boolean);
      if (ids.length - dropIdx.length > 0) {
        const res = await runSecAgg({
          updates: sending.map((c) => c.delta.map((v) => v * weightOf(c.id))), variant: cfg.aggregator,
          theta: 0.5, droppedIds: dropIdx, seed: cfg.seed * 100 + r,
        });
        if (!res.ok) throw new Error(`Round ${r}: ${res.reason}`);
        sum = res.sum;
        aggError = res.maxError;
        cryptoClientMs = res.rounds.reduce((s, x) => s + x.clientMs, 0);
        serverMs = res.rounds[3].serverMs;
        upBytes = res.upPerClient;
        contributors = res.survivors.map((i) => ids[i - 1]);
      }
      totalWeight = contributors.reduce((s, id) => s + weightOf(id), 0);
    }
    // 6: central DP noise and the global step
    if (cfg.dp === 'central') sum = sum.map((v) => v + cfg.sigma * cfg.clip * gauss(noiseRng));
    if (totalWeight > 0) global = Float64Array.from(global, (v, j) => v + sum[j] / totalWeight);

    const { accuracy } = evaluate(global, test, FEATURES, CLASSES);
    const rec = {
      round: r, accuracy, aggError,
      epsilon: dp ? computeEpsilon(1, cfg.sigma, r, DELTA) : Infinity,
      contributors: contributors.length, dropped: [...dropped].filter((id) => !rejected.includes(id)).length,
      caught: rejected.filter((id) => attackers.has(id)).length,
      wronglyRejected: rejected.filter((id) => !attackers.has(id)).length,
      attackersIn: contributors.filter((id) => attackers.has(id)).length,
      clientMs: localMs + cryptoClientMs + (cfg.zk ? ZK_COST.proveMs : 0),
      measuredClientMs: localMs + cryptoClientMs,
      upBytes: upBytes + (cfg.zk ? ZK_COST.proofBytes : 0),
      serverMs: serverMs + (cfg.zk ? ZK_COST.verifyMs * candidates.length : 0),
    };
    history.push(rec);
    await onRound(rec);
  }
  if (ckks) ckks.free();
  const stack = pipelineStack(cfg);
  return { history, stack, coverage: coverage(stack) };
}

// challenge.js — Lab 7's capstone: design a PET stack for a hospital consortium, scored out of 100.
// The scenario is fixed; students choose the protections. A run is scored on what actually happened.

export const HOSPITAL = {
  title: 'Hospital consortium',
  story: 'Twenty hospitals train a shared digit-recognition model (standing in for a diagnostic model) through a cloud server that '
    + 'nobody fully trusts. In every round about two hospitals drop out. Two hospitals have been compromised and send boosted, '
    + 'reversed updates. The finished model will be published, so it needs a formal privacy guarantee. Each hospital has a modest '
    + 'network and computing budget.',
  fixed: { clients: 20, split: '0.5', dropout: 0.1, attack: 'boost', attackers: [3, 7], epochs: 2, lr: 0.5, seed: 1 },
  budget: { upBytes: 100_000, clientMs: 30_000 },
  epsilon: 10,
  accuracy: 0.8,
};

/** Score a finished run. Returns [{ id, text, points, max, ok, detail }] and the total. */
export function scoreRun(cfg, history, coverage) {
  const last = history[history.length - 1];
  const sum = (k) => history.reduce((s, h) => s + h[k], 0);
  const maxOf = (k) => Math.max(...history.map((h) => h[k]));
  const hiding = ['ckks', 'secagg', 'secaggplus'].includes(cfg.aggregator);
  const noSingleKey = cfg.aggregator === 'secagg' || cfg.aggregator === 'secaggplus';
  const attackersIn = sum('attackersIn');
  const items = [
    { id: 'curious', max: 15, ok: coverage.curious.level === 2,
      text: 'The server cannot read any hospital’s update',
      detail: hiding ? `${cfg.aggregator === 'ckks' ? 'CKKS' : 'Secure aggregation'} hides every update.` : 'Updates reach the server in the clear.' },
    { id: 'trust', max: 15, ok: noSingleKey,
      text: 'No single organisation can decrypt individual updates',
      detail: noSingleKey ? 'Masks are removed only for the sum; no party holds a master key.' : cfg.aggregator === 'ckks' ? 'The CKKS key holder could decrypt every update.' : 'The server sees everything.' },
    { id: 'dropouts', max: 10, ok: history.length === cfg.rounds,
      text: 'Every round completes although hospitals drop out',
      detail: `${sum('dropped')} dropouts over ${history.length} rounds were handled.` },
    { id: 'dp', max: 20, ok: cfg.dp === 'distributed' && last.epsilon <= HOSPITAL.epsilon,
      text: `The published model has client-level DP with ε ≤ ${HOSPITAL.epsilon} (δ = 10⁻⁵), without trusting the server to add the noise`,
      detail: !Number.isFinite(last.epsilon) ? 'No differential privacy: ε is unbounded.'
        : cfg.dp === 'central' ? `ε = ${last.epsilon.toFixed(1)}, but the server adds the noise: it sees the noise-free sum and must be trusted to add the noise at all.`
          : `ε = ${last.epsilon.toFixed(1)} after ${history.length} rounds; the hospitals add the noise themselves.` },
    { id: 'poison', max: 15, ok: attackersIn === 0 || cfg.robust !== 'none',
      text: 'The compromised hospitals’ boosted updates cannot steer the model',
      detail: attackersIn === 0 ? `All ${sum('caught')} boosted updates were rejected before aggregation.` : cfg.robust !== 'none' ? 'A robust rule limited their influence.' : `${attackersIn} boosted updates were averaged into the model.` },
    { id: 'honest', max: 5, ok: sum('wronglyRejected') === 0,
      text: 'No honest hospital is ever turned away',
      detail: `${sum('wronglyRejected')} honest updates rejected.` },
    { id: 'accuracy', max: 10, ok: last.accuracy >= HOSPITAL.accuracy,
      text: `Test accuracy of at least ${HOSPITAL.accuracy * 100}% after the final round`,
      detail: `${(last.accuracy * 100).toFixed(1)}%.` },
    { id: 'budget', max: 10, ok: maxOf('upBytes') <= HOSPITAL.budget.upBytes && maxOf('clientMs') <= HOSPITAL.budget.clientMs,
      text: `Each hospital sends at most 100 KB and computes at most 30 s per round`,
      detail: `Up to ${(maxOf('upBytes') / 1000).toFixed(1)} KB and ${(maxOf('clientMs') / 1000).toFixed(1)} s per hospital per round.` },
  ].map((it) => ({ ...it, points: it.ok ? it.max : 0 }));
  return { items, total: items.reduce((s, it) => s + it.points, 0) };
}

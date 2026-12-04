// tradeoffs.js — the Trade-off Explorer's model: every technique scored on the same axes, and
// per-client / server costs at any model size and client count. Cost constants are calibrated with
// measurements from the earlier labs (Chrome, 2-thread test machine); the source of each is noted.
import { MATRIX, TECHNIQUES as THREAT_TECH } from './threats.js';
import { projectCost } from './crypto/secagg.js';

export const UNITS = {
  paillierEncryptMs: 60, // Lab 2: 481 ms for 8 ciphertexts (2048-bit)
  paillierSlots: 85, paillierCtBytes: 512, // Lab 2 packing: 85 values per 512-byte ciphertext
  paillierAddMs: 0.0125, paillierDecryptMs: 19,
  ckksSlots: 4096, ckksCtBytes: 393_329, // Lab 3: N = 8192, chain 60+40+40+60
  ckksEncryptMs: 14, ckksAddMs: 0.2, ckksDecryptMs: 3,
  shareMsPerValue: 1.1e-5, // Lab 4 benchmark: 10,000 values × 10 shares in about 11 ms
  secagg: { ecdhMs: 0.12, aesMs: 0.05, prgMsPerValue: 5.7e-5, keygenMs: 0.3 }, // Lab 5 runs
  zkMsPerRow: 0.1, zkProofBytes: 14_900, zkVerifyMs: 1000, zkGatesPerValue: 97, // Lab 6: 63,133 gates for 650 values
};

export const TECHS = {
  plain: { name: 'No protection', threat: null },
  paillier: { name: 'Paillier HE', threat: 'he' },
  ckks: { name: 'CKKS HE', threat: 'he' },
  shamir: { name: 'Shamir sharing (5 servers)', threat: 'smpc' },
  secagg: { name: 'SecAgg', threat: 'secagg' },
  secaggplus: { name: 'SecAgg+', threat: 'secagg' },
  cdp: { name: 'Central DP', threat: 'cdp' },
  ddp: { name: 'Distributed DP', threat: 'ddp' },
  zknorm: { name: 'ZK norm proofs', threat: 'zknorm' },
};

export const AXES = [
  { id: 'updatePrivacy', name: 'Hides updates' },
  { id: 'modelPrivacy', name: 'Protects the model' },
  { id: 'trust', name: 'Little trust needed' },
  { id: 'robustness', name: 'Stops poisoning' },
  { id: 'compute', name: 'Cheap to compute' },
  { id: 'comm', name: 'Cheap to send' },
  { id: 'accuracy', name: 'Keeps accuracy' },
];

/** Per-client time (ms), upload (bytes) and server time (ms) for one round. */
export function costs(tech, { n, d, dropout = 0.1 }) {
  const U = UNITS, plainBytes = 4 * d;
  switch (tech) {
    case 'plain': case 'cdp': case 'ddp':
      return { clientMs: tech === 'ddp' ? d * 2e-5 : 0.01, upBytes: plainBytes, serverMs: n * d * 1e-6 };
    case 'paillier': {
      const cts = Math.ceil(d / U.paillierSlots);
      return { clientMs: cts * U.paillierEncryptMs, upBytes: cts * U.paillierCtBytes, serverMs: n * cts * U.paillierAddMs + cts * U.paillierDecryptMs };
    }
    case 'ckks': {
      const cts = Math.ceil(d / U.ckksSlots);
      return { clientMs: cts * U.ckksEncryptMs, upBytes: cts * U.ckksCtBytes, serverMs: n * cts * U.ckksAddMs + cts * U.ckksDecryptMs };
    }
    case 'shamir':
      return { clientMs: 5 * d * U.shareMsPerValue, upBytes: 5 * plainBytes, serverMs: d * 3 * U.shareMsPerValue };
    case 'secagg': case 'secaggplus': {
      const c = projectCost(U.secagg, { n, d, dropout, variant: tech });
      return { clientMs: c.clientMs, upBytes: c.upBytes, serverMs: c.serverMs };
    }
    case 'zknorm': {
      const rows = 2 ** Math.ceil(Math.log2(Math.max(1024, U.zkGatesPerValue * d)));
      return { clientMs: rows * U.zkMsPerRow, upBytes: plainBytes + U.zkProofBytes, serverMs: n * U.zkVerifyMs };
    }
    default: throw new Error(`unknown technique "${tech}"`);
  }
}

/** Scores from 0 (bad) to 5 (good) on every axis, at the given scale. */
export function scores(tech, scale) {
  const t = TECHS[tech];
  const m = t.threat ? MATRIX[t.threat] : null;
  const trustCost = t.threat ? THREAT_TECH.find((x) => x.id === t.threat).cost.trust : 0;
  const c = costs(tech, scale);
  const ratio = c.upBytes / (4 * scale.d);
  return {
    updatePrivacy: m ? m.curious.level * 2.5 : 0,
    modelPrivacy: m ? m.outside.level * 2.5 : 0,
    trust: tech === 'plain' ? 0 : 5 - (trustCost * 5) / 3,
    robustness: m ? m.poison.level * 2.5 : 0,
    compute: clamp(5 - Math.log10(1 + c.clientMs)),
    comm: clamp(5 - 1.25 * Math.log10(ratio)),
    accuracy: tech === 'cdp' || tech === 'ddp' ? dpAccuracyScore(scale.n) : 5,
  };
}

/** DP costs accuracy, less so with more clients (Lab 7 measurements at σ = 2: 10 clients −42 points, 20 −11, 50 −2). */
function dpAccuracyScore(n) {
  const loss = n <= 10 ? 42 : n <= 20 ? 42 - ((n - 10) / 10) * 31 : n <= 50 ? 11 - ((n - 20) / 30) * 9 : 2;
  return clamp(5 - loss / 8);
}

const clamp = (v) => Math.max(0, Math.min(5, v));

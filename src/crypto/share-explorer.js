// share-explorer.js — the engine behind the SMPC Share Explorer (Lab 4).
// Secrets are 8 × 8 digit images (pixel values 0–16), stored exactly as field elements, so a
// correct reconstruction gives back the very same picture and a wrong one gives noise.
//   additive: n shares that add up to the secret; all n are needed (n-of-n)
//   shamir:   points on a random polynomial of degree t − 1; any t rebuild it (t-of-n)
import { P, mod, mulmod, inv, randomField, shareVector, reconstruct, addShares, additiveShare } from './shamir.js';

/** Split a secret (array of field elements) into n shares. Party ids are 1..n. */
export function split(secret, { scheme, n, t }) {
  const s = Uint32Array.from(secret);
  return scheme === 'additive' ? additiveShare(s, n) : shareVector(s, n, t);
}

/** How many shares rebuild the secret. */
export const needed = ({ scheme, n, t }) => (scheme === 'additive' ? n : t);

/**
 * What a group of parties computes from the shares they hold (ids are 1-based).
 * Enough shares: the secret, exactly. Too few: the best they can do (additive: the sum of what they
 * hold; Shamir: the lowest-degree polynomial through their points), which is uniformly random.
 */
export function rebuild(shares, ids, cfg) {
  if (!ids.length) return null;
  const enough = ids.length >= needed(cfg);
  if (cfg.scheme === 'additive') return { enough, values: addShares(ids.map((i) => shares[i - 1])) };
  const use = enough ? ids.slice(0, cfg.t) : ids;
  return { enough, values: reconstruct(use, use.map((i) => shares[i - 1])) };
}

/**
 * Proof that too few shares reveal nothing: for any other secret `fake`, build the shares that
 * every party WOULD hold if the secret had been `fake`, agreeing exactly with the shares the
 * colluders actually hold. Returns all n "alternative" shares, or null if the colluders have enough.
 */
export function alternativeWorld(shares, ids, fake, cfg) {
  if (ids.length >= needed(cfg)) return null;
  const n = cfg.n, d = fake.length;
  if (cfg.scheme === 'additive') {
    // keep the colluders' shares; pick the others so that everything adds up to `fake`
    const others = Array.from({ length: n }, (_, i) => i + 1).filter((i) => !ids.includes(i));
    const out = shares.map((s) => Uint32Array.from(s));
    others.slice(1).forEach((i) => { out[i - 1] = randomField(d); });
    const last = others[0] - 1;
    for (let j = 0; j < d; j++) {
      let s = fake[j];
      for (let i = 1; i <= n; i++) if (i - 1 !== last) s = mod(s - out[i - 1][j]);
      out[last][j] = s;
    }
    return out;
  }
  // Shamir: the polynomial through (0, fake) and the colluders' points has degree ≤ ids.length ≤ t − 1,
  // so it is a perfectly valid sharing polynomial. Evaluate it at every party.
  const xs = [0, ...ids];
  return Array.from({ length: n }, (_, p) => {
    const x = p + 1;
    const lambda = lagrangeAt(xs, x);
    const out = new Uint32Array(d);
    for (let j = 0; j < d; j++) {
      let acc = mulmod(lambda[0], fake[j]);
      ids.forEach((id, a) => { acc = mod(acc + mulmod(lambda[a + 1], shares[id - 1][j])); });
      out[j] = acc;
    }
    return out;
  });
}

/** Lagrange coefficients for evaluating the polynomial through points at xs, at position x. */
function lagrangeAt(xs, x) {
  return xs.map((xi, a) => {
    let num = 1, den = 1;
    xs.forEach((xj, b) => {
      if (a === b) return;
      num = mulmod(num, mod(x - xj));
      den = mulmod(den, mod(xi - xj));
    });
    return mulmod(num, inv(den));
  });
}

/**
 * One secret-shared aggregation round.
 * clients: secrets (arrays of field elements); onlineClients / onlineParties: Sets of 1-based ids.
 * Clients that are offline send nothing. Online clients share to every party; online parties add
 * up what they received and send the sum to the server, which rebuilds the total if it can.
 */
export function aggregateRound(clients, cfg, onlineClients, onlineParties) {
  const { n } = cfg, d = clients[0].length;
  const shareBytes = d * 4;
  const traffic = clients.map(() => new Array(n).fill(0)); // traffic[c][p] = bytes client c → party p
  const partySums = Array.from({ length: n }, () => new Uint32Array(d));
  const included = [];
  clients.forEach((secret, c) => {
    if (!onlineClients.has(c + 1)) return;
    included.push(c + 1);
    const shares = split(secret, cfg);
    shares.forEach((s, p) => {
      traffic[c][p] = shareBytes;
      if (onlineParties.has(p + 1)) partySums[p] = addShares([partySums[p], s]);
    });
  });
  const alive = Array.from({ length: n }, (_, p) => p + 1).filter((p) => onlineParties.has(p));
  const toServer = Array.from({ length: n }, (_, p) => (onlineParties.has(p + 1) ? shareBytes : 0));
  const need = needed(cfg);
  const base = { included, alive, need, traffic, toServer, bytesPerClient: n * shareBytes, plainBytesPerClient: shareBytes };
  if (!included.length) return { ...base, ok: false, reason: 'No client sent an update.' };
  if (alive.length < need) {
    return {
      ...base, ok: false,
      reason: cfg.scheme === 'additive'
        ? `Additive sharing needs every one of the ${n} parties; ${n - alive.length} dropped out, so the sum is lost.`
        : `Only ${alive.length} part${alive.length === 1 ? 'y' : 'ies'} survived, fewer than the threshold t = ${need}: the sum cannot be rebuilt.`,
    };
  }
  const use = cfg.scheme === 'additive' ? alive : alive.slice(0, need);
  const sum = cfg.scheme === 'additive' ? addShares(use.map((p) => partySums[p - 1])) : reconstruct(use, use.map((p) => partySums[p - 1]));
  return { ...base, ok: true, used: use, sum };
}

/** A field element as a grey level: small values (real pixels 0–16) as ink, anything else as noise. */
export function pixelGrey(v, inkMax = 16) {
  if (v <= inkMax) return Math.round(255 - (v / inkMax) * 255);
  return (v >>> 18) & 255;
}

/** Field elements → 64 grey levels for display. */
export const toGreys = (values, inkMax = 16) => Array.from(values, (v) => pixelGrey(v, inkMax));

export { P };

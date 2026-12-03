// shamir.js — Shamir secret sharing over a prime field, used for secret-shared aggregation.
// Each client splits every weight of its update into n shares (one per party) using a random
// polynomial of degree t-1. Any t parties can rebuild a value; t-1 or fewer learn nothing.
// Because sharing is linear, parties can ADD the shares they hold, and any t of those sums
// rebuild the SUM of all clients' updates — even if some parties drop out.

import { previewFromValues } from '../eventlog.js';

/** Field prime 2^26 - 5. Products of two elements stay below 2^53, so plain JS numbers are exact. */
export const P = 67108859;

export const mod = (a) => ((a % P) + P) % P;
export const mulmod = (a, b) => (a * b) % P; // a, b < P < 2^26, so a*b < 2^52: exact

/** a^-1 mod P (extended Euclid). */
export function inv(a) {
  let [r0, r1, s0, s1] = [mod(a), P, 1, 0];
  if (r0 === 0) throw new Error('0 has no inverse');
  while (r1 !== 0) {
    const q = Math.floor(r0 / r1);
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0);
}

/** Uniform random field elements from a cryptographic source (crypto.getRandomValues). */
export function randomField(count) {
  const out = new Uint32Array(count);
  const buf = new Uint32Array(Math.min(count + 64, 16384));
  let i = 0;
  while (i < count) {
    crypto.getRandomValues(buf);
    for (let k = 0; k < buf.length && i < count; k++) {
      const v = buf[k] >>> 6; // 26 random bits
      if (v < P) out[i++] = v; // rejection sampling keeps it exactly uniform
    }
  }
  return out;
}

/** Fixed-point encoding of reals into the field (negatives wrap around). */
export const FRAC_BITS = 16;
export const encode = (x) => mod(Math.round(x * 2 ** FRAC_BITS));
export const decode = (v) => (v > (P - 1) / 2 ? v - P : v) / 2 ** FRAC_BITS;

/**
 * Split a vector of field elements into n share vectors with threshold t.
 * Party i (1..n) gets f(i) for each element, where f has random coefficients and f(0) = secret.
 */
export function shareVector(secret, n, t) {
  const d = secret.length;
  const coeffs = Array.from({ length: t - 1 }, () => randomField(d));
  const shares = Array.from({ length: n }, () => new Uint32Array(d));
  for (let j = 0; j < d; j++) {
    for (let i = 1; i <= n; i++) {
      let acc = 0; // Horner: f(i) = s + c1·i + c2·i² + …
      for (let k = t - 2; k >= 0; k--) acc = mulmod(acc + coeffs[k][j], i);
      shares[i - 1][j] = mod(acc + secret[j]);
    }
  }
  return shares;
}

/** Lagrange coefficients at x = 0 for the given party indices (1-based). */
export function lagrangeAtZero(xs) {
  return xs.map((xi, a) => {
    let num = 1, den = 1;
    xs.forEach((xj, b) => {
      if (a === b) return;
      num = mulmod(num, mod(-xj));
      den = mulmod(den, mod(xi - xj));
    });
    return mulmod(num, inv(den));
  });
}

/** Rebuild secret vector from shares held by parties `xs` (1-based ids); uses all given parties. */
export function reconstruct(xs, shareVectors) {
  const lambda = lagrangeAtZero(xs);
  const d = shareVectors[0].length;
  const out = new Uint32Array(d);
  for (let j = 0; j < d; j++) {
    let acc = 0;
    for (let a = 0; a < xs.length; a++) acc = mod(acc + mulmod(lambda[a], shareVectors[a][j]));
    out[j] = acc;
  }
  return out;
}

/** Add share vectors element-wise (what each party does with the shares it received). */
export function addShares(vectors) {
  const out = new Uint32Array(vectors[0].length);
  vectors.forEach((v) => { for (let j = 0; j < out.length; j++) out[j] = (out[j] + v[j]) % P; });
  return out;
}

/** A share as an image: its top 8 bits (uniformly random for a single share). */
function sharePreview(s) {
  return Array.from(s.slice(0, 64), (v) => (v >>> 18) & 255);
}

/** Additive 3-server sharing: x = r1 + r2 + r3 (mod P). Any single server sees only uniform noise. */
export function additiveShare(secret, servers = 3) {
  const d = secret.length;
  const shares = Array.from({ length: servers - 1 }, () => randomField(d));
  const last = new Uint32Array(d);
  for (let j = 0; j < d; j++) {
    let s = secret[j];
    shares.forEach((r) => { s = mod(s - r[j]); });
    last[j] = s;
  }
  return [...shares, last];
}

/**
 * Full secret-shared aggregation with dropouts.
 * clients share their updates to n parties (threshold t); `dropouts` parties vanish after
 * receiving shares; the remaining parties send their share sums; any t of them rebuild the sum.
 */
export async function shamirAggregate(updates, { n = 10, t = 6, dropouts = 2, onEvent = () => {}, onProgress = () => {} } = {}) {
  const clients = updates.length, d = updates[0].length;
  if (t < 2 || t > n) throw new Error('Threshold t must be between 2 and n.');
  if (n - dropouts < t) throw new Error(`Only ${n - dropouts} parties remain, fewer than the threshold t = ${t}: the sum cannot be recovered.`);
  const bytesPerShare = d * 4; // 26-bit field elements sent as 32-bit words
  const timings = {};

  // 1. Every client encodes and shares its update.
  let t0 = performance.now();
  const received = Array.from({ length: n }, () => []); // received[p] = share vectors party p got
  let firstClientShares = null;
  for (let c = 0; c < clients; c++) {
    onProgress(`Client ${c + 1}/${clients}: splitting ${d} values into ${n} shares…`);
    const shares = shareVector(Uint32Array.from(updates[c], encode), n, t);
    if (c === 0) firstClientShares = shares;
    shares.forEach((s, p) => {
      received[p].push(s);
      onEvent({ from: `client-${c + 1}`, to: `party-${p + 1}`, kind: 'share', technique: 'shamir', label: `share ${p + 1} of Δ${c + 1}`, bytes: bytesPerShare, readableBy: [], secretGroup: `Δ${c + 1}`, threshold: t, preview: sharePreview(s), step: 1 });
    });
    await new Promise((r) => setTimeout(r, 0));
  }
  timings.shareMs = performance.now() - t0;

  // 2. Some parties drop out; the rest add up their shares and send the sum.
  const dropped = new Set();
  const order = Array.from({ length: n }, (_, i) => i).sort(() => Math.random() - 0.5);
  order.slice(0, dropouts).forEach((p) => dropped.add(p));
  t0 = performance.now();
  const alive = [], sums = [];
  for (let p = 0; p < n; p++) {
    if (dropped.has(p)) continue;
    alive.push(p + 1);
    sums.push(addShares(received[p]));
    onEvent({ from: `party-${p + 1}`, to: 'server', kind: 'share', technique: 'shamir', label: `sum of shares held by party ${p + 1}`, bytes: bytesPerShare, readableBy: [], secretGroup: 'ΣΔ', threshold: t, preview: sharePreview(sums[sums.length - 1]), step: 2 });
  }
  timings.addMs = performance.now() - t0;

  // 3. Server rebuilds the sum from the first t surviving parties.
  onProgress(`Server: rebuilding the sum from ${t} of the ${alive.length} surviving parties…`);
  t0 = performance.now();
  const rebuilt = reconstruct(alive.slice(0, t), sums.slice(0, t));
  timings.reconstructMs = performance.now() - t0;
  const sum = Float64Array.from(rebuilt, decode);
  onEvent({ from: 'server', to: 'server', kind: 'result', technique: 'shamir', label: 'ΣΔ rebuilt', bytes: 0, readableBy: ['server'], preview: previewFromValues(sum.map((v) => v / clients)), step: 3 });

  // 4. Collusion check: t-1 parties pool their shares of client 1's update and try to rebuild it.
  const colluders = Array.from({ length: t - 1 }, (_, i) => i + 1);
  const guessField = reconstruct(colluders, colluders.map((x) => firstClientShares[x - 1]));
  const guess = Float64Array.from(guessField, decode);

  return {
    sum, timings, alive, dropped: [...dropped].map((p) => p + 1).sort((a, b) => a - b), n, t,
    bytesPerClient: n * bytesPerShare, plainBytesPerClient: d * 4, colluderGuess: guess,
  };
}

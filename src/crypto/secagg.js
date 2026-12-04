// secagg.js — secure aggregation with dropout recovery, after Bonawitz et al. (CCS 2017, "SecAgg")
// and Bell et al. (CCS 2020, "SecAgg+"), in the honest-but-curious setting.
//
// Every client u hides its update x_u behind masks:
//     y_u = x_u + PRG(b_u) + Σ_{v in N(u), v > u} PRG(s_uv) − Σ_{v in N(u), v < u} PRG(s_uv)   (mod 2^32)
// The pairwise masks PRG(s_uv) cancel in the sum. s_uv comes from Diffie–Hellman key agreement
// (ECDH P-256), so u and v get the same value without sending it. Each client also Shamir-shares
// its self-mask seed b_u and its mask private key s_u among its neighbours, encrypted for each
// neighbour (AES-GCM), so the server can recover from dropouts:
//   - for a client that dropped after sharing: rebuild its private key and remove its dangling pairwise masks;
//   - for a client that survived: rebuild its self-mask seed and remove PRG(b_u).
// Honest clients never reveal both secrets of the same client, so no single update is ever unmasked.
// SecAgg: every client is everyone's neighbour. SecAgg+: a sparse Harary graph of k neighbours.
import { makeRng, shuffle } from '../fedsim/fl-core.js';
import { shareVector, reconstruct, P } from './shamir.js';

const subtle = globalThis.crypto.subtle;
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
const SCALE = 2 ** 16; // fixed point: values are sent as round(x · 2^16) modulo 2^32
const CHUNK = 3; // secrets are shared 3 bytes at a time, so each piece fits the 26-bit Shamir field

/** SecAgg+ default: about 2·log2(n) neighbours (even, at most n − 1). */
export function defaultNeighbours(n) {
  const k = 2 * Math.ceil(Math.log2(Math.max(2, n)));
  return Math.min(n - 1 - ((n - 1) % 2), k);
}

/**
 * Harary graph H(k, n) on a random relabelling: arrange clients on a ring in random order and connect
 * each to its k/2 nearest on either side. Every client gets exactly k neighbours (k even, k < n).
 * Returns neighbour lists (1-based ids, sorted). k = n − 1 gives the complete graph (plain SecAgg).
 */
export function neighbourGraph(n, k, rng) {
  if (k >= n - 1) return Array.from({ length: n }, (_, i) => Array.from({ length: n }, (_, j) => j + 1).filter((j) => j !== i + 1));
  if (k % 2) throw new Error('SecAgg+ needs an even number of neighbours');
  const ring = shuffle(Array.from({ length: n }, (_, i) => i + 1), rng);
  const sets = Array.from({ length: n }, () => new Set());
  ring.forEach((u, pos) => {
    for (let s = 1; s <= k / 2; s++) {
      const v = ring[(pos + s) % n];
      sets[u - 1].add(v);
      sets[v - 1].add(u);
    }
  });
  return sets.map((s) => [...s].sort((a, b) => a - b));
}

export const thresholdFor = (k, theta) => Math.max(2, Math.min(k, Math.ceil(theta * k)));

// ---------- small helpers ----------
const now = () => performance.now();
const b64urlToBytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));
const bytesToB64url = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const toChunks = (bytes) => {
  const out = new Uint32Array(Math.ceil(bytes.length / CHUNK));
  for (let i = 0; i < bytes.length; i++) out[Math.floor(i / CHUNK)] |= bytes[i] << (8 * (i % CHUNK));
  return out;
};
const fromChunks = (chunks, len) => Uint8Array.from({ length: len }, (_, i) => (chunks[Math.floor(i / CHUNK)] >>> (8 * (i % CHUNK))) & 255);

/** Expand a 16-byte seed into d pseudorandom 32-bit words (AES-128 in counter mode). */
async function prg(seed, d, stats) {
  const t = now();
  const key = await subtle.importKey('raw', seed.slice(0, 16), { name: 'AES-CTR' }, false, ['encrypt']);
  const out = new Uint32Array(await subtle.encrypt({ name: 'AES-CTR', counter: new Uint8Array(16), length: 64 }, key, new Uint8Array(4 * d)));
  if (stats) { stats.prg += 1; stats.prgMs += now() - t; }
  return out;
}

async function deriveShared(privateKey, publicKey, stats) {
  const t = now();
  const bits = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256));
  if (stats) { stats.ecdh += 1; stats.ecdhMs += now() - t; }
  return bits;
}

const importPublic = (raw) => subtle.importKey('raw', raw, ECDH, false, []);

async function aesGcm(mode, keyBytes, data, iv, stats) {
  const t = now();
  const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, [mode]);
  const out = new Uint8Array(await subtle[mode]({ name: 'AES-GCM', iv }, key, data));
  if (stats) { stats.aes += 1; stats.aesMs += now() - t; }
  return out;
}

/** Fixed-point encoding into 32-bit words, and back (two's complement). */
export const encodeFixed = (x) => Uint32Array.from(x, (v) => Math.round(v * SCALE) >>> 0);
export const decodeFixed = (w) => Float64Array.from(w, (v) => (v | 0) / SCALE);

/**
 * Run one round of secure aggregation.
 * opts: { updates: Float64Array[] (one per client), variant: 'secagg' | 'secaggplus', k (SecAgg+ neighbours),
 *         theta (threshold as a fraction of neighbours), dropout (fraction that drops after sharing keys), seed, onProgress,
 *         droppedIds (optional: exactly which clients, 1-based, drop after sharing keys; overrides dropout) }
 */
export async function runSecAgg({ updates, variant = 'secagg', k, theta = 0.5, dropout = 0.1, seed = 1, onProgress = () => {}, droppedIds = null }) {
  const n = updates.length, d = updates[0].length;
  const rng = makeRng(seed);
  const K = variant === 'secagg' ? n - 1 : (k ?? defaultNeighbours(n));
  const graph = neighbourGraph(n, K, rng);
  const randomDrop = shuffle(Array.from({ length: n }, (_, i) => i + 1), rng).slice(0, Math.round(dropout * n));
  const dropped = new Set(droppedIds ?? randomDrop);
  const survivors = Array.from({ length: n }, (_, i) => i + 1).filter((u) => !dropped.has(u));
  const stats = { ecdh: 0, ecdhMs: 0, aes: 0, aesMs: 0, prg: 0, prgMs: 0 };
  const rounds = [0, 1, 2, 3].map(() => ({ clientMs: 0, serverMs: 0, up: 0, down: 0, messages: 0, active: 0 }));
  const up = new Array(n + 1).fill(0), down = new Array(n + 1).fill(0);
  const tick = () => new Promise((r) => setTimeout(r, 0));

  // ---- Round 0: advertise keys. Each client makes two ECDH key pairs: c (to encrypt shares) and s (for masks).
  onProgress('Round 0: clients generate and publish their keys…');
  const C = [null];
  let t = now();
  for (let u = 1; u <= n; u++) {
    const c = await subtle.generateKey(ECDH, true, ['deriveBits']);
    const s = await subtle.generateKey(ECDH, true, ['deriveBits']);
    const cPub = new Uint8Array(await subtle.exportKey('raw', c.publicKey));
    const sPub = new Uint8Array(await subtle.exportKey('raw', s.publicKey));
    C.push({ c, s, cPub, sPub });
    up[u] += cPub.length + sPub.length;
  }
  rounds[0].clientMs = (now() - t) / n;
  rounds[0].active = n;
  rounds[0].messages = n + n; // n uploads, n broadcasts (each listing the neighbours' keys)
  for (let u = 1; u <= n; u++) down[u] += graph[u - 1].length * 130;
  // everyone imports the public keys it needs
  for (let u = 1; u <= n; u++) {
    C[u].cPubKey = await importPublic(C[u].cPub);
    C[u].sPubKey = await importPublic(C[u].sPub);
  }

  // ---- Round 1: share keys. Each client shares b_u and its s private key among its neighbours, encrypted for each.
  onProgress('Round 1: clients secret-share their mask seeds, encrypted for each neighbour…');
  const inbox = Array.from({ length: n + 1 }, () => []); // inbox[v] = encrypted share messages for v (relayed by the server)
  t = now();
  for (let u = 1; u <= n; u++) {
    const nb = graph[u - 1];
    const tu = thresholdFor(nb.length, theta);
    const b = crypto.getRandomValues(new Uint8Array(16));
    const jwk = await subtle.exportKey('jwk', C[u].s.privateKey);
    const sk = b64urlToBytes(jwk.d);
    Object.assign(C[u], { b, jwk, t: tu });
    const bShares = shareVector(toChunks(b), nb.length, tu);
    const sShares = shareVector(toChunks(sk), nb.length, tu);
    for (let i = 0; i < nb.length; i++) {
      const v = nb[i];
      const key = await deriveShared(C[u].c.privateKey, C[v].cPubKey, stats);
      const payload = new Uint32Array([u, v, i + 1, ...bShares[i], ...sShares[i]]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await aesGcm('encrypt', key, new Uint8Array(payload.buffer), iv, stats);
      inbox[v].push({ from: u, iv, ct });
      up[u] += ct.length + 12;
      down[v] += ct.length + 12;
      rounds[1].messages += 2;
    }
    if (u % 10 === 0) { onProgress(`Round 1: ${u} of ${n} clients have shared their seeds…`); await tick(); }
  }
  rounds[1].clientMs = (now() - t) / n;
  rounds[1].active = n;

  // ---- Round 2: masked input. Dropped clients vanish here, after sharing but before sending.
  onProgress('Round 2: surviving clients send masked updates…');
  const Y = new Map();
  t = now();
  for (const u of survivors) {
    const y = encodeFixed(updates[u - 1]);
    const self = await prg(C[u].b, d, stats);
    for (let j = 0; j < d; j++) y[j] = (y[j] + self[j]) >>> 0;
    for (const v of graph[u - 1]) {
      const m = await prg(await deriveShared(C[u].s.privateKey, C[v].sPubKey, stats), d, stats);
      if (v > u) for (let j = 0; j < d; j++) y[j] = (y[j] + m[j]) >>> 0;
      else for (let j = 0; j < d; j++) y[j] = (y[j] - m[j]) >>> 0;
    }
    Y.set(u, y);
    up[u] += 4 * d;
    rounds[2].messages += 1;
    if (Y.size % 10 === 0) { onProgress(`Round 2: ${Y.size} of ${survivors.length} masked updates sent…`); await tick(); }
  }
  rounds[2].clientMs = survivors.length ? (now() - t) / survivors.length : 0;
  rounds[2].active = survivors.length;

  // ---- Round 3: unmasking. The server announces who survived; each survivor decrypts the shares it holds
  // and returns: for a surviving neighbour, its share of b; for a dropped neighbour, its share of s.
  onProgress('Round 3: survivors help the server remove the masks…');
  const bHeld = new Map(), sHeld = new Map(); // owner → [{x, share}]
  const safety = { bFor: new Set(), sFor: new Set() };
  t = now();
  for (const v of survivors) {
    down[v] += 4 * survivors.length; // the list of survivors
    for (const msg of inbox[v]) {
      const u = msg.from;
      const key = await deriveShared(C[v].c.privateKey, C[u].cPubKey, stats);
      const pt = new Uint32Array((await aesGcm('decrypt', key, msg.ct, msg.iv, stats)).buffer);
      const x = pt[2], nb = 6, ns = pt.length - 3 - nb;
      if (dropped.has(u)) {
        if (!sHeld.has(u)) sHeld.set(u, []);
        sHeld.get(u).push({ x, share: pt.slice(3 + nb, 3 + nb + ns) });
        safety.sFor.add(u);
        up[v] += 4 * (ns + 2);
      } else {
        if (!bHeld.has(u)) bHeld.set(u, []);
        bHeld.get(u).push({ x, share: pt.slice(3, 3 + nb) });
        safety.bFor.add(u);
        up[v] += 4 * (nb + 2);
      }
      rounds[3].messages += 1;
    }
  }
  rounds[3].clientMs = survivors.length ? (now() - t) / survivors.length : 0;
  rounds[3].active = survivors.length;

  // Server: rebuild what it needs, or fail.
  const result = {
    variant, n, d, k: K, theta, graph, dropped: [...dropped].sort((a, b) => a - b), survivors, rounds, stats,
    upPerClient: avg(up.slice(1)), downPerClient: avg(down.slice(1)),
    safety: { bFor: safety.bFor.size, sFor: safety.sFor.size, both: [...safety.bFor].filter((u) => safety.sFor.has(u)).length },
    preview: { truth: Array.from(updates[0].slice(0, 64)), masked: Y.has(1) ? Array.from(Y.get(1).slice(0, 64)) : null, clientDropped: dropped.has(1) },
  };
  if (!survivors.length) return { ...result, ok: false, reason: 'Every client dropped out.' };
  for (const u of survivors) {
    const have = (bHeld.get(u) || []).length;
    if (have < C[u].t) return { ...result, ok: false, reason: `Client ${u} survived, but only ${have} of its neighbours are left to return shares of its self-mask, below its threshold of ${C[u].t}. The round must be aborted.` };
  }
  for (const v of dropped) {
    const have = (sHeld.get(v) || []).length;
    if (have < C[v].t) return { ...result, ok: false, reason: `Client ${v} dropped out, and only ${have} of its neighbours survived to return shares of its mask key, below its threshold of ${C[v].t}. Its masks cannot be removed, so the round must be aborted.` };
  }

  onProgress('Server: rebuilding seeds and removing masks…');
  t = now();
  const sum = new Uint32Array(d);
  for (const y of Y.values()) for (let j = 0; j < d; j++) sum[j] = (sum[j] + y[j]) >>> 0;
  for (const u of survivors) { // remove self-masks
    const pieces = bHeld.get(u).slice(0, C[u].t);
    const b = fromChunks(reconstruct(pieces.map((p) => p.x), pieces.map((p) => p.share)), 16);
    const m = await prg(b, d, stats);
    for (let j = 0; j < d; j++) sum[j] = (sum[j] - m[j]) >>> 0;
  }
  for (const v of dropped) { // remove the dangling pairwise masks of each dropped client
    const pieces = sHeld.get(v).slice(0, C[v].t);
    const sk = fromChunks(reconstruct(pieces.map((p) => p.x), pieces.map((p) => p.share)), 32);
    const priv = await subtle.importKey('jwk', { ...C[v].jwk, d: bytesToB64url(sk) }, ECDH, false, ['deriveBits']);
    for (const u of graph[v - 1]) {
      if (dropped.has(u)) continue;
      const m = await prg(await deriveShared(priv, C[u].sPubKey, stats), d, stats);
      // u added +m if v > u, −m if v < u; undo it
      if (v > u) for (let j = 0; j < d; j++) sum[j] = (sum[j] - m[j]) >>> 0;
      else for (let j = 0; j < d; j++) sum[j] = (sum[j] + m[j]) >>> 0;
    }
  }
  rounds[3].serverMs = now() - t;
  const total = decodeFixed(sum);
  const exact = new Float64Array(d);
  survivors.forEach((u) => { for (let j = 0; j < d; j++) exact[j] += updates[u - 1][j]; });
  let maxError = 0;
  for (let j = 0; j < d; j++) maxError = Math.max(maxError, Math.abs(total[j] - exact[j]));
  return { ...result, ok: true, sum: total, maxError };
}

const avg = (a) => a.reduce((s, v) => s + v, 0) / a.length;

/** Measured unit costs from a run, for the scaling model. */
export function unitCosts(res) {
  const s = res.stats;
  return {
    ecdhMs: s.ecdh ? s.ecdhMs / s.ecdh : 0.2,
    aesMs: s.aes ? s.aesMs / s.aes : 0.05,
    prgMsPerValue: s.prg ? s.prgMs / s.prg / res.d : 1e-5,
    keygenMs: res.rounds[0].clientMs,
  };
}

/**
 * Cost model, calibrated with unitCosts: per-client time and bytes, and server time, for one round.
 * Counts follow the protocol above: per client 2 key pairs, k key agreements and encryptions to share,
 * (k + 1) mask expansions, k key agreements and decryptions to unmask; the server expands one
 * self-mask per survivor and, for each dropped client, re-derives and expands one mask per surviving neighbour.
 */
export function projectCost(units, { n, d, dropout, variant, k }) {
  const K = variant === 'secagg' ? n - 1 : Math.min(n - 1, k ?? defaultNeighbours(n));
  const alive = 1 - dropout;
  const shareMsg = 4 * (3 + 6 + 11) + 16 + 12; // ids + shares of b (6) and s (11), GCM tag, IV
  const clientMs = units.keygenMs // two key pairs
    + K * (units.ecdhMs + units.aesMs) // round 1: agree a key with each neighbour and encrypt its shares
    + K * units.ecdhMs + (K + 1) * d * units.prgMsPerValue // round 2: pairwise keys, then expand k + 1 masks
    + K * (units.ecdhMs + units.aesMs); // round 3: decrypt the shares it holds
  const upBytes = 130 + K * shareMsg + 4 * d + K * 4 * 10;
  const downBytes = K * 130 + K * shareMsg + 4 * n * alive;
  const dropped = dropout * n;
  const serverMs = alive * n * d * units.prgMsPerValue + dropped * alive * K * (units.ecdhMs + d * units.prgMsPerValue);
  return { k: K, clientMs, upBytes, downBytes, serverMs };
}

export { P };

// zk-update.js — zero-knowledge statements about a whole model update (Lab 6).
// Two Noir circuits take the client's 650 weight changes as PRIVATE input and output a Pedersen
// commitment to them:
//   update_norm:   ‖Δ‖₂ ≤ B          (public input bound_sq)
//   update_maxabs: max |Δᵢ| ≤ c      (public input c_q)
// This module encodes updates exactly as the circuits expect and mirrors their arithmetic in
// JavaScript, so large simulations can apply the same check quickly. A self-test confirms that the
// mirror and the real circuits always agree.

export const SCALE_BITS = 12;
export const SCALE = 2 ** SCALE_BITS; // values are sent as q = round(Δ · 2^12) + 32768
export const OFFSET = 32768;
export const LENGTH = 650;

export const STATEMENTS = {
  norm: {
    circuit: 'update_norm', name: 'Length bound: ‖Δ‖₂ ≤ B', short: 'Length ≤ B',
    say: (p) => `The length (L2 norm) of my whole update is at most ${p.B}.`,
    gates: 63133,
  },
  maxabs: {
    circuit: 'update_maxabs', name: 'Per-weight bound: max |Δᵢ| ≤ c', short: 'Every weight ≤ c',
    say: (p) => `No single weight in my update changed by more than ${p.c}.`,
    gates: 30386,
  },
};

/** Encode an update for the circuits. Values beyond ±8 are clipped to the 16-bit range (a cheater can't send more). */
export function encodeUpdate(delta) {
  if (delta.length !== LENGTH) throw new Error(`the circuits take exactly ${LENGTH} values`);
  return Array.from(delta, (x) => Math.max(0, Math.min(65535, Math.round(x * SCALE) + OFFSET)));
}

export const boundSq = (B) => BigInt(Math.floor((B * SCALE) ** 2));
export const cQ = (c) => Math.floor(c * SCALE);

/** The circuits' inputs for a statement. */
export function circuitInputs(statement, q, params) {
  return statement === 'norm'
    ? { q: q.map(String), bound_sq: boundSq(params.B).toString() }
    : { q: q.map(String), c_q: String(cQ(params.c)) };
}

/** JavaScript mirror of each circuit's checks, on the encoded values. Returns { ok, value, limit }. */
export function mirrorCheck(statement, q, params) {
  if (statement === 'norm') {
    let s = 0n;
    for (const v of q) { const d = BigInt(v - OFFSET); s += d * d; }
    const limit = boundSq(params.B);
    return { ok: s <= limit, value: Math.sqrt(Number(s)) / SCALE, limit: params.B, failure: 'update norm above the bound' };
  }
  const lim = cQ(params.c);
  let worst = 0;
  for (const v of q) worst = Math.max(worst, Math.abs(v - OFFSET));
  const ok = q.every((v) => v + lim >= OFFSET && v <= OFFSET + lim);
  return { ok, value: worst / SCALE, limit: params.c, failure: 'a weight changed by more than c' };
}

/** Run the real circuit (witness generation). Throws with the circuit's assertion message if the statement is false. */
export async function executeStatement(noir, statement, q, params) {
  const { witness, returnValue } = await noir.execute(circuitInputs(statement, q, params));
  return { witness, commitment: returnValue };
}

// zk-norm.js — the client-side norm-bound proof (Noir circuit circuits/norm_bound).
// A client proves "the squared L2 norm of my update is at most bound²" and publishes a hash
// commitment to the exact update it proved this about. The server learns nothing else.

export const VECTOR_LENGTH = 64; // values per proof (fixed by the circuit)
export const OFFSET = 32768;     // values are sent as 16-bit unsigned integers q = x' + 32768
export const SCALE_BITS = 16;    // x' = round(x · 2^16)

/** Quantise a real vector for the circuit. Throws if a value does not fit in 16 bits. */
export function quantizeForCircuit(values) {
  if (values.length !== VECTOR_LENGTH) throw new Error(`the circuit takes exactly ${VECTOR_LENGTH} values`);
  return Array.from(values, (x) => {
    const q = Math.round(x * 2 ** SCALE_BITS) + OFFSET;
    if (q < 0 || q >= 65536) throw new Error(`value ${x} does not fit the 16-bit encoding`);
    return q;
  });
}

/** The public bound the circuit checks: floor((B · 2^16)²), as an integer string. */
export function boundSquared(bound) {
  return BigInt(Math.floor((bound * 2 ** SCALE_BITS) ** 2)).toString();
}

/** Squared norm as the circuit computes it (in integer units), for display and checks. */
export function circuitSquaredNorm(q) {
  return q.reduce((s, v) => s + (v - OFFSET) ** 2, 0);
}

/**
 * Client side: execute the circuit (builds the witness and the commitment). Throws
 * "Cannot satisfy constraint" if the update breaks the bound: a cheater cannot even start a proof.
 */
export async function executeNorm(noir, values, bound) {
  const q = quantizeForCircuit(values);
  const { witness, returnValue } = await noir.execute({ q: q.map(String), bound_sq: boundSquared(bound) });
  return { witness, commitment: returnValue, q };
}

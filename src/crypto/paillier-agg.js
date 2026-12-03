// paillier-agg.js — encrypted aggregation with Paillier (additively homomorphic encryption).
import { previewFromBigInt, previewFromValues } from '../eventlog.js';

// Updates are turned into integers (fixed point), several are PACKED into one big plaintext,
// encrypted, added as ciphertexts by the server, and only the key holder decrypts the sum.

/**
 * Packing layout. Each value becomes q = round(x · 2^frac) + 2^(valueBits-1), a non-negative
 * integer below 2^valueBits. A slot is `slotBits` wide: value bits plus headroom so that the
 * sum over `clients` updates can never overflow into the next slot.
 */
export function packingLayout(keyBits, clients, valueBits = 20, frac = 16) {
  const headroom = Math.ceil(Math.log2(clients + 1));
  const slotBits = valueBits + headroom;
  const slots = Math.floor((keyBits - 2) / slotBits); // stay safely below the modulus n
  return { valueBits, frac, slotBits, slots, offset: 2 ** (valueBits - 1) };
}

/** Real number -> non-negative integer (throws if it does not fit). */
export function quantize(x, layout) {
  const q = Math.round(x * 2 ** layout.frac) + layout.offset;
  if (q < 0 || q >= 2 ** layout.valueBits) throw new Error(`value ${x} is out of range for ${layout.valueBits}-bit packing`);
  return q;
}

/** Pack a vector into BigInt plaintexts, `slots` values each. */
export function pack(vector, layout) {
  const out = [];
  const W = BigInt(layout.slotBits);
  for (let start = 0; start < vector.length; start += layout.slots) {
    let p = 0n;
    const end = Math.min(start + layout.slots, vector.length);
    for (let j = end - 1; j >= start; j--) p = (p << W) | BigInt(quantize(vector[j], layout));
    out.push(p);
  }
  return out;
}

/** Unpack the SUM of `clients` packed vectors back to real numbers. */
export function unpackSum(plaintexts, length, clients, layout) {
  const W = BigInt(layout.slotBits), mask = (1n << W) - 1n;
  const out = new Float64Array(length);
  let j = 0;
  for (const p0 of plaintexts) {
    let p = p0;
    for (let s = 0; s < layout.slots && j < length; s++, j++) {
      const slot = Number(p & mask);
      out[j] = (slot - clients * layout.offset) / 2 ** layout.frac;
      p >>= W;
    }
  }
  return out;
}

/** Bytes needed to send one Paillier ciphertext (an integer modulo n²). */
export function ciphertextBytes(publicKey) {
  return Math.ceil((2 * publicKey.bitLength) / 8);
}

/**
 * Full encrypted aggregation. `paillier` is the paillier-bigint module.
 * onEvent(e) receives event-log records; onProgress(text) receives status lines.
 * Returns the decrypted sum and the measured timings and sizes.
 */
export async function paillierAggregate(paillier, updates, { keyBits = 2048, onEvent = () => {}, onProgress = () => {} } = {}) {
  const clients = updates.length, d = updates[0].length;
  const t = {};
  let t0 = performance.now();
  onProgress(`Generating a ${keyBits}-bit Paillier key pair…`);
  const { publicKey, privateKey } = await paillier.generateRandomKeys(keyBits);
  t.keygenMs = performance.now() - t0;
  const layout = packingLayout(publicKey.bitLength, clients);
  const ctBytes = ciphertextBytes(publicKey);
  onEvent({ from: 'key-holder', to: 'all-clients', kind: 'key', technique: 'paillier', label: 'Public key', bytes: Math.ceil(publicKey.bitLength / 8), readableBy: ['everyone'], preview: previewFromBigInt(publicKey.n), step: 0 });

  // 1. Each client packs and encrypts its update.
  t0 = performance.now();
  const encrypted = [];
  let encryptions = 0;
  for (let c = 0; c < clients; c++) {
    onProgress(`Client ${c + 1}/${clients}: encrypting ${d} values…`);
    const cts = pack(updates[c], layout).map((p) => publicKey.encrypt(p));
    encryptions += cts.length;
    encrypted.push(cts);
    onEvent({ from: `client-${c + 1}`, to: 'server', kind: 'ciphertext', technique: 'paillier', label: `Enc(Δ${c + 1}): ${cts.length} ciphertexts`, bytes: cts.length * ctBytes, readableBy: ['key-holder'], preview: previewFromBigInt(cts[0]), step: 1 });
    await new Promise((r) => setTimeout(r, 0)); // let progress messages through
  }
  t.encryptMs = performance.now() - t0;

  // 2. The server adds ciphertexts without being able to read them.
  onProgress('Server: adding ciphertexts…');
  t0 = performance.now();
  const sums = encrypted[0].map((_, k) => publicKey.addition(...encrypted.map((cts) => cts[k])));
  t.addMs = performance.now() - t0;
  onEvent({ from: 'server', to: 'key-holder', kind: 'ciphertext', technique: 'paillier', label: `Enc(ΣΔ): ${sums.length} ciphertexts`, bytes: sums.length * ctBytes, readableBy: ['key-holder'], preview: previewFromBigInt(sums[0]), step: 2 });

  // 3. The key holder decrypts only the sum.
  onProgress('Key holder: decrypting the sum…');
  t0 = performance.now();
  const plain = sums.map((c) => privateKey.decrypt(c));
  t.decryptMs = performance.now() - t0;
  const sum = unpackSum(plain, d, clients, layout);
  onEvent({ from: 'key-holder', to: 'server', kind: 'result', technique: 'paillier', label: 'ΣΔ (decrypted sum)', bytes: d * 4, readableBy: ['server', 'key-holder'], preview: previewFromValues(sum.map((v) => v / clients)), step: 3 });

  return {
    sum, layout, timings: t, encryptions,
    ciphertextsPerClient: encrypted[0].length,
    bytesPerClient: encrypted[0].length * ctBytes,
    plainBytesPerClient: d * 4,
    msPerEncryption: t.encryptMs / encryptions,
  };
}

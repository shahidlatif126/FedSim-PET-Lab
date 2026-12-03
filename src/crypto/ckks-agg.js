import { previewFromBytes, previewFromValues } from '../eventlog.js';

// ckks-agg.js — encrypted aggregation with CKKS (approximate homomorphic encryption on real
// numbers, via Microsoft SEAL compiled to WebAssembly by node-seal). Thousands of values fit in
// one ciphertext ("slots"), and the result is approximate: tiny errors are part of the scheme.

/** Build a SEAL context. Returns null if SEAL rejects the parameters as insecure or invalid. */
export function makeCkksContext(seal, polyDegree = 8192, bitSizes = [60, 40, 40, 60]) {
  const parms = new seal.EncryptionParameters(seal.SchemeType.ckks);
  parms.setPolyModulusDegree(polyDegree);
  parms.setCoeffModulus(seal.CoeffModulus.Create(polyDegree, Int32Array.from(bitSizes)));
  const context = new seal.SEALContext(parms, true, seal.SecLevelType.tc128); // 128-bit security enforced
  return { context, parms, ok: context.parametersSet() };
}

/** Size in bytes of a serialised object (uncompressed, as it would travel without compression). */
function sizeOf(seal, obj) {
  return obj.saveToArray(seal.ComprModeType.none).length;
}

/** 64 bytes from the body of a serialised object (skipping the non-random header). */
function bytesOf(seal, obj) {
  return previewFromBytes(obj.saveToArray(seal.ComprModeType.none), 1024);
}

/**
 * Full encrypted aggregation with CKKS.
 * The key holder makes the keys; clients encrypt with the public key; the server adds; the key
 * holder decrypts. Returns the decrypted sum plus measured timings, sizes and error.
 */
export async function ckksAggregate(seal, updates, { polyDegree = 8192, bitSizes = [60, 40, 40, 60], scaleBits = 40, onEvent = () => {}, onProgress = () => {} } = {}) {
  const clients = updates.length, d = updates[0].length;
  const t = {};
  let t0 = performance.now();
  onProgress(`Setting up CKKS (N = ${polyDegree})…`);
  const { context, ok } = makeCkksContext(seal, polyDegree, bitSizes);
  if (!ok) throw new Error('SEAL rejected these parameters as not 128-bit secure.');
  const keygen = new seal.KeyGenerator(context);
  const publicKey = keygen.createPublicKey();
  const secretKey = keygen.secretKey();
  const encoder = new seal.CKKSEncoder(context);
  const encryptor = new seal.Encryptor(context, publicKey);
  const evaluator = new seal.Evaluator(context);
  const decryptor = new seal.Decryptor(context, secretKey);
  t.keygenMs = performance.now() - t0;
  const slots = encoder.slotCount();
  const chunks = Math.ceil(d / slots);
  const scale = 2 ** scaleBits;
  onEvent({ from: 'key-holder', to: 'all-clients', kind: 'key', technique: 'ckks', label: 'Public key', bytes: sizeOf(seal, publicKey), readableBy: ['everyone'], preview: bytesOf(seal, publicKey), step: 0 });

  // 1. Clients encode (pack `slots` values per ciphertext) and encrypt.
  t0 = performance.now();
  const encrypted = [];
  let ctBytes = 0;
  for (let c = 0; c < clients; c++) {
    onProgress(`Client ${c + 1}/${clients}: encrypting ${d} values in ${chunks} ciphertext(s)…`);
    const cts = [];
    for (let k = 0; k < chunks; k++) {
      const part = new Float64Array(slots);
      part.set(updates[c].subarray(k * slots, Math.min((k + 1) * slots, d)));
      const pt = new seal.Plaintext();
      encoder.encode(part, scale, pt);
      const ct = new seal.Ciphertext();
      encryptor.encrypt(pt, ct);
      pt.delete();
      cts.push(ct);
    }
    if (c === 0) ctBytes = sizeOf(seal, cts[0]);
    encrypted.push(cts);
    onEvent({ from: `client-${c + 1}`, to: 'server', kind: 'ciphertext', technique: 'ckks', label: `Enc(Δ${c + 1}): ${chunks} ciphertext(s)`, bytes: chunks * ctBytes, readableBy: ['key-holder'], preview: bytesOf(seal, cts[0]), step: 1 });
    await new Promise((r) => setTimeout(r, 0));
  }
  t.encryptMs = performance.now() - t0;

  // 2. Server adds the ciphertexts slot-wise, without the secret key.
  onProgress('Server: adding ciphertexts…');
  t0 = performance.now();
  const sums = encrypted[0];
  for (let c = 1; c < clients; c++) for (let k = 0; k < chunks; k++) evaluator.addInplace(sums[k], encrypted[c][k]);
  t.addMs = performance.now() - t0;
  onEvent({ from: 'server', to: 'key-holder', kind: 'ciphertext', technique: 'ckks', label: `Enc(ΣΔ): ${chunks} ciphertext(s)`, bytes: chunks * ctBytes, readableBy: ['key-holder'], preview: bytesOf(seal, sums[0]), step: 2 });

  // 3. Key holder decrypts and decodes.
  onProgress('Key holder: decrypting the sum…');
  t0 = performance.now();
  const sum = new Float64Array(d);
  for (let k = 0; k < chunks; k++) {
    const pt = new seal.Plaintext();
    decryptor.decrypt(sums[k], pt);
    const vals = encoder.decodeFloat64(pt);
    pt.delete();
    sum.set(Array.from(vals).slice(0, Math.min(slots, d - k * slots)), k * slots);
  }
  t.decryptMs = performance.now() - t0;
  onEvent({ from: 'key-holder', to: 'server', kind: 'result', technique: 'ckks', label: 'ΣΔ (decrypted sum)', bytes: d * 4, readableBy: ['server', 'key-holder'], preview: previewFromValues(sum.map((v) => v / clients)), step: 3 });

  // free WebAssembly memory
  encrypted.forEach((cts, c) => cts.forEach((ct) => { if (c > 0) ct.delete(); }));
  sums.forEach((ct) => ct.delete());
  [publicKey, secretKey, encoder, encryptor, evaluator, decryptor, keygen, context].forEach((o) => o.delete());

  return { sum, timings: t, slots, ciphertextsPerClient: chunks, bytesPerClient: chunks * ctBytes, plainBytesPerClient: d * 4, polyDegree, bitSizes, scaleBits };
}

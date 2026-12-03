// he-inspector.js — the engine behind the HE Inspector (Lab 3). It sets up CKKS or BFV with the
// parameters a student chooses, encrypts a model update, applies operations, and after every step
// decrypts (with the secret key, which only the inspector holds) to measure what the operation did:
// levels left (CKKS), noise budget (BFV), scale, largest error, and ciphertext size.
// A plaintext "mirror" applies the same operations to the true values, so errors are measured, not assumed.
import { makeRng } from '../fedsim/fl-core.js';

export const RING_SIZES = [1024, 2048, 4096, 8192, 16384, 32768];

/**
 * SEAL's largest total modulus (bits) for 128-bit security per ring size, from the Homomorphic
 * Encryption Standard. Kept here so the page can check settings as they are typed; a self-test
 * confirms it matches SEAL's own CoeffModulus.MaxBitCount.
 */
export const MAX_BITS_128 = { 1024: 27, 2048: 54, 4096: 109, 8192: 218, 16384: 438, 32768: 881 };

/** Largest total modulus size (bits) SEAL allows for 128-bit security, per ring size. */
export function maxModulusBits(seal, N) {
  return seal.CoeffModulus.MaxBitCount(N, seal.SecLevelType.tc128);
}

/** Parse "60, 40, 40, 60" into prime sizes; throws a readable error for bad input. */
export function parseBits(text) {
  const bits = String(text).split(/[\s,+]+/).filter(Boolean).map(Number);
  if (bits.length < 2) throw new Error('Give at least two prime sizes, e.g. 60, 40, 60.');
  if (bits.some((b) => !Number.isInteger(b) || b < 20 || b > 60)) throw new Error('Each prime must be a whole number of bits from 20 to 60.');
  return bits;
}

/** Security check before anything is built. */
export function securityCheck(seal, N, totalBits) {
  const max = maxModulusBits(seal, N);
  return { max, total: totalBits, secure: totalBits <= max };
}

/** A model-like update: small values around zero, reproducible. */
export function sampleUpdate(d, seed = 11) {
  const rng = makeRng(seed);
  return Float64Array.from({ length: d }, () => {
    let u = 0;
    while (u === 0) u = rng();
    return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * rng()) * 0.05;
  });
}

export class Inspector {
  constructor(seal) { this.seal = seal; this.objs = []; this.ct = null; }

  /**
   * opts: { scheme: 'ckks' | 'bfv', N, bits (CKKS prime sizes), scaleBits (CKKS), plainBits (BFV) }
   * Returns { ok, reason?, ...info }. Insecure or impossible settings are refused with a reason.
   */
  setup({ scheme, N, bits, scaleBits = 40, plainBits = 20 }) {
    this.free();
    const seal = this.seal;
    const t0 = performance.now();
    if (!RING_SIZES.includes(N)) return { ok: false, reason: `Ring dimension must be one of ${RING_SIZES.join(', ')}.` };
    let coeff;
    try {
      coeff = scheme === 'ckks' ? seal.CoeffModulus.Create(N, Int32Array.from(bits)) : seal.CoeffModulus.BFVDefault(N, seal.SecLevelType.tc128);
    } catch (e) {
      return { ok: false, reason: `SEAL could not find primes of those sizes for N = ${N} (${errText(e)}). Try fewer or different sizes.` };
    }
    const total = scheme === 'ckks' ? bits.reduce((a, b) => a + b, 0) : sumBits(coeff);
    const sec = securityCheck(seal, N, total);
    if (!sec.secure) {
      return { ok: false, refused: true, ...sec, reason: `Refused: a ${total}-bit modulus with N = ${N} is not 128-bit secure (the limit is ${sec.max} bits). Use a larger N or fewer, smaller primes.` };
    }
    const parms = this.keep(new seal.EncryptionParameters(scheme === 'ckks' ? seal.SchemeType.ckks : seal.SchemeType.bfv));
    parms.setPolyModulusDegree(N);
    parms.setCoeffModulus(coeff);
    if (scheme === 'bfv') {
      try { parms.setPlainModulus(seal.PlainModulus.Batching(N, plainBits)); } catch (e) {
        return { ok: false, reason: `No ${plainBits}-bit plaintext modulus supports batching with N = ${N} (${errText(e)}).` };
      }
    }
    const context = this.keep(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));
    if (!context.parametersSet()) return { ok: false, reason: 'SEAL rejected these parameters.', ...sec };
    const keygen = this.keep(new seal.KeyGenerator(context));
    const pk = this.keep(keygen.createPublicKey()), sk = this.keep(keygen.secretKey());
    const relin = context.usingKeyswitching() ? this.keep(keygen.createRelinKeys()) : null;
    Object.assign(this, {
      scheme, N, bits, scaleBits, context, parms, relin,
      encryptor: this.keep(new seal.Encryptor(context, pk)),
      decryptor: this.keep(new seal.Decryptor(context, sk)),
      evaluator: this.keep(new seal.Evaluator(context)),
      encoder: this.keep(scheme === 'ckks' ? new seal.CKKSEncoder(context) : new seal.BatchEncoder(context)),
    });
    this.plainModulus = scheme === 'bfv' ? BigInt(parms.plainModulus().value()) : null;
    this.slots = this.encoder.slotCount();
    const size = (o) => o.saveToArray(seal.ComprModeType.none).length;
    const fresh = scheme === 'ckks' ? this.encryptCkks(new Float64Array(0), 2 ** scaleBits) : this.encryptBfv([]);
    const freshCtBytes = size(fresh);
    fresh.delete();
    return {
      ok: true, scheme, N, ...sec, slots: this.slots,
      levels: context.firstContextData().chainIndex(),
      plainModulus: this.plainModulus ? Number(this.plainModulus) : null,
      publicKeyBytes: size(pk), relinKeyBytes: relin ? size(relin) : 0, freshCtBytes,
      setupMs: performance.now() - t0,
    };
  }

  keep(o) { this.objs.push(o); return o; }

  /** Encrypt a fresh update of `d` values (capped at the slot count). Returns the first step record. */
  encrypt(d = 650, seed = 11) {
    this.need();
    const n = Math.min(d, this.slots);
    this.used = n;
    const t0 = performance.now();
    if (this.scheme === 'ckks') {
      this.mirror = sampleUpdate(n, seed);
      this.replaceCt(this.encryptCkks(this.mirror, 2 ** this.scaleBits));
    } else {
      const rng = makeRng(seed);
      this.mirror = Array.from({ length: n }, () => BigInt(1 + Math.floor(rng() * 9)));
      this.replaceCt(this.encryptBfv(this.mirror));
    }
    return this.record('Encrypt a client update', performance.now() - t0);
  }

  /** kind: 'add' (another client's update) | 'scale' (× a constant, e.g. 0.1) | 'square' (x²). */
  apply(kind, value = 0.1) {
    this.need();
    if (!this.ct) return { refused: true, reason: 'Encrypt an update first.' };
    const multiplies = kind === 'scale' || kind === 'square';
    if (this.scheme === 'ckks' && multiplies && this.level() === 0) {
      return { refused: true, reason: 'No levels left: every multiplication must be followed by a rescale, which drops one prime from the modulus chain, and none remain. Choose a longer chain (and a larger N to keep it secure) for deeper computations.' };
    }
    const ev = this.evaluator, seal = this.seal;
    const t0 = performance.now();
    let label;
    if (kind === 'add') {
      label = 'Add another client’s update';
      if (this.scheme === 'ckks') {
        const other = sampleUpdate(this.used, 1000 + Math.floor(Math.random() * 1e6));
        const c = this.encryptCkks(other, this.ct.scale());
        ev.cipherModSwitchToInplace(c, this.ct.parmsId());
        ev.addInplace(this.ct, c);
        c.delete();
        this.mirror = this.mirror.map((v, i) => v + other[i]);
      } else {
        const other = this.mirror.map(() => BigInt(1 + Math.floor(Math.random() * 9)));
        const c = this.encryptBfv(other);
        ev.addInplace(this.ct, c);
        c.delete();
        this.mirror = this.mirror.map((v, i) => this.reduce(v + other[i]));
      }
    } else if (kind === 'scale') {
      if (this.scheme === 'ckks') {
        label = `Multiply by ${value}`;
        const pt = new seal.Plaintext();
        this.encoder.encode(new Float64Array(this.slots).fill(value), 2 ** this.scaleBits, pt);
        ev.plainModSwitchToInplace(pt, this.ct.parmsId());
        ev.multiplyPlainInplace(this.ct, pt);
        pt.delete();
        ev.rescaleToNextInplace(this.ct);
        this.mirror = this.mirror.map((v) => v * value);
      } else {
        const k = BigInt(Math.round(value >= 1 ? value : 3));
        label = `Multiply by ${k}`;
        const pt = new seal.Plaintext();
        this.encoder.encode(BigInt64Array.from({ length: this.slots }, () => k), pt);
        ev.multiplyPlainInplace(this.ct, pt);
        pt.delete();
        this.mirror = this.mirror.map((v) => this.reduce(v * k));
      }
    } else if (kind === 'square') {
      label = 'Square (x²)';
      ev.squareInplace(this.ct);
      ev.relinearizeInplace(this.ct, this.relin);
      if (this.scheme === 'ckks') { ev.rescaleToNextInplace(this.ct); this.mirror = this.mirror.map((v) => v * v); }
      else this.mirror = this.mirror.map((v) => this.reduce(v * v));
    } else {
      throw new Error(`unknown operation "${kind}"`);
    }
    return this.record(label, performance.now() - t0);
  }

  // ---------- internals ----------
  need() { if (!this.context) throw new Error('Create keys first.'); }
  level() { return this.context.getContextData(this.ct.parmsId()).chainIndex(); }
  reduce(v) {
    const t = this.plainModulus;
    let r = ((v % t) + t) % t;
    if (r > t / 2n) r -= t;
    return r;
  }
  replaceCt(c) { if (this.ct) this.ct.delete(); this.ct = c; }
  encryptCkks(values, scale) {
    const full = new Float64Array(this.slots);
    full.set(values);
    const pt = new this.seal.Plaintext();
    this.encoder.encode(full, scale, pt);
    const ct = new this.seal.Ciphertext();
    this.encryptor.encrypt(pt, ct);
    pt.delete();
    return ct;
  }
  encryptBfv(values) {
    const full = new BigInt64Array(this.slots);
    full.set(values);
    const pt = new this.seal.Plaintext();
    this.encoder.encode(full, pt);
    const ct = new this.seal.Ciphertext();
    this.encryptor.encrypt(pt, ct);
    pt.delete();
    return ct;
  }

  /** Decrypt and compare with the mirror. */
  record(op, ms) {
    const seal = this.seal;
    const pt = new seal.Plaintext();
    this.decryptor.decrypt(this.ct, pt);
    const rec = { op, ms, bytes: this.ct.saveToArray(seal.ComprModeType.none).length, used: this.used };
    if (this.scheme === 'ckks') {
      const out = this.encoder.decodeFloat64(pt);
      let err = 0;
      for (let i = 0; i < this.used; i++) err = Math.max(err, Math.abs(out[i] - this.mirror[i]));
      const scaleBits = Math.log2(this.ct.scale());
      Object.assign(rec, {
        level: this.level(), scaleBits, error: err,
        digits: err > 0 ? -Math.log10(err) : 16,
        sample: Array.from({ length: Math.min(4, this.used) }, (_, i) => ({ truth: this.mirror[i], got: out[i] })),
      });
    } else {
      const out = this.encoder.decodeBigInt64(pt);
      let wrong = 0;
      for (let i = 0; i < this.used; i++) if (BigInt.asIntN(64, out[i]) !== this.mirror[i]) wrong++;
      Object.assign(rec, {
        budget: this.decryptor.invariantNoiseBudget(this.ct), wrong,
        sample: Array.from({ length: Math.min(4, this.used) }, (_, i) => ({ truth: Number(this.mirror[i]), got: Number(BigInt.asIntN(64, out[i])) })),
      });
    }
    pt.delete();
    return rec;
  }

  free() {
    if (this.ct) { this.ct.delete(); this.ct = null; }
    this.objs.reverse().forEach((o) => { try { o.delete(); } catch { /* already freed */ } });
    this.objs = [];
    this.context = null;
  }
}

function sumBits(vec) {
  let s = 0;
  const n = vec.size();
  for (let i = 0; i < n; i++) s += vec.get(i).bitCount();
  return s;
}

const errText = (e) => String(e && e.message ? e.message : e).replace(/^std::\w+,?/, '').trim() || 'unknown error';

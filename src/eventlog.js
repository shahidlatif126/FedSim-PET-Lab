// eventlog.js — the shared record of every message in a protocol run.
// Every dashboard in the PET Lab reads this log, so its format is the contract between
// the protocol code (which writes events) and the views (which only read them).

/** The kinds of payload a message can carry. */
export const KINDS = ['plaintext', 'ciphertext', 'share', 'masked', 'proof', 'commitment', 'key', 'result'];

/** The techniques that can produce events. */
export const TECHNIQUES = ['paillier', 'ckks', 'bfv', 'shamir', 'additive', 'secagg', 'zk', 'dp', 'none'];

/** Number of bytes kept as a picture of each message (shown as an 8 × 8 image). */
export const PREVIEW_LENGTH = 64;

/**
 * One message between two parties.
 *   from, to      party names, e.g. 'client-3', 'server', 'party-7', 'key-holder', 'all-clients'
 *   kind          one of KINDS
 *   technique     one of TECHNIQUES
 *   label         short human text, e.g. 'Enc(Δ₃) chunk 2'
 *   bytes         size on the wire
 *   readableBy    parties that can learn the CONTENT on their own (not just see the bytes).
 *                 'everyone' = public. 'eavesdropper' = anyone on the network (unless TLS is on).
 * Optional:
 *   secretGroup   messages that are pieces of one secret (e.g. Shamir shares of Δ₁) ...
 *   threshold     ... any `threshold` of them together reveal it
 *   preview       up to 64 bytes (0–255) showing what the message looks like
 *   step, round   position in the protocol; ms = time since the log started; run = run number
 */
export function makeEvent(e) {
  const required = ['from', 'to', 'kind', 'technique', 'label', 'bytes', 'readableBy'];
  for (const k of required) if (e[k] === undefined) throw new Error(`event is missing "${k}"`);
  if (!KINDS.includes(e.kind)) throw new Error(`unknown kind "${e.kind}"`);
  if (!TECHNIQUES.includes(e.technique)) throw new Error(`unknown technique "${e.technique}"`);
  if (!Array.isArray(e.readableBy)) throw new Error('readableBy must be a list of parties');
  if (!(Number.isFinite(e.bytes) && e.bytes >= 0)) throw new Error('bytes must be a non-negative number');
  if (e.secretGroup !== undefined && !(Number.isInteger(e.threshold) && e.threshold >= 1)) {
    throw new Error('an event in a secretGroup needs a whole-number threshold');
  }
  if (e.preview !== undefined) {
    const p = Array.from(e.preview);
    if (p.length > PREVIEW_LENGTH || p.some((v) => !(Number.isInteger(v) && v >= 0 && v <= 255))) {
      throw new Error('preview must be at most 64 bytes (0–255)');
    }
  }
  return { round: 0, step: 0, ms: 0, run: 0, ...e };
}

/** A log that collects events and answers simple questions about them. */
export class EventLog {
  constructor() { this.events = []; this.run = 0; this.t0 = now(); }
  /** Start a new protocol run; events added from now on carry the new run number. */
  startRun() { this.run += 1; return this.run; }
  add(e) {
    const ev = makeEvent({ ms: now() - this.t0, run: this.run, ...e });
    this.events.push(ev);
    return ev;
  }
  addAll(list) { list.forEach((e) => this.add(e)); }
  clear() { this.events = []; this.t0 = now(); }

  /** Total bytes sent by each party. */
  bytesBySender() {
    const out = {};
    this.events.forEach((e) => { out[e.from] = (out[e.from] || 0) + e.bytes; });
    return out;
  }

  /** Events a coalition can read (see canRead). */
  readableBy(parties, opts) { return this.events.filter((e) => canRead(e, parties, this.events, opts)); }

  /** Events that a party can see on the wire (it sent or received them). */
  visibleTo(party) { return this.events.filter((e) => holds(e, new Set([party]))); }
}

function now() { return (globalThis.performance ?? Date).now(); }

/** Does the coalition hold a copy of this message (sent it, received it, or tapped the network)? */
export function holds(e, coalition, { tls = false } = {}) {
  if (coalition.has(e.from) || coalition.has(e.to)) return true;
  if (e.to === 'all-clients' && [...coalition].some((p) => p.startsWith('client-'))) return true;
  return coalition.has('eavesdropper') && !tls && e.from !== e.to;
}

/**
 * Can a coalition of parties learn this message's CONTENT?
 *   - public messages ('everyone') and messages a member can read on its own: yes
 *   - a client always knows its own update (other senders, e.g. a server forwarding a
 *     ciphertext it computed blind, do not automatically know what they send)
 *   - an eavesdropper reads what is marked 'eavesdropper', unless TLS encrypts the network
 *   - pieces of a secret (secretGroup): yes once the coalition holds `threshold` pieces of the
 *     same secret from the same run
 * `parties` may be a Set, an array or one party name. `events` is the whole run, for counting pieces.
 */
export function canRead(e, parties, events = [e], { tls = false } = {}) {
  const coalition = parties instanceof Set ? parties : new Set([].concat(parties));
  if (e.readableBy.includes('everyone')) return true;
  if (e.from.startsWith('client-') && coalition.has(e.from)) return true;
  for (const p of coalition) {
    if (p === 'eavesdropper' && tls) continue;
    if (e.readableBy.includes(p)) return true;
  }
  if (e.secretGroup !== undefined) {
    let held = 0;
    for (const x of events) {
      if (x.run === e.run && x.secretGroup === e.secretGroup && holds(x, coalition, { tls })) held++;
    }
    if (held >= e.threshold) return true;
  }
  return false;
}

/** Human-friendly byte size. */
export function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

// ---------- previews: what a message's bytes look like, as 64 values 0–255 ----------

/** Real values (e.g. weight changes) as grey levels: 0 → mid-grey, ±scale → white/black. */
export function previewFromValues(values, scale = 0.02) {
  return Array.from(values.slice(0, PREVIEW_LENGTH), (v) => Math.max(0, Math.min(255, Math.round(128 + (v / scale) * 127))));
}

/** Raw bytes (ciphertexts, proofs, keys). `offset` skips headers that are not random. */
export function previewFromBytes(bytes, offset = 0) {
  const start = Math.max(0, Math.min(offset, bytes.length - PREVIEW_LENGTH));
  return Array.from(bytes.slice(start, start + PREVIEW_LENGTH));
}

/** A big integer (e.g. a Paillier ciphertext): its lowest 64 bytes. */
export function previewFromBigInt(x) {
  const out = [];
  let v = x;
  for (let i = 0; i < PREVIEW_LENGTH && v > 0n; i++) { out.push(Number(v & 255n)); v >>= 8n; }
  return out;
}

/** A hex string (e.g. a hash commitment). */
export function previewFromHex(hex) {
  const h = hex.replace(/^0x/, '');
  const out = [];
  for (let i = 0; i + 1 < h.length && out.length < PREVIEW_LENGTH; i += 2) out.push(parseInt(h.slice(i, i + 2), 16));
  return out;
}

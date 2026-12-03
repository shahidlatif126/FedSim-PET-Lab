// eventlog.js — the shared record of every message in a protocol run.
// Every dashboard in the PET Lab reads this log, so its format is the contract between
// the protocol code (which writes events) and the views (which only read them).

/** The kinds of payload a message can carry. */
export const KINDS = ['plaintext', 'ciphertext', 'share', 'masked', 'proof', 'commitment', 'key', 'result'];

/** The techniques that can produce events. */
export const TECHNIQUES = ['paillier', 'ckks', 'bfv', 'shamir', 'additive', 'secagg', 'zk', 'dp', 'none'];

/**
 * One message between two parties.
 *   from, to      party names, e.g. 'client-3', 'server', 'party-7', 'key-holder', 'verifier'
 *   kind          one of KINDS
 *   technique     one of TECHNIQUES
 *   label         short human text, e.g. 'Enc(Δ₃) chunk 2'
 *   bytes         size on the wire
 *   readableBy    parties that can learn the CONTENT (not just see the bytes): the heart of the
 *                 "attacker's view". An empty list means nobody can read it on its own.
 *   step, round   position in the protocol (for replay); ms = time since the run started
 */
export function makeEvent(e) {
  const required = ['from', 'to', 'kind', 'technique', 'label', 'bytes', 'readableBy'];
  for (const k of required) if (e[k] === undefined) throw new Error(`event is missing "${k}"`);
  if (!KINDS.includes(e.kind)) throw new Error(`unknown kind "${e.kind}"`);
  if (!TECHNIQUES.includes(e.technique)) throw new Error(`unknown technique "${e.technique}"`);
  if (!Array.isArray(e.readableBy)) throw new Error('readableBy must be a list of parties');
  if (!(Number.isFinite(e.bytes) && e.bytes >= 0)) throw new Error('bytes must be a non-negative number');
  return { round: 0, step: 0, ms: 0, ...e };
}

/** A log that collects events and answers simple questions about them. */
export class EventLog {
  constructor() { this.events = []; this.t0 = (globalThis.performance ?? Date).now(); }
  add(e) {
    const ev = makeEvent({ ms: (globalThis.performance ?? Date).now() - this.t0, ...e });
    this.events.push(ev);
    return ev;
  }
  addAll(list) { list.forEach((e) => this.add(e)); }
  clear() { this.events = []; this.t0 = (globalThis.performance ?? Date).now(); }

  /** Total bytes sent by each party. */
  bytesBySender() {
    const out = {};
    this.events.forEach((e) => { out[e.from] = (out[e.from] || 0) + e.bytes; });
    return out;
  }

  /** What a given party could read: the attacker's view. */
  readableBy(party) { return this.events.filter((e) => e.readableBy.includes(party)); }

  /** Events that a party can see on the wire (it sent or received them). */
  visibleTo(party) { return this.events.filter((e) => e.from === party || e.to === party); }
}

/** Human-friendly byte size. */
export function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

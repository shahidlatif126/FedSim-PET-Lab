// pet-tests.js — tests for the PET Lab foundations (event log, Paillier packing, Shamir, ZK encoding).
// `tests` are plain checks. `libraryTests` need the real cryptography libraries, which the
// caller passes in (Node.js and the browser load them differently).
import { makeEvent, EventLog, formatBytes } from '../src/eventlog.js';
import { packingLayout, quantize, pack, unpackSum, paillierAggregate } from '../src/crypto/paillier-agg.js';
import { ckksAggregate, makeCkksContext } from '../src/crypto/ckks-agg.js';
import { P, mod, mulmod, inv, randomField, encode, decode, shareVector, reconstruct, addShares, additiveShare, lagrangeAtZero, shamirAggregate } from '../src/crypto/shamir.js';
import { makeUpdates, plainSum, maxAbsError } from '../src/data/updates.js';
import { quantizeForCircuit, boundSquared, circuitSquaredNorm, executeNorm, VECTOR_LENGTH } from '../src/crypto/zk-norm.js';

function assert(cond, msg) { if (!cond) throw new Error(msg); }

export const tests = [
  // ----- event log -----
  ['Event log: a valid event is accepted with defaults filled in', () => {
    const e = makeEvent({ from: 'client-1', to: 'server', kind: 'ciphertext', technique: 'ckks', label: 'x', bytes: 10, readableBy: ['key-holder'] });
    assert(e.round === 0 && e.step === 0, 'defaults missing');
  }],
  ['Event log: missing fields and unknown kinds are rejected', () => {
    let fails = 0;
    try { makeEvent({ from: 'a', to: 'b', kind: 'ciphertext', technique: 'ckks', label: 'x', bytes: 1 }); } catch { fails++; }
    try { makeEvent({ from: 'a', to: 'b', kind: 'telepathy', technique: 'ckks', label: 'x', bytes: 1, readableBy: [] }); } catch { fails++; }
    assert(fails === 2, 'bad events were accepted');
  }],
  ['Event log: bytes per sender and the attacker’s view', () => {
    const log = new EventLog();
    log.add({ from: 'client-1', to: 'server', kind: 'ciphertext', technique: 'paillier', label: 'a', bytes: 100, readableBy: ['key-holder'] });
    log.add({ from: 'client-1', to: 'server', kind: 'plaintext', technique: 'none', label: 'b', bytes: 50, readableBy: ['server'] });
    assert(log.bytesBySender()['client-1'] === 150, 'byte total wrong');
    assert(log.readableBy('server').length === 1 && log.visibleTo('server').length === 2, 'views wrong');
    assert(formatBytes(2048) === '2.0 KB', formatBytes(2048));
  }],
  // ----- Paillier packing -----
  ['Paillier packing: 2048-bit key, 10 clients = 85 values per ciphertext (24-bit slots)', () => {
    const L = packingLayout(2048, 10);
    assert(L.slotBits === 24 && L.slots === 85, `got ${L.slotBits} bits × ${L.slots} slots`);
  }],
  ['Paillier packing: pack then unpack the sum of 3 vectors gives the exact fixed-point sum', () => {
    const L = packingLayout(512, 3);
    const vs = [[0.5, -0.25, 0.001], [0.125, 0.25, -0.002], [-1, 0, 0.0005]];
    const packed = vs.map((v) => pack(v, L));
    const summed = packed[0].map((_, k) => packed.reduce((s, p) => s + p[k], 0n));
    const out = unpackSum(summed, 3, 3, L);
    const expect = [-0.375, 0, -0.0005];
    out.forEach((v, j) => assert(Math.abs(v - expect[j]) <= 3 / 2 ** L.frac, `slot ${j}: ${v} vs ${expect[j]}`));
  }],
  ['Paillier packing: out-of-range values are refused, not silently wrapped', () => {
    let threw = false;
    try { quantize(100, packingLayout(2048, 10)); } catch { threw = true; }
    assert(threw, 'value 100 should not fit 20-bit packing');
  }],
  // ----- Shamir -----
  ['Shamir field: P = 2^26 - 5 is prime (trial division)', () => {
    for (let k = 2; k * k <= P; k++) assert(P % k !== 0, `divisible by ${k}`);
    assert(P === 2 ** 26 - 5, 'wrong prime');
  }],
  ['Shamir field: inverses and fixed-point encoding round-trip', () => {
    [1, 2, 12345, P - 1].forEach((a) => assert(mulmod(a, inv(a)) === 1, `inverse of ${a}`));
    [0.5, -0.25, 0.0123, -1.5].forEach((x) => assert(Math.abs(decode(encode(x)) - x) < 2 ** -16, `encode ${x}`));
  }],
  ['Shamir: random field elements are always below P', () => {
    const r = randomField(50000);
    assert(r.every((v) => v < P), 'value ≥ P');
  }],
  ['Shamir: any t of n shares rebuild the secret exactly', () => {
    const secret = Uint32Array.from([0, 1, 42, P - 1, 123456]);
    const shares = shareVector(secret, 7, 4);
    for (const xs of [[1, 2, 3, 4], [4, 5, 6, 7], [1, 3, 5, 7]]) {
      const back = reconstruct(xs, xs.map((x) => shares[x - 1]));
      assert(back.every((v, j) => v === secret[j]), `parties ${xs} failed`);
    }
  }],
  ['Shamir: t - 1 shares give a wrong answer (they do not determine the secret)', () => {
    const secret = Uint32Array.from({ length: 200 }, (_, j) => j * 1000);
    const shares = shareVector(secret, 7, 4);
    const guess = reconstruct([1, 2, 3], [shares[0], shares[1], shares[2]]);
    const right = guess.filter((v, j) => v === secret[j]).length;
    assert(right <= 2, `${right} of 200 values guessed correctly`);
  }],
  ['Shamir: one share is uniformly spread over the field (chi-square, 16 bins)', () => {
    const secret = new Uint32Array(20000); // all zeros: the worst case for leaking
    const share = shareVector(secret, 5, 3)[0];
    const bins = new Array(16).fill(0);
    share.forEach((v) => bins[Math.floor((v / P) * 16)]++);
    const e = share.length / 16;
    const chi2 = bins.reduce((s, o) => s + (o - e) ** 2 / e, 0);
    assert(chi2 < 40, `chi-square ${chi2.toFixed(1)} (15 degrees of freedom; 40 is far in the tail)`);
  }],
  ['Shamir: summed shares rebuild the sum of secrets (linearity)', () => {
    const a = Uint32Array.from([1, 2, 3]), b = Uint32Array.from([10, 20, P - 5]);
    const sa = shareVector(a, 5, 3), sb = shareVector(b, 5, 3);
    const sums = [0, 1, 2, 3, 4].map((p) => addShares([sa[p], sb[p]]));
    const back = reconstruct([2, 4, 5], [sums[1], sums[3], sums[4]]);
    assert(back[0] === 11 && back[1] === 22 && back[2] === mod(3 + P - 5), Array.from(back).join());
  }],
  ['Shamir: Lagrange weights at 0 sum to 1', () => {
    const w = lagrangeAtZero([2, 5, 9, 11]);
    assert(w.reduce((s, v) => (s + v) % P, 0) === 1, 'weights do not sum to 1');
  }],
  ['Additive sharing: 3 shares add back to the secret', () => {
    const secret = Uint32Array.from([7, 0, P - 1]);
    const [r1, r2, r3] = additiveShare(secret, 3);
    secret.forEach((s, j) => assert((r1[j] + r2[j] + r3[j]) % P === s, `slot ${j}`));
  }],
  ['Shamir aggregation: 10 clients, 2 parties drop out, the sum is still exact', async () => {
    const ups = makeUpdates(10, 500, 3);
    const res = await shamirAggregate(ups, { n: 10, t: 6, dropouts: 2 });
    const err = maxAbsError(res.sum, plainSum(ups));
    assert(res.dropped.length === 2 && err <= 10 * 2 ** -16, `error ${err}`);
  }],
  ['Shamir aggregation: too many dropouts is refused with a clear message', async () => {
    let msg = '';
    try { await shamirAggregate(makeUpdates(3, 10, 1), { n: 5, t: 4, dropouts: 2 }); } catch (e) { msg = e.message; }
    assert(/threshold/.test(msg), 'expected a threshold error, got: ' + msg);
  }],
  // ----- ZK encoding -----
  ['ZK encoding: quantisation, bound and norm agree with the circuit’s units', () => {
    const v = new Array(VECTOR_LENGTH).fill(0.001);
    const q = quantizeForCircuit(v);
    assert(q.every((x) => x === 32768 + 66), 'quantised value wrong');
    assert(circuitSquaredNorm(q) === 64 * 66 * 66, 'norm wrong');
    assert(boundSquared(0.01) === String(Math.floor((0.01 * 65536) ** 2)), 'bound wrong');
  }],
];

/** Tests that need the real libraries: { paillier, seal, noir } (any may be missing). */
export const libraryTests = [
  ['Paillier (512-bit test key): encrypted sum of 3 clients equals the plain sum', async ({ paillier }) => {
    const ups = makeUpdates(3, 200, 9);
    const res = await paillierAggregate(paillier, ups, { keyBits: 512 });
    const err = maxAbsError(res.sum, plainSum(ups));
    assert(err <= 3 * 2 ** -16, `error ${err}`);
    return `max error ${err.toExponential(1)}, ${res.ciphertextsPerClient} ciphertexts per client`;
  }],
  ['CKKS: SEAL accepts N = 8192 at 128-bit security and rejects an insecure modulus', async ({ seal }) => {
    const good = makeCkksContext(seal, 8192, [60, 40, 40, 60]);
    let bad;
    try { bad = makeCkksContext(seal, 4096, [60, 60, 60, 60]).ok; } catch { bad = false; } // 240 bits > 109 allowed
    assert(good.ok && !bad, `good ${good.ok}, insecure accepted ${bad}`);
    good.context.delete();
  }],
  ['CKKS: encrypted sum of 5 clients matches the plain sum (error < 1e-6)', async ({ seal }) => {
    const ups = makeUpdates(5, 5000, 11);
    const res = await ckksAggregate(seal, ups);
    const err = maxAbsError(res.sum, plainSum(ups));
    assert(err < 1e-6, `error ${err}`);
    return `max error ${err.toExponential(1)}, ${res.slots} slots per ciphertext`;
  }],
  ['ZK circuit: an honest update executes and yields a commitment', async ({ noir }) => {
    const v = makeUpdates(1, VECTOR_LENGTH, 5)[0];
    const r = await executeNorm(noir, v, 0.2);
    assert(/^0x[0-9a-f]+$/.test(r.commitment), 'no commitment');
    return 'commitment ' + r.commitment.slice(0, 12) + '…';
  }],
  ['ZK circuit: an update over the bound cannot even produce a witness', async ({ noir }) => {
    const v = makeUpdates(1, VECTOR_LENGTH, 5)[0].map((x) => x * 10);
    let blocked = false;
    try { await executeNorm(noir, v, 0.2); } catch { blocked = true; }
    assert(blocked, 'oversized update was accepted');
  }],
  ['ZK circuit: the commitment changes when the update changes', async ({ noir }) => {
    const v = makeUpdates(1, VECTOR_LENGTH, 5)[0];
    const a = await executeNorm(noir, v, 0.2);
    const w = Float64Array.from(v); w[0] += 0.001;
    const b = await executeNorm(noir, w, 0.2);
    assert(a.commitment !== b.commitment, 'same commitment for different updates');
  }],
];

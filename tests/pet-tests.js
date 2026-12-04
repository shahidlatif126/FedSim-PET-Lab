// pet-tests.js — tests for the PET Lab foundations (event log, Paillier packing, Shamir, ZK encoding).
// `tests` are plain checks. `libraryTests` need the real cryptography libraries, which the
// caller passes in (Node.js and the browser load them differently).
import { makeEvent, EventLog, formatBytes, canRead, previewFromValues, previewFromBigInt, previewFromHex } from '../src/eventlog.js';
import { THREATS, TECHNIQUES, MATRIX, SCENARIOS, coverage, suggestStack, hasConflict, stackWarnings, effectiveLevel } from '../src/threats.js';
import { laneOrder, layoutSequence, partyLabel } from '../src/sequence.js';
import { glyphUpdates, glyphPixels } from '../src/data/glyphs.js';
import { plainAggregate } from '../src/crypto/plain-agg.js';
import { parseDigits, splitDigits, RECORD } from '../src/data/digits.js';
import { zeros, trainLocal, evaluate, predictProba, paramCount } from '../src/fl/logreg.js';
import { makePartition, runFedAvg } from '../src/fl/fedavg.js';
import { makeAggregator } from '../src/crypto/aggregators.js';
import { makeRng } from '../src/fedsim/fl-core.js';
import { Inspector, MAX_BITS_128, RING_SIZES, parseBits } from '../src/crypto/he-inspector.js';
import * as SX from '../src/crypto/share-explorer.js';
import { runSecAgg, neighbourGraph, projectCost, defaultNeighbours, encodeFixed, decodeFixed } from '../src/crypto/secagg.js';
import { encodeUpdate, mirrorCheck, executeStatement, boundSq, cQ } from '../src/crypto/zk-update.js';
import { attackUpdate, runPoisoned } from '../src/fl/poison.js';
import { runPipeline, checkConfig, pipelineStack } from '../src/fl/pipeline.js';
import { HOSPITAL, scoreRun } from '../src/challenge.js';
import { TECHS, AXES, scores as txScores, costs as txCosts } from '../src/tradeoffs.js';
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
  // ----- attacker's view (who can read what) -----
  ['Attacker’s view: plain FedAvg exposes every update to the server and to an eavesdropper without TLS', async () => {
    const log = new EventLog(); log.startRun();
    await plainAggregate(glyphUpdates(3), { onEvent: (e) => log.add(e) });
    const updates = log.events.filter((e) => e.kind === 'plaintext' && e.from.startsWith('client-'));
    assert(updates.length === 3, 'expected 3 client updates');
    assert(updates.every((e) => canRead(e, 'server', log.events)), 'server should read plain updates');
    assert(updates.every((e) => canRead(e, 'eavesdropper', log.events)), 'eavesdropper should read without TLS');
    assert(updates.every((e) => !canRead(e, 'eavesdropper', log.events, { tls: true })), 'TLS should stop the eavesdropper');
  }],
  ['Attacker’s view: a ciphertext needs the key holder; a client knows its own update, a server forwarding ciphertext does not', () => {
    const e = makeEvent({ from: 'client-1', to: 'server', kind: 'ciphertext', technique: 'paillier', label: 'c', bytes: 1, readableBy: ['key-holder'] });
    assert(!canRead(e, 'server') && canRead(e, ['server', 'key-holder']) && canRead(e, 'client-1'), 'wrong readability');
    const fwd = makeEvent({ from: 'server', to: 'key-holder', kind: 'ciphertext', technique: 'paillier', label: 'Enc(sum)', bytes: 1, readableBy: ['key-holder'] });
    assert(!canRead(fwd, 'server'), 'the server cannot read a ciphertext it computed blind');
  }],
  ['Attacker’s view: Shamir shares are readable only once a coalition holds t of them', () => {
    const log = new EventLog(); log.startRun();
    for (let p = 1; p <= 5; p++) log.add({ from: 'client-1', to: `party-${p}`, kind: 'share', technique: 'shamir', label: 's', bytes: 1, readableBy: [], secretGroup: 'Δ1', threshold: 3 });
    const e = log.events[0];
    assert(!canRead(e, ['party-1', 'party-2'], log.events), '2 of t = 3 shares must not be enough');
    assert(canRead(e, ['party-1', 'party-2', 'party-3'], log.events), '3 shares must be enough');
    assert(canRead(e, 'eavesdropper', log.events) && !canRead(e, 'eavesdropper', log.events, { tls: true }), 'eavesdropper rule wrong');
  }],
  ['Attacker’s view: pieces from different runs are never combined', () => {
    const log = new EventLog();
    for (let run = 0; run < 3; run++) { log.startRun(); log.add({ from: 'client-1', to: 'party-1', kind: 'share', technique: 'shamir', label: 's', bytes: 1, readableBy: [], secretGroup: 'Δ1', threshold: 2 }); }
    assert(!canRead(log.events[0], 'party-1', log.events), 'shares from separate runs were combined');
  }],
  ['Previews: values, big integers and hex all become at most 64 bytes in 0–255', () => {
    const a = previewFromValues(new Float64Array(100).fill(0.02)), b = previewFromBigInt(2n ** 600n - 1n), c = previewFromHex('0x00ff10');
    assert(a.length === 64 && a[0] === 255 && b.length === 64 && b.every((v) => v === 255), 'preview sizes wrong');
    assert(c.join() === '0,255,16', c.join());
    let threw = false; try { makeEvent({ from: 'a', to: 'b', kind: 'key', technique: 'none', label: 'x', bytes: 1, readableBy: [], preview: [300] }); } catch { threw = true; }
    assert(threw, 'a preview byte of 300 was accepted');
  }],
  ['Demo updates: each client draws a different digit and stays inside the ZK bound', () => {
    const u = glyphUpdates(4);
    const norms = u.map((v) => Math.hypot(...v));
    assert(u.every((v) => v.length === 64) && norms.every((n) => n < 0.2), `norms ${norms.map((n) => n.toFixed(3))}`);
    assert(new Set([0, 1, 2, 3].map((c) => glyphPixels((c * 3 + 2) % 10).join(''))).size === 4, 'digits repeat');
  }],
  // ----- threat model -----
  ['Threat model: every technique has a level and a reason for every threat', () => {
    for (const t of TECHNIQUES) for (const th of THREATS) {
      const c = MATRIX[t.id]?.[th.id];
      assert(c && [0, 1, 2].includes(c.level) && c.note.length > 20, `${t.id} × ${th.id}`);
    }
  }],
  ['Threat model: hiding updates (HE, SMPC, SecAgg) never stops poisoning, and voids robust aggregation', () => {
    for (const id of ['he', 'thhe', 'smpc', 'secagg']) {
      assert(MATRIX[id].poison.level === 0, `${id} should not protect against poisoning`);
      assert(hasConflict([id, 'robust']), `${id} + robust should conflict`);
      assert(effectiveLevel('robust', 'poison', [id, 'robust']) === 0 && effectiveLevel('cdp', 'poison', [id, 'cdp']) === 0, `${id}: hidden updates cannot be filtered or clipped`);
    }
  }],
  ['Threat model: only DP protects against the outside model user, and only TLS-like secrecy stops eavesdroppers', () => {
    const outside = TECHNIQUES.filter((t) => MATRIX[t.id].outside.level === 2).map((t) => t.id).sort();
    assert(outside.join() === 'cdp,ddp,ldp', outside.join());
    assert(coverage(['tls']).eaves.level === 2 && coverage(['tls']).curious.level === 0, 'TLS levels wrong');
  }],
  ['Threat model: suggested stacks for the three Lab 1 scenarios', () => {
    const got = Object.fromEntries(SCENARIOS.map((s) => [s.id, suggestStack(s.threats).join('+')]));
    assert(got.hospitals === 'secagg+ddp', 'hospitals: ' + got.hospitals);
    assert(got.phones === 'secagg+ddp+zknorm', 'phones: ' + got.phones);
    assert(got.banks === 'secagg+zknorm+verif', 'banks: ' + got.banks);
  }],
  ['Threat model: no suggestion has a conflict, and each protects its top threat as well as any technique can', () => {
    for (let mask = 1; mask < 1 << THREATS.length; mask++) {
      const ths = THREATS.filter((_, i) => mask & (1 << i)).map((t) => t.id);
      const st = suggestStack(ths);
      assert(!hasConflict(st), `conflict for ${ths}`);
      const best = Math.max(...TECHNIQUES.map((t) => MATRIX[t.id][ths[0]].level));
      assert(coverage(st)[ths[0]].level === best, `top threat ${ths[0]} under-protected for ${ths}`);
    }
  }],
  ['Threat model: central DP with secure aggregation warns about the noise-free sum', () => {
    assert(stackWarnings(['secagg', 'cdp']).some((w) => /noise-free sum/.test(w.text)), 'warning missing');
  }],
  // ----- sequence chart -----
  ['Sequence chart: lanes are clients, server, key holder, then parties, in number order', () => {
    const ev = (from, to) => ({ from, to });
    const order = laneOrder([ev('party-2', 'server'), ev('client-10', 'party-1'), ev('client-2', 'server'), ev('key-holder', 'all-clients')]);
    assert(order.join() === 'client-2,client-10,server,key-holder,party-1,party-2', order.join());
    assert(partyLabel('key-holder') === 'Key holder' && partyLabel('client-3') === 'Client 3', 'labels wrong');
  }],
  ['Sequence chart: a broadcast reaches every client lane; a self-message stays on its lane', () => {
    const L = layoutSequence([{ from: 'key-holder', to: 'all-clients' }, { from: 'client-1', to: 'server' }, { from: 'client-2', to: 'server' }, { from: 'server', to: 'server' }]);
    assert(L.rows[0].targets.length === 2 && L.rows[3].self && L.rows[1].x1 < L.rows[1].x2, 'layout wrong');
  }],
  // ----- Lab 4: Share Explorer -----
  ['Share Explorer: additive shares need all n; any n − 1 fit every possible secret', () => {
    const secret = Array.from({ length: 64 }, (_, i) => i % 17), fake = Array.from({ length: 64 }, (_, i) => (5 * i) % 17);
    const cfg = { scheme: 'additive', n: 3 };
    const sh = SX.split(secret, cfg);
    assert(SX.rebuild(sh, [1, 2, 3], cfg).values.every((v, j) => v === secret[j]), 'all 3 should rebuild');
    for (const ids of [[1], [2], [1, 2], [2, 3]]) {
      const alt = SX.alternativeWorld(sh, ids, fake, cfg);
      assert(ids.every((p) => alt[p - 1].every((v, j) => v === sh[p - 1][j])), `alternative world changed a colluder's share ${ids}`);
      assert(SX.rebuild(alt, [1, 2, 3], cfg).values.every((v, j) => v === fake[j]), `alternative world does not encode the fake ${ids}`);
    }
  }],
  ['Share Explorer: with Shamir, every t parties rebuild exactly; every t − 1 parties fit any other secret', () => {
    const secret = Array.from({ length: 64 }, (_, i) => (3 * i) % 17), fake = Array.from({ length: 64 }, () => 16);
    const cfg = { scheme: 'shamir', n: 6, t: 4 };
    const sh = SX.split(secret, cfg);
    const subsets = (k, from = 1) => (k === 0 ? [[]] : from > 6 ? [] : [...subsets(k - 1, from + 1).map((s) => [from, ...s]), ...subsets(k, from + 1)]);
    for (const ids of subsets(4)) assert(SX.rebuild(sh, ids, cfg).values.every((v, j) => v === secret[j]), `parties ${ids}`);
    for (const ids of subsets(3)) {
      const alt = SX.alternativeWorld(sh, ids, fake, cfg);
      assert(ids.every((p) => alt[p - 1].every((v, j) => v === sh[p - 1][j])) && SX.rebuild(alt, [1, 2, 3, 4], cfg).values.every((v) => v === 16), `parties ${ids}`);
    }
    return 'all 15 sets of 4 rebuild; all 20 sets of 3 fit a different secret';
  }],
  ['Share Explorer: aggregation survives n − t dropped parties, fails beyond that, and leaves out offline clients', () => {
    const a = Array.from({ length: 64 }, () => 2), b = Array.from({ length: 64 }, () => 5), c = Array.from({ length: 64 }, () => 7);
    const cfg = { scheme: 'shamir', n: 5, t: 3 };
    let r = SX.aggregateRound([a, b, c], cfg, new Set([1, 2, 3]), new Set([2, 4, 5]));
    assert(r.ok && r.sum.every((v) => v === 14), 'sum with 2 parties dropped');
    r = SX.aggregateRound([a, b, c], cfg, new Set([1, 2, 3]), new Set([1, 5]));
    assert(!r.ok && /threshold/.test(r.reason), 'should fail with 2 of t = 3 parties');
    r = SX.aggregateRound([a, b, c], cfg, new Set([1, 3]), new Set([1, 2, 3, 4, 5]));
    assert(r.ok && r.sum.every((v) => v === 9) && r.included.join() === '1,3', 'offline client 2 should be left out');
    r = SX.aggregateRound([a, b], { scheme: 'additive', n: 3 }, new Set([1, 2]), new Set([1, 2]));
    assert(!r.ok && /every one/.test(r.reason), 'additive should fail with any dropout');
    assert(SX.pixelGrey(0) === 255 && SX.pixelGrey(16) === 0, 'pixel greys');
  }],
  // ----- Lab 5: secure aggregation -----
  ['SecAgg+: the Harary neighbour graph gives every client exactly k neighbours, and pairs are mutual', () => {
    const g = neighbourGraph(40, 8, makeRng(5));
    assert(g.every((nb) => nb.length === 8), 'not 8-regular');
    assert(g.every((nb, i) => nb.every((v) => v !== i + 1 && g[v - 1].includes(i + 1))), 'not symmetric');
    assert(neighbourGraph(6, 5, makeRng(1)).every((nb) => nb.length === 5), 'complete graph wrong');
    assert([10, 100, 10000].map(defaultNeighbours).join() === '8,14,28', 'default neighbours');
    const w = encodeFixed([-0.5, 0.25]);
    assert(decodeFixed(w).join() === '-0.5,0.25', 'fixed point');
  }],
  ['SecAgg: with no dropouts the masks cancel and the sum is exact', async () => {
    const ups = makeUpdates(12, 200, 3, 0.01);
    const r = await runSecAgg({ updates: ups, variant: 'secagg', dropout: 0, seed: 2 });
    assert(r.ok && r.maxError <= 12 * 2 ** -17, `error ${r.maxError}`);
    const masked = r.preview.masked, truth = encodeFixed(ups[0].slice(0, 64));
    assert(masked.filter((v, j) => v === truth[j]).length === 0, 'a masked value equals the plain value');
  }],
  ['SecAgg and SecAgg+: 20% of clients drop out and the survivors’ sum is still exact; never both shares of a client', async () => {
    const ups = makeUpdates(30, 300, 4, 0.01);
    const out = [];
    for (const variant of ['secagg', 'secaggplus']) {
      const r = await runSecAgg({ updates: ups, variant, dropout: 0.2, seed: 3 });
      assert(r.ok && r.dropped.length === 6 && r.maxError <= 24 * 2 ** -17, `${variant}: ${r.reason || r.maxError}`);
      assert(r.safety.both === 0 && r.safety.bFor === 24 && r.safety.sFor === 6, `${variant} safety ${JSON.stringify(r.safety)}`);
      out.push(`${variant} k = ${r.k}`);
    }
    return out.join(', ');
  }],
  ['SecAgg+: too many dropouts for the threshold aborts the round with a reason', async () => {
    const r = await runSecAgg({ updates: makeUpdates(20, 50, 6, 0.01), variant: 'secaggplus', k: 6, theta: 0.67, dropout: 0.6, seed: 4 });
    assert(!r.ok && /threshold/.test(r.reason), r.reason || 'should have aborted');
  }],
  ['Secure aggregation cost model: SecAgg grows with n per client and n² on the server; SecAgg+ with log n', () => {
    const u = { ecdhMs: 0.1, aesMs: 0.05, prgMsPerValue: 5e-5, keygenMs: 0.3 };
    const c = (v, n) => projectCost(u, { n, d: 1000, dropout: 0.1, variant: v });
    const r1 = c('secagg', 10000).clientMs / c('secagg', 1000).clientMs;
    const r2 = c('secaggplus', 10000).clientMs / c('secaggplus', 1000).clientMs;
    const r3 = c('secagg', 10000).serverMs / c('secagg', 1000).serverMs;
    assert(r1 > 8 && r2 < 2 && r3 > 80, `ratios ${r1.toFixed(1)}, ${r2.toFixed(2)}, ${r3.toFixed(0)}`);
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

/** Tests that need the real libraries and data: { paillier, seal, noir, digits }. */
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
  // ----- Lab 2: data, model, encrypted training -----
  ['Digits data: 1,797 images of 64 pixels, about 180 of each digit, pixels 0–1', async ({ digits }) => {
    assert(digits.length === 1797 * RECORD, `file size ${digits.length}`);
    const d = parseDigits(digits);
    const counts = Array(10).fill(0); d.y.forEach((y) => counts[y]++);
    assert(counts.every((c) => c >= 170 && c <= 185), counts.join());
    assert(d.x.every((x) => x.length === 64 && x.every((v) => v >= 0 && v <= 1)), 'pixel range');
    const { train, test } = splitDigits(d);
    assert(train.y.length === 1500 && test.y.length === 297, 'split sizes');
  }],
  ['Model: probabilities sum to 1, and centralised training reaches over 90% test accuracy', async ({ digits }) => {
    const { train, test } = splitDigits(parseDigits(digits));
    const w0 = zeros(64, 10);
    const p = predictProba(w0, train.x[0], 64, 10);
    assert(Math.abs(p.reduce((a, b) => a + b, 0) - 1) < 1e-12 && paramCount(64, 10) === 650, 'softmax wrong');
    const w = trainLocal(w0, train, train.y.map((_, i) => i), { features: 64, classes: 10, epochs: 5, lr: 0.5, rng: makeRng(3) });
    const acc = evaluate(w, test, 64, 10).accuracy;
    assert(acc > 0.9, `accuracy ${acc}`);
    return `test accuracy ${(acc * 100).toFixed(1)}%`;
  }],
  ['Federated training (plain, even split): over 90% test accuracy in 10 rounds', async ({ digits }) => {
    const { train, test } = splitDigits(parseDigits(digits));
    const { parts } = makePartition(train, 10, 'iid', 1);
    const agg = await makeAggregator('plain', {}, { clients: 10, d: 650 });
    const { history } = await runFedAvg({ train, test, parts, aggregator: agg, rounds: 10 });
    const acc = history.at(-1).accuracy;
    assert(acc > 0.9, `accuracy ${acc}`);
    return `accuracy ${(acc * 100).toFixed(1)}%`;
  }],
  ['Encrypted training: Paillier and CKKS give exactly the plain accuracy every round', async ({ digits, paillier, seal }) => {
    const { train, test } = splitDigits(parseDigits(digits));
    const { parts } = makePartition(train, 5, '0.5', 2);
    const accs = {}, errs = {};
    for (const mode of ['plain', 'paillier', 'ckks']) {
      const agg = await makeAggregator(mode, { paillier, seal }, { clients: 5, d: 650, keyBits: 512 });
      const { history } = await runFedAvg({ train, test, parts, aggregator: agg, rounds: 3, seed: 4 });
      agg.free();
      accs[mode] = history.map((h) => h.accuracy).join();
      errs[mode] = Math.max(...history.map((h) => h.aggError));
    }
    assert(accs.paillier === accs.plain && accs.ckks === accs.plain, `accuracies differ: ${JSON.stringify(accs)}`);
    assert(errs.paillier <= 5 * 2 ** -16 && errs.ckks < 1e-6, `sum errors ${JSON.stringify(errs)}`);
    return `sum error: Paillier ${errs.paillier.toExponential(1)}, CKKS ${errs.ckks.toExponential(1)}`;
  }],
  ['Encrypted training: the server-side view of an encrypted update is ciphertext, of a plain update the values', async ({ seal }) => {
    const events = [];
    const agg = await makeAggregator('ckks', { seal }, { clients: 2, d: 650, onEvent: (e) => events.push(e) });
    const res = await agg.aggregate([new Float64Array(650).fill(0.01), new Float64Array(650).fill(0.02)], 1);
    agg.free();
    const ups = events.filter((e) => e.from.startsWith('client-'));
    assert(res.clientView.kind === 'ciphertext' && ups.every((e) => e.kind === 'ciphertext' && !e.readableBy.includes('server')), 'CKKS updates should be unreadable to the server');
    assert(Math.abs(res.sum[0] - 0.03) < 1e-6, `sum ${res.sum[0]}`);
  }],
  // ----- Lab 3: HE Inspector -----
  ['HE Inspector: the page’s 128-bit limits match SEAL’s own table', async ({ seal }) => {
    for (const N of RING_SIZES) assert(MAX_BITS_128[N] === seal.CoeffModulus.MaxBitCount(N, seal.SecLevelType.tc128), `N = ${N}`);
    let threw = false; try { parseBits('60, 70'); } catch { threw = true; }
    assert(threw && parseBits('60 40 60').join() === '60,40,60', 'parseBits wrong');
  }],
  ['HE Inspector: insecure parameters are refused before any key is made', async ({ seal }) => {
    const ins = new Inspector(seal);
    const r = ins.setup({ scheme: 'ckks', N: 4096, bits: [60, 40, 40, 60], scaleBits: 40 });
    assert(!r.ok && r.refused && r.max === 109 && r.total === 200, JSON.stringify(r));
    ins.free();
  }],
  ['HE Inspector (CKKS): each multiplication uses a level; with none left it refuses and the ciphertext still works', async ({ seal }) => {
    const ins = new Inspector(seal);
    const r = ins.setup({ scheme: 'ckks', N: 8192, bits: [60, 40, 40, 60], scaleBits: 40 });
    assert(r.ok && r.levels === 2 && r.slots === 4096, JSON.stringify(r));
    const steps = [ins.encrypt(650), ins.apply('scale', 0.1), ins.apply('square')];
    assert(steps.map((x) => x.level).join() === '2,1,0', steps.map((x) => x.level).join());
    assert(steps.every((x) => x.error < 1e-6) && steps[2].bytes < steps[0].bytes, 'error or size wrong');
    const refused = ins.apply('square');
    assert(refused.refused && /No levels left/.test(refused.reason), 'should refuse at level 0');
    const after = ins.apply('add');
    assert(!after.refused && after.error < 1e-6, 'adding after a refusal should still work');
    ins.free();
  }],
  ['HE Inspector (CKKS): a smaller scale gives fewer correct digits', async ({ seal }) => {
    const ins = new Inspector(seal);
    const digits = [[60, 40, 40, 60, 40], [40, 20, 20, 40, 20]].map(([a, b, c, d, sc]) => { ins.setup({ scheme: 'ckks', N: 8192, bits: [a, b, c, d], scaleBits: sc }); return ins.encrypt(650).digits; });
    ins.free();
    assert(digits[0] > 7 && digits[1] < 4, `digits ${digits.map((x) => x.toFixed(1))}`);
    return `2^40: ${digits[0].toFixed(1)} digits, 2^20: ${digits[1].toFixed(1)} digits`;
  }],
  ['HE Inspector (BFV): squaring drains the noise budget, and at zero decryption fails', async ({ seal }) => {
    const ins = new Inspector(seal);
    assert(ins.setup({ scheme: 'bfv', N: 4096, plainBits: 20 }).ok, 'setup failed');
    const steps = [ins.encrypt(650)];
    while (steps.at(-1).budget > 0 && steps.length < 10) steps.push(ins.apply('square'));
    ins.free();
    const b = steps.map((x) => x.budget);
    assert(b.every((v, i) => i === 0 || v < b[i - 1] || v === 0) && b.at(-1) === 0, b.join());
    assert(steps.slice(0, -1).every((x) => x.wrong === 0) && steps.at(-1).wrong > 600, `wrong ${steps.map((x) => x.wrong)}`);
    return `budget ${b.join(' → ')} bits`;
  }],
  // ----- Lab 6: ZKP Studio -----
  ['ZK updates: encoding clips to 16 bits, and the public bounds match the circuits’ units', () => {
    const d = new Float64Array(650); d[0] = 100; d[1] = -100; d[2] = 0.5;
    const q = encodeUpdate(d);
    assert(q[0] === 65535 && q[1] === 0 && q[2] === 32768 + 2048, `${q.slice(0, 3)}`);
    assert(boundSq(5) === 419430400n && cQ(1) === 4096, 'bounds');
    assert(mirrorCheck('norm', encodeUpdate(new Float64Array(650).fill(0.1)), { B: 5 }).ok, '650 × 0.1 has length 2.55');
    assert(!mirrorCheck('maxabs', q, { c: 1 }).ok, 'a change of 100 must break c = 1');
  }],
  ['ZK circuits: the JavaScript mirror and the real circuits agree on every attack and both statements', async ({ digits, noirUpdate }) => {
    const { train } = splitDigits(parseDigits(digits));
    const { parts } = makePartition(train, 10, '0.5', 1);
    const params = { B: 5, c: 1 };
    let n = 0;
    for (const kind of ['honest', 'boost', 'concentrate', 'flip', 'labelflip']) {
      for (const [B, c] of [[5, 1], [3, 0.5]]) {
        const q = encodeUpdate(attackUpdate(kind, { global: zeros(64, 10), train, idx: parts[2], rng: makeRng(5), epochs: 2, lr: 0.5, params }));
        for (const st of ['norm', 'maxabs']) {
          const m = mirrorCheck(st, q, { B, c });
          let ok = true;
          try { await executeStatement(noirUpdate[st], st, q, { B, c }); } catch { ok = false; }
          assert(ok === m.ok, `${kind} ${st} B=${B} c=${c}: circuit ${ok}, mirror ${m.ok}`);
          n++;
        }
      }
    }
    return `${n} cases agree`;
  }],
  ['ZK circuits: both commit to the same update the same way, and the commitment changes with the update', async ({ noirUpdate }) => {
    const q = encodeUpdate(new Float64Array(650).fill(0.01));
    const a = await executeStatement(noirUpdate.norm, 'norm', q, { B: 5 });
    const b = await executeStatement(noirUpdate.maxabs, 'maxabs', q, { c: 1 });
    const q2 = q.slice(); q2[649] += 1;
    const c = await executeStatement(noirUpdate.norm, 'norm', q2, { B: 5 });
    assert(BigInt(a.commitment) === BigInt(b.commitment) && BigInt(a.commitment) !== BigInt(c.commitment), 'commitments wrong');
  }],
  ['Poisoning: a boosted reversal wrecks plain FedAvg; length proofs reject every attacker and no honest client', async ({ digits }) => {
    const { train, test } = splitDigits(parseDigits(digits));
    const { parts } = makePartition(train, 10, '0.5', 1);
    const run = (defence, attack = 'boost') => runPoisoned({ train, test, parts, attackers: new Set([3, 7]), attack, defence, params: { B: 5, c: 1 }, rounds: 6 });
    const none = (await run('none')).history.at(-1), norm = (await run('norm')).history;
    assert(none.accuracy < 0.3 && norm.at(-1).accuracy > 0.85, `accuracy ${none.accuracy} vs ${norm.at(-1).accuracy}`);
    assert(norm.every((h) => h.caught === 2 && h.wronglyRejected === 0), 'every round: both attackers caught, no honest client rejected');
    const conc = (await run('norm', 'concentrate')).history, concMax = (await run('maxabs', 'concentrate')).history;
    assert(conc.every((h) => h.caught === 0) && concMax.every((h) => h.caught === 2), 'concentrated push: passes the length proof, fails the per-weight proof');
    return `no check ${(none.accuracy * 100).toFixed(1)}%, length proof ${(norm.at(-1).accuracy * 100).toFixed(1)}%`;
  }],
  ['Poisoning: a quiet reversal and label flipping are as large as honest updates, so size proofs cannot see them', async ({ digits }) => {
    const { train } = splitDigits(parseDigits(digits));
    const { parts } = makePartition(train, 10, '0.5', 1);
    const opts = { global: zeros(64, 10), train, idx: parts[2], epochs: 2, lr: 0.5, params: { B: 5, c: 1 } };
    const size = (k) => { const q = encodeUpdate(attackUpdate(k, { ...opts, rng: makeRng(5) })); return [mirrorCheck('norm', q, opts.params).value, mirrorCheck('maxabs', q, opts.params).value]; };
    const [h, f, l] = ['honest', 'flip', 'labelflip'].map(size);
    assert(Math.abs(h[0] - f[0]) < 1e-9 && Math.abs(h[0] - l[0]) < 1e-3 && Math.abs(h[1] - l[1]) < 1e-3, `${h} ${f} ${l}`);
  }],
  // ----- Lab 7: Trade-off Explorer and Pipeline Builder -----
  ['Trade-offs: every score is between 0 and 5, and costs grow the way the labs measured', () => {
    for (const k of Object.keys(TECHS)) for (const sc of [{ n: 10, d: 650 }, { n: 10000, d: 10_000_000 }]) {
      const s = txScores(k, sc);
      assert(AXES.every((a) => s[a.id] >= 0 && s[a.id] <= 5), `${k} score out of range`);
    }
    const c = (k, n, d) => txCosts(k, { n, d, dropout: 0.1 });
    assert(c('secagg', 1000, 1000).serverMs / c('secagg', 100, 1000).serverMs > 80, 'SecAgg server cost should grow about n²');
    assert(c('secaggplus', 1000, 1000).serverMs / c('secaggplus', 100, 1000).serverMs < 20, 'SecAgg+ server cost should grow far slower');
    assert(Math.abs(c('ckks', 10, 650).upBytes - 393329) < 1 && c('ckks', 10, 4097).upBytes === 2 * 393329, 'CKKS ciphertext count');
    assert(c('paillier', 10, 650).upBytes === 8 * 512, 'Paillier packing');
  }],
  ['Pipeline: robust rules that must see updates conflict with hiding them, and the run refuses', () => {
    const cfg = { aggregator: 'secaggplus', dp: 'none', robust: 'median', zk: false };
    assert(checkConfig(cfg).errors.length === 1, 'conflict expected');
    assert(pipelineStack({ aggregator: 'secaggplus', dp: 'distributed', zk: true, robust: 'none' }).join() === 'tls,secagg,ddp,zknorm', 'stack mapping');
    assert(checkConfig({ aggregator: 'secagg', dp: 'central', robust: 'none', zk: false }).warnings.some((w) => /noise-free sum/.test(w)), 'central DP warning');
  }],
  ['Pipeline: real SecAgg+ training gives the same model as plain aggregation, with dropouts', async ({ digits }) => {
    const { train, test } = splitDigits(parseDigits(digits));
    const { parts } = makePartition(train, 20, '0.5', 1);
    const cfg = { ...HOSPITAL.fixed, aggregator: 'plain', dp: 'distributed', sigma: 2, clip: 1, zk: true, B: 5, robust: 'none', rounds: 4 };
    const a = (await runPipeline({ train, test, parts, cfg })).history;
    const b = (await runPipeline({ train, test, parts, cfg: { ...cfg, aggregator: 'secaggplus' } })).history;
    assert(a.map((h) => h.accuracy).join() === b.map((h) => h.accuracy).join(), `accuracies differ: ${a.map((h) => h.accuracy)} vs ${b.map((h) => h.accuracy)}`);
    assert(b.every((h) => h.dropped === 2 && h.caught === 2 && h.wronglyRejected === 0 && h.aggError < 1e-3), 'dropouts, catches or sum error wrong');
  }],
  ['Lab 7 challenge: the reference design scores 100; weaker designs lose exactly the right points', async ({ digits }) => {
    const { train, test } = splitDigits(parseDigits(digits));
    const { parts } = makePartition(train, 20, HOSPITAL.fixed.split, 1);
    const go = async (o) => {
      const cfg = { ...HOSPITAL.fixed, aggregator: 'plain', dp: 'none', sigma: 1.75, clip: 1, zk: false, B: 5, robust: 'none', rounds: 10, ...o };
      const res = await runPipeline({ train, test, parts, cfg });
      return scoreRun(cfg, res.history, res.coverage);
    };
    const best = await go({ aggregator: 'secaggplus', dp: 'distributed', zk: true });
    const central = await go({ aggregator: 'secaggplus', dp: 'central', zk: true });
    const plain = await go({});
    const lost = (r) => r.items.filter((i) => !i.ok).map((i) => i.id).join(',');
    assert(best.total === 100, `reference design scored ${best.total}: lost ${lost(best)}`);
    assert(lost(central) === 'dp' || lost(central) === 'dp,accuracy', `central DP lost ${lost(central)}`);
    assert(plain.total === 25 && lost(plain) === 'curious,trust,dp,poison,accuracy', `plain: ${plain.total}, lost ${lost(plain)}`);
    return `reference 100, central DP ${central.total}, no protection ${plain.total}`;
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

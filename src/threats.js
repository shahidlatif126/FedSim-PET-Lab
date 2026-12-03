// threats.js — the Threat Model Builder's knowledge: which privacy technique protects against
// which threat in federated learning, and why. Plain data plus small functions, so every claim
// can be tested and reviewed. Levels: 2 = protects, 1 = partly protects, 0 = does not protect.
//
// The assessments are deliberately simple teaching statements, each with its reason. They assume
// the standard form of each technique (e.g. Bonawitz-style secure aggregation, semi-honest MPC).

export const THREATS = [
  { id: 'curious', name: 'Curious server', desc: 'Follows the protocol but reads every update it receives, e.g. to reconstruct training images (FedSim Studio, Lab 5).' },
  { id: 'malicious', name: 'Malicious server', desc: 'Breaks the protocol: alters the aggregate, drops or replaces updates, or isolates one client to expose it.' },
  { id: 'collude', name: 'Colluding insiders', desc: 'A few clients, key holders or aggregation servers pool what they know (possibly with the server) to expose someone else.' },
  { id: 'poison', name: 'Poisoning clients', desc: 'Clients send crafted updates to plant a backdoor or wreck the model (FedSim Studio, Lab 3).' },
  { id: 'eaves', name: 'Eavesdropper', desc: 'Someone on the network captures messages between clients and servers.' },
  { id: 'outside', name: 'Outside model user', desc: 'Anyone who gets the final model probes it to learn about individual training records (membership or inversion attacks).' },
];

/** Cost profile per technique, 0 (none) to 3 (high): compute, communication, accuracy loss, extra trust needed. */
export const TECHNIQUES = [
  { id: 'tls', name: 'TLS (encrypted network)', short: 'TLS', cost: { compute: 0, comm: 0, accuracy: 0, trust: 0 } },
  { id: 'he', name: 'Homomorphic encryption (one key holder)', short: 'HE', cost: { compute: 3, comm: 2, accuracy: 0, trust: 1 } },
  { id: 'thhe', name: 'Threshold / multi-key HE', short: 'Threshold HE', cost: { compute: 3, comm: 3, accuracy: 0, trust: 0 } },
  { id: 'smpc', name: 'Secret sharing across servers (SMPC)', short: 'SMPC', cost: { compute: 1, comm: 3, accuracy: 0, trust: 2 } },
  { id: 'secagg', name: 'Secure aggregation (pairwise masks)', short: 'SecAgg', cost: { compute: 1, comm: 2, accuracy: 0, trust: 0 } },
  { id: 'cdp', name: 'Central differential privacy', short: 'Central DP', cost: { compute: 0, comm: 0, accuracy: 2, trust: 1 } },
  { id: 'ddp', name: 'Distributed differential privacy', short: 'Distributed DP', cost: { compute: 0, comm: 0, accuracy: 2, trust: 0 } },
  { id: 'ldp', name: 'Local differential privacy', short: 'Local DP', cost: { compute: 0, comm: 0, accuracy: 3, trust: 0 } },
  { id: 'zknorm', name: 'Zero-knowledge norm proofs', short: 'ZK norm proofs', cost: { compute: 3, comm: 1, accuracy: 0, trust: 0 } },
  { id: 'verif', name: 'Verifiable aggregation (ZK / commitments)', short: 'Verifiable agg.', cost: { compute: 3, comm: 1, accuracy: 0, trust: 0 } },
  { id: 'robust', name: 'Robust aggregation (median, Krum, trimmed mean)', short: 'Robust agg.', cost: { compute: 1, comm: 0, accuracy: 1, trust: 0 } },
];

/** Techniques that hide individual updates from the server. */
export const HIDING = ['he', 'thhe', 'smpc', 'secagg'];

const L = (level, note) => ({ level, note });

/** MATRIX[technique][threat] = { level, note } */
export const MATRIX = {
  tls: {
    curious: L(0, 'TLS ends at the server, which decrypts it and reads each update.'),
    malicious: L(0, 'TLS secures the channel, not what the server does with the data.'),
    collude: L(0, 'Insiders receive the messages legitimately, after TLS has done its job.'),
    poison: L(0, 'A poisoned update travels just as safely as an honest one.'),
    eaves: L(2, 'Every message is encrypted in transit, so a network observer sees only noise.'),
    outside: L(0, 'Does nothing about what the finished model reveals.'),
  },
  he: {
    curious: L(2, 'The server only adds ciphertexts; the secret key sits with a separate key holder.'),
    malicious: L(0, 'HE hides data but gives no integrity: the server can drop, replace or mis-add ciphertexts undetected.'),
    collude: L(0, 'If the key holder colludes with the server — or every client shares the key and one colludes — every update can be decrypted.'),
    poison: L(0, 'Encryption hides poisoned updates too, so nobody can inspect them.'),
    eaves: L(2, 'Updates travel as ciphertexts.'),
    outside: L(0, 'The decrypted model is exactly the unprotected model.'),
  },
  thhe: {
    curious: L(2, 'Decryption needs several key-share holders together, so the server alone reads nothing.'),
    malicious: L(0, 'Still no integrity: a server can alter ciphertexts or the aggregate.'),
    collude: L(1, 'Safe while fewer than the threshold of key-share holders collude.'),
    poison: L(0, 'Encrypted updates cannot be inspected for poisoning.'),
    eaves: L(2, 'Updates travel as ciphertexts.'),
    outside: L(0, 'The decrypted model is exactly the unprotected model.'),
  },
  smpc: {
    curious: L(2, 'Each aggregation server sees only random-looking shares.'),
    malicious: L(0, 'In the basic (semi-honest) form a server can alter its share sum undetected; malicious-secure MPC adds costly checks.'),
    collude: L(1, 'Safe while fewer than the threshold t of aggregation servers collude (Lab 2 of the spikes: t − 1 learn nothing).'),
    poison: L(0, 'Robust rules can in principle run inside MPC, but at a very high cost; the basic sum hides poisoned updates.'),
    eaves: L(1, 'One share is random, but someone capturing t shares of the same update rebuilds it: shares must travel over TLS.'),
    outside: L(0, 'The rebuilt sum gives exactly the unprotected model.'),
  },
  secagg: {
    curious: L(2, 'The server receives masked updates; the masks cancel only in the sum.'),
    malicious: L(1, 'The malicious-secure variant adds consistency checks, but a server can still lie about dropouts to shrink the group it unmasks.'),
    collude: L(1, 'Safe while fewer than the threshold of clients collude with the server.'),
    poison: L(0, 'The server sees only the sum, so it cannot inspect or filter individual updates.'),
    eaves: L(2, 'Masked updates look uniformly random; masks come from Diffie–Hellman key agreement.'),
    outside: L(0, 'The unmasked sum gives exactly the unprotected model.'),
  },
  cdp: {
    curious: L(0, 'The server adds the noise itself, so it sees every raw update first.'),
    malicious: L(0, 'A malicious server can simply skip the noise.'),
    collude: L(0, 'Updates reach the server unprotected.'),
    poison: L(1, 'The server clips every update, which limits how far one client can move the model; small backdoors can survive.'),
    eaves: L(0, 'Updates travel unprotected (unless TLS is used).'),
    outside: L(2, 'A formal (ε, δ) bound on what the released model reveals about any one client.'),
  },
  ddp: {
    curious: L(0, 'Each client adds only a small share of the noise, so one update alone is barely protected; it relies on secure aggregation to hide it.'),
    malicious: L(0, 'Noise gives no integrity: a server can still alter or drop updates.'),
    collude: L(0, 'Colluders who see an update see it with only a small share of the noise.'),
    poison: L(0, 'Clipping happens on the clients, and a poisoner simply skips it.'),
    eaves: L(0, 'Individual updates carry only a small amount of noise.'),
    outside: L(2, 'The noise shares add up to the full DP noise, so the released model carries an (ε, δ) guarantee.'),
  },
  ldp: {
    curious: L(1, 'Every update is noised before it leaves the client, but strong protection needs so much noise that accuracy drops sharply.'),
    malicious: L(0, 'Noise gives no integrity: a server can still alter or drop updates.'),
    collude: L(1, 'Colluders only ever see noisy updates, with the same accuracy trade-off.'),
    poison: L(0, 'Clipping happens on the clients, and a poisoner simply skips it.'),
    eaves: L(1, 'Captured updates are noisy, with the same accuracy trade-off.'),
    outside: L(2, 'The released model carries an (ε, δ) guarantee.'),
  },
  zknorm: {
    curious: L(0, 'A proof adds no secrecy on its own; combine it with HE, SMPC or SecAgg.'),
    malicious: L(0, 'Client proofs say nothing about what the server does.'),
    collude: L(0, 'A proof adds no secrecy: colluders see whatever the updates themselves reveal.'),
    poison: L(1, 'Updates larger than the bound are rejected even while hidden; small, targeted backdoors still fit inside the bound.'),
    eaves: L(0, 'Adds no secrecy: messages are only as protected as the channel they travel on.'),
    outside: L(0, 'Does nothing about the finished model.'),
  },
  verif: {
    curious: L(0, 'Adds no secrecy on its own.'),
    malicious: L(2, 'The server proves the aggregate is exactly the sum of the committed updates, so tampering is detected.'),
    collude: L(0, 'A proof adds no secrecy: colluders see whatever the updates themselves reveal.'),
    poison: L(0, 'Proves the sum is correct, not that the inputs are honest.'),
    eaves: L(0, 'Adds no secrecy: messages are only as protected as the channel they travel on.'),
    outside: L(0, 'Does nothing about the finished model.'),
  },
  robust: {
    curious: L(0, 'The server must read every update to compare them.'),
    malicious: L(0, 'The server runs the rule; nothing checks it.'),
    collude: L(0, 'Updates are visible to the server.'),
    poison: L(2, 'Filters out-of-line updates, as long as attackers stay a minority (FedSim Studio, Lab 3).'),
    eaves: L(0, 'Adds no secrecy: messages are only as protected as the channel they travel on.'),
    outside: L(0, 'Does nothing about the finished model.'),
  },
};

/** Pairs that cannot work together (hard conflicts) and pairs that need care (notes). */
export function stackWarnings(stack) {
  const has = (id) => stack.includes(id);
  const out = [];
  const hider = HIDING.find(has);
  if (has('robust') && hider) {
    out.push({ type: 'conflict', ids: ['robust', hider], text: `Robust aggregation must see every update, but ${short(hider)} hides them. Use ZK norm proofs to keep a poisoning check while updates stay hidden.` });
  }
  if (has('cdp') && hider) {
    out.push({ type: 'note', ids: ['cdp', hider], text: `With ${short(hider)}, the server still sees the noise-free sum before it adds the noise. Distributed DP (each client adds a share of the noise) closes that gap — FedSim Studio's privacy lab shows the same fix.` });
  }
  if (has('ddp') && !hider) {
    out.push({ type: 'note', ids: ['ddp'], text: 'Distributed DP gives each client only a small share of the noise. Without HE, SMPC or SecAgg hiding the individual updates, the server sees them almost unprotected.' });
  }
  if (has('he') && has('thhe')) {
    out.push({ type: 'note', ids: ['he', 'thhe'], text: 'Threshold HE already replaces single-key HE; using both adds cost but no protection.' });
  }
  if (has('ldp') && has('robust')) {
    out.push({ type: 'note', ids: ['ldp', 'robust'], text: 'Heavy local noise makes honest updates look like outliers, so robust aggregation filters less reliably.' });
  }
  if (has('smpc') && !has('tls')) {
    out.push({ type: 'note', ids: ['smpc'], text: 'Shares must travel over encrypted channels: an eavesdropper who captures t shares of one update can rebuild it. Add TLS.' });
  }
  if (has('zknorm') && !hider) {
    out.push({ type: 'note', ids: ['zknorm'], text: 'Without HE, SMPC or SecAgg the server can see updates and check their size directly; ZK proofs earn their cost when updates are hidden.' });
  }
  return out;
}

const short = (id) => TECHNIQUES.find((t) => t.id === id).short;

/** True if the stack contains a hard conflict. */
export const hasConflict = (stack) => stackWarnings(stack).some((w) => w.type === 'conflict');

/**
 * The protection a technique gives against a threat inside this stack. Two defences need the
 * server to see individual updates, so they stop working when another technique hides them:
 * robust aggregation, and the server-side clipping of central DP.
 */
export function effectiveLevel(tech, threat, stack) {
  const hidden = stack.some((id) => HIDING.includes(id));
  if (hidden && (tech === 'robust' || (tech === 'cdp' && threat === 'poison'))) return 0;
  return MATRIX[tech][threat].level;
}

/** For each threat: the best level any technique in the stack gives, and which techniques give it. */
export function coverage(stack) {
  const out = {};
  for (const th of THREATS) {
    let best = 0, by = [];
    for (const tech of stack) {
      const lv = effectiveLevel(tech, th.id, stack);
      if (lv > best) { best = lv; by = [tech]; } else if (lv === best && lv > 0) by.push(tech);
    }
    out[th.id] = { level: best, by };
  }
  return out;
}

/** Total cost of a stack, per dimension and overall. */
export function stackCost(stack) {
  const c = { compute: 0, comm: 0, accuracy: 0, trust: 0 };
  stack.forEach((id) => {
    const t = TECHNIQUES.find((x) => x.id === id);
    for (const k in c) c[k] += t.cost[k];
  });
  return { ...c, total: c.compute + c.comm + c.accuracy + c.trust };
}

/**
 * The suggested stack for the selected threats: conflict-free, protecting the threats in priority
 * order (the order of THREATS: a curious server first), then as cheap as possible, then with as
 * few techniques as possible. Searches all 2^11 stacks. Priority is strict: with levels 0–2,
 * weights 3^k make full protection of a higher threat outrank anything below it.
 */
export function suggestStack(threatIds) {
  const order = THREATS.map((t) => t.id).filter((id) => threatIds.includes(id));
  const ids = TECHNIQUES.map((t) => t.id);
  let best = null;
  for (let mask = 0; mask < 1 << ids.length; mask++) {
    const stack = ids.filter((_, i) => mask & (1 << i));
    if (hasConflict(stack)) continue;
    const cov = coverage(stack);
    const score = order.reduce((s, th, i) => s + cov[th].level * 3 ** (order.length - 1 - i), 0);
    const cost = stackCost(stack).total;
    if (!best || score > best.score || (score === best.score && (cost < best.cost || (cost === best.cost && stack.length < best.stack.length)))) {
      best = { stack, score, cost };
    }
  }
  return best.stack;
}

/** Ready-made scenarios for Lab 1. */
export const SCENARIOS = [
  {
    id: 'hospitals', name: 'Hospitals',
    desc: 'Eight hospitals train a diagnosis model on patient scans. A cloud company runs the server. Hospitals are reliable, but two of them share an owner, and the finished model will be published for researchers.',
    threats: ['curious', 'collude', 'eaves', 'outside'],
  },
  {
    id: 'phones', name: 'Phones',
    desc: 'A keyboard app learns next-word prediction from millions of phones. Phones drop out all the time, anyone can install the app (including attackers), and the model ships to every phone.',
    threats: ['curious', 'collude', 'poison', 'eaves', 'outside'],
  },
  {
    id: 'banks', name: 'Banks',
    desc: 'Five competing banks build a fraud-detection model through a third-party operator nobody fully trusts. A compromised bank could try to blind the model to its own fraud. The model stays private to the consortium.',
    threats: ['curious', 'malicious', 'collude', 'poison', 'eaves'],
  },
];

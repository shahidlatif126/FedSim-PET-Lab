// share-view.js — the SMPC Share Explorer (Lab 4): split a handwritten digit into shares, let
// parties collude, prove that too few shares fit any secret, and aggregate with dropouts.
import digitsUrl from '../data/digits.bin?url';
import { parseDigits } from '../data/digits.js';
import { split, rebuild, alternativeWorld, aggregateRound, needed, toGreys } from '../crypto/share-explorer.js';
import { formatBytes } from '../eventlog.js';

const CLIENTS = 5;

export function mountShareExplorer(root, { onEvents = () => {} } = {}) {
  const state = {
    scheme: 'shamir', n: 5, t: 3, digit: 3, variant: 0, fake: 7,
    colluders: new Set(), shares: null,
    onlineClients: new Set([1, 2, 3, 4, 5]), onlineParties: new Set([1, 2, 3, 4, 5]),
  };
  let samples = null; // samples[d] = list of images (pixel values 0–16) for digit d

  root.innerHTML = `
    <div class="intro">
      <h2>SMPC Share Explorer</h2>
      <p>Secret sharing splits a value into <em>shares</em> held by different parties. Each share on its own is pure noise; only
        enough of them together rebuild the secret. Here the secret is a real handwritten digit (8 × 8 pixels), split pixel by pixel.</p>
    </div>
    <div class="controls">
      <div><span class="ctl-label">Scheme</span><div class="seg" id="sx-scheme"><button data-s="additive">Additive (all n needed)</button><button data-s="shamir" class="on">Shamir (any t of n)</button></div></div>
      <label>Parties n <input id="sx-n" type="range" min="3" max="10" value="5" /><span class="range-val" id="sx-n-val">5</span></label>
      <label id="sx-t-wrap">Threshold t <input id="sx-t" type="range" min="2" max="5" value="3" /><span class="range-val" id="sx-t-val">3</span></label>
      <div><span class="ctl-label">Secret digit</span><div class="digit-pick" id="sx-digit">${Array.from({ length: 10 }, (_, d) => `<button data-d="${d}">${d}</button>`).join('')}</div></div>
      <button class="secondary" id="sx-variant">Another handwriting</button>
    </div>
    <p class="hint" id="sx-summary"></p>

    <div class="tm-box sx-block">
      <h3>1 · Split</h3>
      <div class="split-row"><figure class="secret">${'<div id="sx-secret"></div>'}<figcaption>The secret</figcaption></figure>
        <div class="split-arrow">→</div><div class="share-row" id="sx-shares"></div></div>
      <p class="hint">Every share is uniformly random: it would look exactly like this whatever the digit was. Click shares to make those parties collude.</p>
    </div>

    <div class="tm-box sx-block">
      <h3>2 · Collude</h3>
      <div class="collude-grid">
        <div><div id="sx-ring"></div>
          <div class="ring-buttons"><button class="secondary small" id="sx-few">Collude: one too few</button><button class="secondary small" id="sx-enough">Collude: just enough</button><button class="secondary small" id="sx-none">Clear</button></div></div>
        <div><h4>What the colluders rebuild</h4><div id="sx-rebuilt"></div><p id="sx-verdict" class="verdict-line"></p></div>
        <div id="sx-fake-box"></div>
      </div>
    </div>

    <div class="tm-box sx-block">
      <h3>3 · Aggregate, with dropouts</h3>
      <p class="hint">Five clients share their digits with the parties. Each party adds up the shares it received and sends only that sum to the
        server, which rebuilds the <strong>sum</strong> of all digits, shown below as their average. Click a client or a party to take it offline.</p>
      <div class="agg-grid">
        <div><h4>Clients</h4><div class="client-row" id="sx-clients"></div>
          <h4>Aggregation parties</h4><div class="chips" id="sx-parties"></div></div>
        <div><h4>What the server rebuilds</h4><div id="sx-agg"></div></div>
      </div>
      <h4>Who sends what to whom <small>(bytes in one round)</small></h4>
      <div class="table-wrap" id="sx-traffic"></div>
      <button class="secondary" id="sx-log">Show this round in the message log</button>
    </div>`;

  const $ = (id) => root.querySelector(`#${id}`);

  fetch(digitsUrl).then((r) => r.arrayBuffer()).then((buf) => {
    const data = parseDigits(new Uint8Array(buf));
    samples = Array.from({ length: 10 }, () => []);
    data.x.forEach((x, i) => samples[data.y[i]].push(Array.from(x, (v) => Math.round(v * 16))));
    resplit();
  });

  const cfg = () => ({ scheme: state.scheme, n: state.n, t: state.scheme === 'additive' ? state.n : state.t });
  const secretOf = (digit, variant = 0) => samples[digit][variant % samples[digit].length];
  const clientDigits = () => [0, 1, 2, 3, 4].map((c) => (c * 2 + 1) % 10);

  function resplit() {
    if (!samples) return;
    state.shares = split(secretOf(state.digit, state.variant), cfg());
    state.colluders = new Set([...state.colluders].filter((p) => p <= state.n));
    state.onlineParties = new Set([...state.onlineParties].filter((p) => p <= state.n));
    for (let p = 1; p <= state.n; p++) if (!state.prevN || p > state.prevN) state.onlineParties.add(p);
    state.prevN = state.n;
    render();
  }

  // ---------- controls ----------
  root.querySelector('#sx-scheme').addEventListener('click', (ev) => {
    const b = ev.target.closest('button');
    if (!b) return;
    state.scheme = b.dataset.s;
    root.querySelectorAll('#sx-scheme button').forEach((x) => x.classList.toggle('on', x === b));
    state.colluders.clear();
    resplit();
  });
  $('sx-n').addEventListener('input', () => {
    state.n = Number($('sx-n').value);
    $('sx-t').max = String(state.n);
    if (state.t > state.n) state.t = state.n;
    $('sx-t').value = String(state.t);
    resplit();
  });
  $('sx-t').addEventListener('input', () => { state.t = Number($('sx-t').value); resplit(); });
  $('sx-digit').addEventListener('click', (ev) => {
    const b = ev.target.closest('button');
    if (!b) return;
    state.digit = Number(b.dataset.d);
    state.variant = 0;
    if (state.fake === state.digit) state.fake = (state.digit + 4) % 10;
    resplit();
  });
  $('sx-variant').addEventListener('click', () => { state.variant += 1; resplit(); });

  const toggleColluder = (p) => { state.colluders.has(p) ? state.colluders.delete(p) : state.colluders.add(p); render(); };
  $('sx-shares').addEventListener('click', (ev) => { const f = ev.target.closest('[data-p]'); if (f) toggleColluder(Number(f.dataset.p)); });
  $('sx-ring').addEventListener('click', (ev) => { const g = ev.target.closest('[data-p]'); if (g) toggleColluder(Number(g.dataset.p)); });
  $('sx-few').addEventListener('click', () => { state.colluders = new Set(range(needed(cfg()) - 1)); render(); });
  $('sx-enough').addEventListener('click', () => { state.colluders = new Set(range(needed(cfg()))); render(); });
  $('sx-none').addEventListener('click', () => { state.colluders.clear(); render(); });
  $('sx-fake-box').addEventListener('click', (ev) => {
    const b = ev.target.closest('button[data-f]');
    if (b) { state.fake = Number(b.dataset.f); render(); }
  });
  $('sx-clients').addEventListener('click', (ev) => {
    const f = ev.target.closest('[data-c]');
    if (!f) return;
    const c = Number(f.dataset.c);
    state.onlineClients.has(c) ? state.onlineClients.delete(c) : state.onlineClients.add(c);
    render();
  });
  $('sx-parties').addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-p]');
    if (!b) return;
    const p = Number(b.dataset.p);
    state.onlineParties.has(p) ? state.onlineParties.delete(p) : state.onlineParties.add(p);
    render();
  });
  $('sx-log').addEventListener('click', () => {
    const r = lastRound;
    if (!r) return;
    const technique = state.scheme === 'additive' ? 'additive' : 'shamir';
    const events = [];
    r.included.forEach((c) => {
      for (let p = 1; p <= state.n; p++) {
        events.push({ from: `client-${c}`, to: `party-${p}`, kind: 'share', technique, label: `share ${p} of Δ${c}`, bytes: r.plainBytesPerClient, readableBy: [], secretGroup: `Δ${c}`, threshold: r.need });
      }
    });
    r.alive.forEach((p) => events.push({ from: `party-${p}`, to: 'server', kind: 'share', technique, label: `sum held by party ${p}`, bytes: r.plainBytesPerClient, readableBy: [], secretGroup: 'ΣΔ', threshold: r.need }));
    if (r.ok) events.push({ from: 'server', to: 'server', kind: 'result', technique, label: 'ΣΔ rebuilt', bytes: 0, readableBy: ['server'] });
    onEvents(events);
    $('sx-log').textContent = `Added ${events.length} messages to the log below`;
    setTimeout(() => { $('sx-log').textContent = 'Show this round in the message log'; }, 2500);
  });

  // ---------- rendering ----------
  let lastRound = null;
  function render() {
    if (!samples || !state.shares) return;
    const c = cfg(), need = needed(c);
    $('sx-t-wrap').hidden = state.scheme === 'additive';
    $('sx-n-val').textContent = state.n;
    $('sx-t-val').textContent = state.t;
    root.querySelectorAll('#sx-digit button').forEach((b) => b.classList.toggle('on', Number(b.dataset.d) === state.digit));
    $('sx-summary').innerHTML = state.scheme === 'additive'
      ? `Additive sharing with ${state.n} parties: all ${state.n} are needed to rebuild. It survives up to <b>${state.n - 1}</b> colluders but <b>no</b> dropouts.`
      : `Shamir sharing with n = ${state.n}, t = ${state.t}: it survives up to <b>${state.t - 1}</b> colluding part${state.t - 1 === 1 ? 'y' : 'ies'} and up to <b>${state.n - state.t}</b> dropped part${state.n - state.t === 1 ? 'y' : 'ies'}. Raising t buys privacy and costs dropout tolerance.`;

    const secret = secretOf(state.digit, state.variant);
    $('sx-secret').innerHTML = img(toGreys(secret), 12);
    $('sx-shares').innerHTML = state.shares.map((s, i) => `<figure class="share ${state.colluders.has(i + 1) ? 'colluding' : ''}" data-p="${i + 1}">${img(toGreys(s), 7)}<figcaption>Party ${i + 1}</figcaption></figure>`).join('');

    // ring
    const ids = [...state.colluders].sort((a, b) => a - b);
    $('sx-ring').innerHTML = ringSvg(state.n, state.colluders, need);
    const r = rebuild(state.shares, ids, c);
    if (!r) {
      $('sx-rebuilt').innerHTML = `<div class="empty-img">${img(new Array(64).fill(235), 10)}</div>`;
      $('sx-verdict').className = 'verdict-line';
      $('sx-verdict').textContent = 'Pick colluding parties on the ring or by clicking their shares.';
      $('sx-fake-box').innerHTML = '';
    } else {
      $('sx-rebuilt').innerHTML = img(toGreys(r.values), 10);
      $('sx-verdict').className = `verdict-line ${r.enough ? 'bad' : 'good'}`;
      $('sx-verdict').textContent = r.enough
        ? `${ids.length} of ${need} needed: the colluders rebuild the digit exactly. The secret is exposed.`
        : `${ids.length} of ${need} needed: what they rebuild is noise. They learn nothing.`;
      if (!r.enough) {
        const alt = alternativeWorld(state.shares, ids, secretOf(state.fake), c);
        const all = range(state.n);
        const altSecret = rebuild(alt, all, c).values;
        const agrees = ids.every((p) => alt[p - 1].every((v, j) => v === state.shares[p - 1][j]));
        $('sx-fake-box').innerHTML = `<h4>Could the secret be another digit?</h4>
          <div class="digit-pick small">${Array.from({ length: 10 }, (_, d) => `<button data-f="${d}" class="${d === state.fake ? 'on' : ''}">${d}</button>`).join('')}</div>
          <div class="fake-row">${img(toGreys(altSecret), 8)}<p class="hint">If the secret had been this <b>${state.fake}</b>, the colluders' ${ids.length} share${ids.length === 1 ? '' : 's'} could be <b>exactly the same</b>
          ${agrees ? '(checked: every share they hold matches)' : ''}. Their shares fit every possible secret equally well, so they reveal nothing about it.</p></div>`;
      } else {
        $('sx-fake-box').innerHTML = `<h4>Could the secret be another digit?</h4><p class="hint">No: with ${need} shares the polynomial${state.scheme === 'additive' ? ' (here, the sum)' : ''} is fixed, so only one secret fits.</p>`;
      }
    }

    // aggregation
    const digits = clientDigits();
    const clients = digits.map((d, i) => secretOf(d, i));
    lastRound = aggregateRound(clients, c, state.onlineClients, state.onlineParties);
    $('sx-clients').innerHTML = clients.map((s, i) => `<figure class="client ${state.onlineClients.has(i + 1) ? '' : 'offline'}" data-c="${i + 1}">${img(toGreys(s), 6)}<figcaption>Client ${i + 1}${state.onlineClients.has(i + 1) ? '' : ' · offline'}</figcaption></figure>`).join('');
    $('sx-parties').innerHTML = range(state.n).map((p) => `<button class="chip ${state.onlineParties.has(p) ? 'on' : 'off'}" data-p="${p}">Party ${p}${state.onlineParties.has(p) ? '' : ' ✕'}</button>`).join('');
    const R = lastRound;
    if (R.ok) {
      const avg = Array.from(R.sum, (v) => v / R.included.length);
      $('sx-agg').innerHTML = `<div class="fake-row">${img(toGreys(avg), 10)}<div><p class="verdict-line good">Sum rebuilt from part${R.used.length === 1 ? 'y' : 'ies'} ${R.used.join(', ')}</p>
        <p class="hint">The average of client${R.included.length === 1 ? '' : 's'} ${R.included.join(', ')}: a blend of their digits, not any single one.
        ${R.alive.length > R.need ? `${R.alive.length - R.need} more part${R.alive.length - R.need === 1 ? 'y' : 'ies'} could still drop out.` : 'No further party may drop out.'}</p></div></div>`;
    } else {
      $('sx-agg').innerHTML = `<p class="verdict-line bad">${R.reason}</p>`;
    }
    const cell = (v) => `<td class="num" style="background:${v ? '#cce3fd' : '#f6f8fb'}">${v ? formatBytes(v) : '—'}</td>`;
    $('sx-traffic').innerHTML = `<table class="heat"><thead><tr><th></th>${range(state.n).map((p) => `<th class="num">Party ${p}${state.onlineParties.has(p) ? '' : ' ✕'}</th>`).join('')}<th class="num">Total sent</th></tr></thead><tbody>
      ${R.traffic.map((row, i) => `<tr><th>Client ${i + 1}</th>${row.map(cell).join('')}<td class="num"><b>${formatBytes(row.reduce((a, b) => a + b, 0))}</b></td></tr>`).join('')}
      <tr><th>Party → server</th>${R.toServer.map(cell).join('')}<td class="num"><b>${formatBytes(R.toServer.reduce((a, b) => a + b, 0))}</b></td></tr></tbody></table>
      <p class="hint">Each client sends ${state.n} shares of ${formatBytes(R.plainBytesPerClient)}: ${formatBytes(R.bytesPerClient)}, ${state.n}× its plain update. Shares sent to an offline party are simply lost.</p>`;
  }
}

const range = (k) => Array.from({ length: Math.max(0, k) }, (_, i) => i + 1);

/** 8 × 8 grey levels as an SVG image. */
function img(greys, cell) {
  const s = 8 * cell;
  const rects = Array.from(greys, (g, i) => `<rect x="${(i % 8) * cell}" y="${Math.floor(i / 8) * cell}" width="${cell}" height="${cell}" fill="rgb(${g},${g},${g})"/>`).join('');
  return `<svg class="px" width="${s}" height="${s}" viewBox="0 0 ${s} ${s}" role="img" aria-label="8 by 8 image">${rects}</svg>`;
}

/** n parties on a ring; colluders filled red; the count needed in the middle. */
function ringSvg(n, colluders, need) {
  const R = 78, cx = 110, cy = 105;
  const k = colluders.size, enough = k >= need;
  const nodes = range(n).map((p) => {
    const a = (2 * Math.PI * (p - 1)) / n - Math.PI / 2;
    const x = cx + R * Math.cos(a), y = cy + R * Math.sin(a), on = colluders.has(p);
    return `<g data-p="${p}" class="ring-node"><circle cx="${x}" cy="${y}" r="17" class="${on ? 'on' : ''}"/><text x="${x}" y="${y + 4}" text-anchor="middle">P${p}</text></g>`;
  }).join('');
  return `<svg width="220" height="210" viewBox="0 0 220 210" role="img" aria-label="Threshold ring">
    <circle cx="${cx}" cy="${cy}" r="${R}" class="ring"/>${nodes}
    <text x="${cx}" y="${cy - 4}" text-anchor="middle" class="ring-count ${enough ? 'bad' : ''}">${k} / ${need}</text>
    <text x="${cx}" y="${cy + 14}" text-anchor="middle" class="ring-sub">colluding / needed</text></svg>`;
}

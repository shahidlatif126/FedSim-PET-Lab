// playground-view.js — the Protocol Playground: replay one protection round message by message
// and see it through any party's eyes.
import { EventLog, canRead, formatBytes } from '../eventlog.js';
import { layoutSequence, partyLabel } from '../sequence.js';
import { glyphUpdates, clientDigit } from '../data/glyphs.js';
import { plainAggregate } from '../crypto/plain-agg.js';
import { heWorker, smpcWorker, zkWorker, runWorker, zkErrorText } from './workers.js';

const CLIENTS = 4;
const PROTOCOLS = {
  plain: { name: 'No protection (plain FedAvg)', blurb: 'Clients send their updates in the clear. The baseline every technique is measured against.' },
  paillier: { name: 'Paillier homomorphic encryption', blurb: 'A key holder publishes a public key; clients send ciphertexts; the server adds them blind; only the key holder can decrypt.' },
  ckks: { name: 'CKKS homomorphic encryption', blurb: 'Same flow as Paillier, with Microsoft SEAL’s CKKS scheme: real numbers, thousands per ciphertext.' },
  shamir: { name: 'Shamir secret sharing (5 parties, t = 3)', blurb: 'Each client splits its update into 5 shares, one per aggregation party. Any 3 shares rebuild a value; 2 reveal nothing. One party drops out.' },
  zk: { name: 'Zero-knowledge norm proof', blurb: 'Client 1 commits to its update and proves its size is within the bound. Client 2 has an oversized update and cannot produce a proof.' },
};
const KIND_COLOUR = { plaintext: '#b26a00', result: '#b26a00', ciphertext: '#005ab2', share: '#087583', masked: '#087583', proof: '#5b2a9a', commitment: '#5b2a9a', key: '#47515e' };
const KIND_NOTE = {
  plaintext: 'The real values. The client’s digit is plain to see: this is what gradient-inversion attacks exploit.',
  result: 'The aggregate: what the server is meant to learn. The digits blur into an average.',
  ciphertext: 'Ciphertext bytes. Without the secret key they are indistinguishable from random noise.',
  share: 'One share is uniformly random on its own. Only enough shares of the same secret together reveal it.',
  masked: 'A masked update: random-looking until the masks cancel in the sum.',
  proof: 'Proof bytes. They convince the verifier of the statement and reveal nothing about the update.',
  commitment: 'A hash of the update: it binds the client to one update without revealing it.',
  key: 'A public key: meant to be seen by everyone.',
};

export function mountPlayground(root) {
  const state = { protocol: 'plain', log: new EventLog(), cursor: -1, selected: -1, coalition: new Set(), tls: false, timer: null, speed: 600 };

  root.innerHTML = `
    <div class="intro">
      <h2>Protocol Playground</h2>
      <p>Run one aggregation round with four clients and step through it message by message. Each client's update carries a
        digit, standing in for what a real update leaks. Tick parties in the <strong>attacker's view</strong> to see what they could read on
        their own or by colluding; everything they cannot read turns grey.</p>
    </div>
    <div class="controls">
      <label>Protocol <select id="pg-proto">${Object.entries(PROTOCOLS).map(([k, p]) => `<option value="${k}">${p.name}</option>`).join('')}</select></label>
      <button class="run" id="pg-run">Run a round</button>
    </div>
    <p class="hint" id="pg-blurb"></p>
    <div class="status" id="pg-status"></div>
    <div id="pg-body" hidden>
      <div class="pg-bar">
        <div class="replay">
          <button class="secondary" id="pg-first" title="First message">⏮</button>
          <button class="secondary" id="pg-prev" title="Previous message">◀</button>
          <button class="secondary play" id="pg-play" title="Play">▶ Play</button>
          <button class="secondary" id="pg-next" title="Next message">▶</button>
          <button class="secondary" id="pg-last" title="Show all">⏭</button>
          <select id="pg-speed" title="Replay speed"><option value="1400">Slow (lecture)</option><option value="600" selected>Normal</option><option value="150">Fast</option></select>
          <span class="pos" id="pg-pos"></span>
        </div>
        <label class="tls"><input type="checkbox" id="pg-tls" /> Network encrypted with TLS</label>
      </div>
      <div class="attacker"><span>Attacker's view:</span><div class="chips" id="pg-coalition"></div><button class="secondary small" id="pg-nobody">Clear</button></div>
      <div class="pg-summary" id="pg-summary"></div>
      <div class="pg-main">
        <div class="pg-chart" id="pg-chart"></div>
        <aside class="inspector" id="pg-inspector"></aside>
      </div>
    </div>`;

  const $ = (id) => root.querySelector(`#${id}`);
  const showBlurb = () => { $('pg-blurb').textContent = PROTOCOLS[$('pg-proto').value].blurb; };
  $('pg-proto').addEventListener('change', showBlurb);
  showBlurb();

  $('pg-run').addEventListener('click', async () => {
    stop();
    const protocol = $('pg-proto').value;
    const log = new EventLog();
    log.startRun();
    const updates = glyphUpdates(CLIENTS, 7);
    const plainUpdates = updates.map((u) => Array.from(u));
    const onEvent = (e) => log.add(e);
    const opts = { statusEl: $('pg-status'), button: $('pg-run'), onEvent };
    try {
      $('pg-status').className = 'status';
      $('pg-status').textContent = 'Running…';
      if (protocol === 'plain') { await plainAggregate(updates, { onEvent }); $('pg-status').textContent = ''; }
      else if (protocol === 'paillier') await runWorker(heWorker, { scheme: 'paillier', clients: CLIENTS, d: 64, keyBits: 2048, updates: plainUpdates }, opts);
      else if (protocol === 'ckks') await runWorker(heWorker, { scheme: 'ckks', clients: CLIENTS, d: 64, polyDegree: 8192, updates: plainUpdates }, opts);
      else if (protocol === 'shamir') await runWorker(smpcWorker, { clients: CLIENTS, d: 64, n: 5, t: 3, dropouts: 1, updates: plainUpdates }, opts);
      else await runWorker(zkWorker, { bound: 0.2, cheatFactor: 10, values: plainUpdates[0] }, opts);
    } catch (err) {
      $('pg-status').className = 'status error';
      $('pg-status').textContent = protocol === 'zk' ? zkErrorText(err) : err.message;
      if (!log.events.length) return;
    }
    Object.assign(state, { protocol, log, cursor: 0, selected: 0, coalition: new Set() });
    $('pg-body').hidden = false;
    buildCoalitionChips();
    render();
  });

  // replay controls
  const go = (i) => { state.cursor = Math.max(0, Math.min(state.log.events.length - 1, i)); state.selected = state.cursor; render(); };
  $('pg-first').addEventListener('click', () => { stop(); go(0); });
  $('pg-prev').addEventListener('click', () => { stop(); go(state.cursor - 1); });
  $('pg-next').addEventListener('click', () => { stop(); go(state.cursor + 1); });
  $('pg-last').addEventListener('click', () => { stop(); go(state.log.events.length - 1); });
  $('pg-speed').addEventListener('change', () => { state.speed = Number($('pg-speed').value); if (state.timer) { stop(); play(); } });
  $('pg-play').addEventListener('click', () => (state.timer ? stop() : play()));
  function play() {
    if (state.cursor >= state.log.events.length - 1) go(0);
    state.timer = setInterval(() => {
      if (state.cursor >= state.log.events.length - 1) return stop();
      go(state.cursor + 1);
    }, state.speed);
    $('pg-play').textContent = '⏸ Pause';
  }
  function stop() {
    clearInterval(state.timer);
    state.timer = null;
    $('pg-play').textContent = '▶ Play';
  }

  $('pg-tls').addEventListener('change', () => { state.tls = $('pg-tls').checked; render(); });
  $('pg-nobody').addEventListener('click', () => { state.coalition.clear(); render(); });
  $('pg-coalition').addEventListener('click', (ev) => {
    const b = ev.target.closest('button.chip');
    if (!b) return;
    const p = b.dataset.party;
    state.coalition.has(p) ? state.coalition.delete(p) : state.coalition.add(p);
    render();
  });
  $('pg-chart').addEventListener('click', (ev) => {
    const g = ev.target.closest('[data-row]');
    if (!g) return;
    state.selected = Number(g.dataset.row);
    render();
  });

  function buildCoalitionChips() {
    const { lanes } = layoutSequence(state.log.events);
    const parties = [...lanes.map((l) => l.name), 'eavesdropper'];
    $('pg-coalition').innerHTML = parties.map((p) => `<button class="chip" data-party="${p}">${partyLabel(p)}</button>`).join('');
  }

  function render() {
    const events = state.log.events;
    const shown = events.slice(0, state.cursor + 1);
    const opts = { tls: state.tls };
    const viewing = state.coalition.size > 0;
    const readable = shown.map((e) => !viewing || canRead(e, state.coalition, shown, opts));
    root.querySelectorAll('#pg-coalition .chip').forEach((b) => b.classList.toggle('on', state.coalition.has(b.dataset.party)));
    $('pg-pos').textContent = `message ${state.cursor + 1} of ${events.length}`;
    renderChart(events, readable);
    renderSummary(shown, readable, viewing);
    renderInspector(events[state.selected], shown, opts, viewing);
  }

  function renderChart(events, readable) {
    const L = layoutSequence(events, { minWidth: Math.max(560, $('pg-chart').clientWidth - 4), laneGap: 72 });
    const headW = Math.min(92, (L.lanes.length > 1 ? L.lanes[1].x - L.lanes[0].x : 92) - 8);
    const lanes = L.lanes.map((l) => `
      <line x1="${l.x}" x2="${l.x}" y1="40" y2="${L.height - 10}" class="lifeline"/>
      <rect x="${l.x - headW / 2}" y="8" width="${headW}" height="26" rx="6" class="lane-head ${state.coalition.has(l.name) ? 'in-coalition' : ''}"/>
      <text x="${l.x}" y="25" text-anchor="middle" class="lane-name">${partyLabel(l.name)}</text>`).join('');
    const rows = L.rows.map((r) => {
      const e = events[r.index];
      if (r.index > state.cursor) return '';
      const colour = readable[r.index] ? KIND_COLOUR[e.kind] : '#c3cad3';
      const cls = `msg ${readable[r.index] ? '' : 'grey'} ${r.index === state.selected ? 'selected' : ''} ${r.index === state.cursor ? 'current' : ''}`;
      const label = `${e.label}${e.bytes ? ` · ${formatBytes(e.bytes)}` : ''}`;
      let shape;
      if (r.self) {
        shape = `<rect x="${r.x1 - 6}" y="${r.y - 9}" width="12" height="18" rx="3" fill="${colour}"/>
          ${r.x1 > L.width * 0.6
            ? `<text x="${r.x1 - 12}" y="${r.y + 4}" text-anchor="end" class="msg-label" fill="${colour}">${esc(label)}</text>`
            : `<text x="${r.x1 + 12}" y="${r.y + 4}" class="msg-label" fill="${colour}">${esc(label)}</text>`}`;
      } else {
        const dir = r.x2 > r.x1 ? 1 : -1;
        const heads = (r.targets || [r.x2]).map((x) => `<path d="M${x} ${r.y} l${-8 * dir} -5 v10 z" fill="${colour}"/>`).join('');
        const mid = (r.x1 + r.x2) / 2;
        shape = `<line x1="${r.x1}" x2="${r.x2}" y1="${r.y}" y2="${r.y}" stroke="${colour}" stroke-width="2" ${e.kind === 'share' || e.kind === 'masked' ? 'stroke-dasharray="5 3"' : ''}/>${heads}
          <text x="${mid}" y="${r.y - 6}" text-anchor="middle" class="msg-label" fill="${colour}">${esc(label)}</text>`;
      }
      const eye = state.coalition.size && readable[r.index] ? `<circle cx="12" cy="${r.y}" r="5" class="eye-dot"><title>readable by the chosen view</title></circle>` : '';
      return `<g class="${cls}" data-row="${r.index}"><rect x="0" y="${r.y - 17}" width="${L.width}" height="34" class="row-hit"/>${shape}${eye}</g>`;
    }).join('');
    $('pg-chart').innerHTML = `<svg width="${L.width}" height="${L.height}" viewBox="0 0 ${L.width} ${L.height}" role="img" aria-label="Message sequence chart">${lanes}${rows}</svg>`;
    const cur = $('pg-chart').querySelector('.current');
    if (cur && state.timer) cur.scrollIntoView({ block: 'nearest' });
  }

  function renderSummary(shown, readable, viewing) {
    if (!viewing) {
      $('pg-summary').innerHTML = '<span class="pill">Tick one or more parties above to see the round through their eyes.</span>';
      return;
    }
    const n = readable.filter(Boolean).length;
    const exposed = new Set();
    shown.forEach((e, i) => {
      if (readable[i] && e.from.startsWith('client-') && !state.coalition.has(e.from) && ['plaintext', 'ciphertext', 'share', 'masked'].includes(e.kind)) exposed.add(e.from);
    });
    const who = [...state.coalition].map(partyLabel).join(' + ');
    const list = [...exposed].sort().map((c) => `${partyLabel(c)} (digit ${clientDigit(Number(c.slice(7)) - 1)})`).join(', ');
    $('pg-summary').innerHTML = `<span class="pill"><span class="dot"></span> ${who} can read ${n} of ${shown.length} messages so far</span>`
      + (exposed.size
        ? `<span class="pill bad">Individual updates exposed: ${list}</span>`
        : '<span class="pill good">No other client’s individual update is exposed</span>');
  }

  function renderInspector(e, shown, opts, viewing) {
    if (!e) { $('pg-inspector').innerHTML = ''; return; }
    const readBy = e.readableBy.length ? e.readableBy.map((p) => (p === 'everyone' ? 'everyone (public)' : partyLabel(p))).join(', ') : 'nobody on their own';
    const group = e.secretGroup ? `<p><strong>Piece of a secret:</strong> any ${e.threshold} pieces of ${e.secretGroup} together reveal it.</p>` : '';
    const verdict = viewing
      ? `<p class="verdict-line ${canRead(e, state.coalition, shown, opts) ? 'bad' : 'good'}">${[...state.coalition].map(partyLabel).join(' + ')} ${canRead(e, state.coalition, shown, opts) ? 'can read this' : 'cannot read this'}${state.selected > state.cursor ? ' (not sent yet)' : ''}</p>`
      : '';
    $('pg-inspector').innerHTML = `
      <h3>Message ${state.selected + 1}</h3>
      <p class="insp-label">${esc(e.label)}</p>
      <p>${partyLabel(e.from)} → ${e.to === 'all-clients' ? 'all clients' : partyLabel(e.to)}</p>
      <p><span class="kind kind-${e.kind}">${e.kind}</span> · ${e.technique === 'none' ? 'no protection' : e.technique} · ${formatBytes(e.bytes)}</p>
      <p><strong>Readable by:</strong> ${readBy}</p>${group}${verdict}
      ${e.preview && e.preview.length ? `<div class="preview">${previewSvg(e.preview)}</div><p class="hint">${KIND_NOTE[e.kind]}</p>` : '<p class="hint">No content to show for this message.</p>'}`;
  }
}

/** 64 bytes as an 8 × 8 grey-level picture. */
function previewSvg(bytes) {
  const cells = Array.from(bytes, (v, i) => `<rect x="${(i % 8) * 18}" y="${Math.floor(i / 8) * 18}" width="18" height="18" fill="rgb(${v},${v},${v})"/>`).join('');
  return `<svg width="144" height="144" viewBox="0 0 144 144" role="img" aria-label="Message bytes as an image">${cells}</svg>`;
}

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);

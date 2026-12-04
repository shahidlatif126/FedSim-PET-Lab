// studio-view.js — the ZKP Studio (Lab 6): prove statements about a whole hidden model update,
// try cheating clients, and see whether proofs stop poisoning that secure aggregation would hide.
import normSource from '../../circuits/update_norm/src/main.nr?raw';
import maxSource from '../../circuits/update_maxabs/src/main.nr?raw';
import { STATEMENTS } from '../crypto/zk-update.js';
import { ATTACKS, DEFENCES } from '../fl/poison.js';
import { formatBytes } from '../eventlog.js';
import { renderLineChart, legendHtml, SERIES_COLOURS, SERIES_SHAPES } from './linechart.js';
import { poisonWorker, runWorker, zkErrorText } from './workers.js';

const SOURCES = { norm: normSource, maxabs: maxSource };
const GALLERY = [
  ['honest', 'Honest client', 'Trains normally and proves the truth.'],
  ['boost', ATTACKS.boost.name, 'Reverses its update and multiplies it by 10.'],
  ['concentrate', ATTACKS.concentrate.name, 'Packs its whole length budget into six weights.'],
  ['flip', ATTACKS.flip.name, 'Reverses its update at the normal size.'],
  ['labelflip', ATTACKS.labelflip.name, 'Trains on wrong labels: its update is as large as an honest one.'],
  ['forged', 'Forged proof', 'Honest update, but alters the proof bytes.'],
  ['loose', 'Loose bound', 'Proves a bound 10 times weaker than required.'],
  ['borrowed', 'Borrowed proof', 'Sends a valid proof for someone else’s update.'],
];
const PROOF_ONLY = new Set(['forged', 'loose', 'borrowed']);
const fmtMs = (ms) => (ms < 1000 ? `${ms.toFixed(0)} ms` : `${(ms / 1000).toFixed(2)} s`);

class StudioClient {
  constructor() {
    this.worker = new Worker(new URL('../workers/zkstudio.worker.js', import.meta.url), { type: 'module' });
    this.pending = new Map();
    this.next = 1;
    this.worker.onmessage = ({ data }) => {
      const p = this.pending.get(data.id);
      if (!p) return;
      if (data.progress) { p.onProgress?.(data.progress); return; }
      this.pending.delete(data.id);
      data.error ? p.reject(new Error(data.error)) : p.resolve(data.result);
    };
  }
  call(cmd, args, onProgress) {
    const id = this.next++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, onProgress });
      this.worker.postMessage({ id, cmd, args });
    });
  }
}

export function mountStudio(root) {
  let client = null, busy = false;
  const state = { statement: 'norm', kind: 'honest', gallery: null, last: null };

  root.innerHTML = `
    <div class="intro">
      <h2>ZKP Studio</h2>
      <p>Secure aggregation hides every update — including poisoned ones. A <strong>zero-knowledge proof</strong> lets each client prove a statement
        about its <em>whole</em> hidden update (all 650 weights of Lab 2's digit model) and commit to it, while revealing nothing else.
        The server accepts only clients whose proofs check out. But a proof enforces exactly its statement — no more.</p>
    </div>

    <div class="tm-box sx-block">
      <h3>1 · Choose the statement the server requires</h3>
      <div class="studio-params">
        <div class="seg" id="zs-statement"><button data-s="norm" class="on">${STATEMENTS.norm.name}</button><button data-s="maxabs">${STATEMENTS.maxabs.name}</button></div>
        <label>B (length bound) <input id="zs-B" type="number" min="0.5" max="20" step="0.5" value="5" /></label>
        <label>c (per-weight bound) <input id="zs-c" type="number" min="0.1" max="5" step="0.1" value="1" /></label>
      </div>
      <p class="hint" id="zs-say"></p>
    </div>

    <div class="tm-box sx-block">
      <h3>2 · Pick a client <small>(it holds client 3's data from Lab 2, round 1)</small></h3>
      <div class="gallery" id="zs-gallery"></div>
      <div class="ops"><button class="secondary" id="zs-check">Check every client against both statements</button>
        <button class="run" id="zs-prove">Prove and verify this client</button></div>
      <p class="hint">Checking runs each client's update through the real circuits (about 0.2 s each); it shows whether a proof is even possible.
        <b>Prove and verify</b> builds a real proof (a few seconds on one thread) and plays the server's checks. The first proof downloads 4 MB of public setup.</p>
      <div class="status" id="zs-status"></div>
    </div>

    <div class="tm-box sx-block" id="zs-result-box" hidden>
      <h3>3 · What happened</h3>
      <div id="zs-result"></div>
    </div>

    <div class="tm-box sx-block">
      <h3>The circuit <small id="zs-circ-info"></small></h3>
      <div class="circuit-io" id="zs-io"></div>
      <pre class="noir" id="zs-source"></pre>
    </div>

    <div class="tm-box sx-block">
      <h3>4 · Catch the poisoner</h3>
      <p class="hint">Train Lab 2's digit model for 10 rounds with 10 clients, some of them attackers. Updates are hidden by secure aggregation, so the
        server's only defence is the proof check. Each round, every client's statement is checked with the exact arithmetic its proof would certify.</p>
      <div class="controls">
        <label>Attack <select id="zp-attack">${['boost', 'concentrate', 'flip', 'labelflip'].map((a) => `<option value="${a}">${ATTACKS[a].name}</option>`).join('')}</select></label>
        <label>Attackers <select id="zp-n"><option value="1">1 of 10</option><option value="2" selected>2 of 10</option><option value="3">3 of 10</option><option value="4">4 of 10</option></select></label>
        <label>Server requires <select id="zp-def">${['norm', 'maxabs', 'both'].map((d) => `<option value="${d}">${DEFENCES[d].name}</option>`).join('')}</select></label>
        <button class="run" id="zp-run">Train with and without the check</button>
      </div>
      <p class="hint" id="zp-desc"></p>
      <div class="status" id="zp-status"></div>
      <div id="zp-out" hidden>
        <div id="zp-legend"></div><div class="line-chart" id="zp-chart"></div>
        <div class="table-wrap"><table class="compare" id="zp-table"></table></div>
      </div>
    </div>`;

  const $ = (id) => root.querySelector(`#${id}`);
  const params = () => ({ B: Math.max(0.5, Number($('zs-B').value) || 5), c: Math.max(0.1, Number($('zs-c').value) || 1) });

  // ---------- statement and gallery ----------
  root.querySelector('#zs-statement').addEventListener('click', (ev) => {
    const b = ev.target.closest('button');
    if (!b) return;
    state.statement = b.dataset.s;
    root.querySelectorAll('#zs-statement button').forEach((x) => x.classList.toggle('on', x === b));
    renderAll();
  });
  ['zs-B', 'zs-c'].forEach((id) => $(id).addEventListener('input', () => { state.gallery = null; renderAll(); }));
  $('zs-gallery').addEventListener('click', (ev) => {
    const card = ev.target.closest('[data-k]');
    if (!card) return;
    state.kind = card.dataset.k;
    renderGallery();
  });

  $('zs-check').addEventListener('click', async () => {
    if (busy) return;
    busy = true;
    client ??= new StudioClient();
    $('zs-status').className = 'status';
    $('zs-status').textContent = 'Running every client’s update through both circuits…';
    try {
      state.gallery = await client.call('gallery', { kinds: GALLERY.map((g) => g[0]).filter((k) => !PROOF_ONLY.has(k)), params: params() });
      $('zs-status').textContent = '';
    } catch (err) { $('zs-status').className = 'status error'; $('zs-status').textContent = err.message; }
    busy = false;
    renderGallery();
  });

  $('zs-prove').addEventListener('click', async () => {
    if (busy) return;
    busy = true;
    $('zs-prove').disabled = true;
    client ??= new StudioClient();
    $('zs-status').className = 'status';
    $('zs-status').textContent = 'Starting…';
    try {
      state.last = await client.call('prove', { statement: state.statement, kind: state.kind, params: params() }, (t) => { $('zs-status').textContent = t; });
      $('zs-status').textContent = '';
    } catch (err) {
      $('zs-status').className = 'status error';
      $('zs-status').textContent = zkErrorText(err);
      state.last = null;
      $('zs-result-box').hidden = true;
    }
    busy = false;
    $('zs-prove').disabled = false;
    renderResult();
    renderCircuit();
  });

  function renderAll() {
    $('zs-say').textContent = `Each client must prove: “${STATEMENTS[state.statement].say(params())}” Honest updates in Lab 2 have length up to about 4.5 and single-weight changes up to about 0.9.`;
    renderGallery();
    renderCircuit();
  }

  function renderGallery() {
    $('zs-gallery').innerHTML = GALLERY.map(([k, name, desc]) => {
      const g = state.gallery?.[k];
      const badge = (st) => {
        if (PROOF_ONLY.has(k)) return '<span class="gbadge na">needs a proof</span>';
        if (!g) return '';
        const r = g[st];
        return `<span class="gbadge ${r.ok ? 'ok' : 'no'}" title="${r.message || ''}">${STATEMENTS[st].short}: ${r.ok ? '✓' : '✗'} (${r.value.toFixed(2)})</span>`;
      };
      return `<div class="gcard ${state.kind === k ? 'on' : ''} ${k === 'honest' ? 'honest' : ''}" data-k="${k}"><b>${name}</b><span class="gdesc">${desc}</span>
        <span class="gbadges">${PROOF_ONLY.has(k) ? badge() : `${badge('norm')}${badge('maxabs')}`}</span></div>`;
    }).join('');
  }

  function renderResult() {
    const r = state.last;
    if (!r) return;
    $('zs-result-box').hidden = false;
    const who = GALLERY.find((g) => g[0] === r.kind)[1];
    const st = STATEMENTS[r.statement];
    const meters = r.executed ? `<div class="cards">
        <div class="card"><div class="k">Run circuit (client)</div><div class="v">${fmtMs(r.executeMs)}</div><div class="s">650 private values</div></div>
        <div class="card"><div class="k">Generate proof (client)</div><div class="v">${fmtMs(r.proveMs)}</div><div class="s">${st.gates.toLocaleString('en-US')} gates, one thread</div></div>
        <div class="card"><div class="k">Verify (server)</div><div class="v">${fmtMs(r.verifyMs)}</div></div>
        <div class="card"><div class="k">Proof size</div><div class="v">${formatBytes(r.proofBytes)}</div><div class="s">plain update: 2.5 KB</div></div>
      </div>` : '';
    const checks = r.executed ? `<ul class="checks">
        <li class="${r.valid ? 'pass' : 'fail'}">The proof ${r.valid ? 'verifies' : 'does not verify'} cryptographically</li>
        <li class="${r.boundOk ? 'pass' : 'fail'}">It proves the bound the server requires${r.boundOk ? '' : ' — it does not: the bound inside the proof is 10 times looser'}</li>
        <li class="${r.commitOk ? 'pass' : 'fail'}">Its commitment matches the one the client posted with its masked update</li></ul>` : '';
    $('zs-result').innerHTML = `
      <p class="verdict-line ${r.verdict === 'accepted' ? 'good' : 'bad'}">${who}: ${r.verdict === 'accepted' ? 'accepted' : 'rejected'}. ${r.reason}</p>
      <p class="hint">Its update: ${r.statement === 'norm' ? 'length' : 'largest single change'} = <b>${r.value.toFixed(3)}</b>; the server requires at most <b>${r.limit}</b>.
        ${r.executed ? '' : `The circuit stopped with: <code>${r.message}</code>`}</p>
      ${meters}${checks}
      ${r.executed ? `<div class="note"><b>What the server received:</b> the public bound, a commitment <span class="mono">${String(r.commitment).slice(0, 22)}…</span> and a ${formatBytes(r.proofBytes)} proof <span class="mono">${r.proofPreview}…</span>.
        It never sees the 650 values.</div>` : ''}`;
  }

  function renderCircuit() {
    const st = state.statement;
    const src = SOURCES[st].split('#[test]')[0].trimEnd();
    const failing = state.last && state.last.statement === st && !state.last.executed ? state.last.message : null;
    $('zs-circ-info').textContent = `(${STATEMENTS[st].circuit}, ${STATEMENTS[st].gates.toLocaleString('en-US')} gates, written in Noir)`;
    $('zs-io').innerHTML = `<span class="io priv">Private: q — the 650 encoded weight changes</span>
      <span class="io pub">Public input: ${st === 'norm' ? 'bound_sq = (B·2¹²)²' : 'c_q = c·2¹²'}</span>
      <span class="io pub">Public output: commitment (Pedersen hash)</span>`;
    $('zs-source').innerHTML = src.split('\n').map((line, i) => {
      const cls = failing && line.includes(failing) ? 'fail-line' : /assert\(/.test(line) ? 'assert-line' : /^\s*\/\//.test(line) ? 'comment-line' : '';
      return `<span class="ln">${String(i + 1).padStart(2, ' ')}</span><span class="${cls}">${esc(line)}</span>`;
    }).join('\n');
  }

  // ---------- catch the poisoner ----------
  const ATTACKER_IDS = [3, 7, 5, 9];
  const showDesc = () => { $('zp-desc').textContent = ATTACKS[$('zp-attack').value].desc; };
  $('zp-attack').addEventListener('change', showDesc);
  showDesc();
  let pruns = {};
  $('zp-run').addEventListener('click', async () => {
    const defence = $('zp-def').value;
    const job = { attack: $('zp-attack').value, attackers: ATTACKER_IDS.slice(0, Number($('zp-n').value)), defences: ['none', defence], params: params(), rounds: 10, split: '0.5' };
    pruns = { job, none: [], [defence]: [] };
    $('zp-out').hidden = false;
    try {
      await runWorker(poisonWorker, job, {
        statusEl: $('zp-status'), button: $('zp-run'),
        onMessage: (m) => { if (m.type === 'round') { pruns[m.defence].push(m.rec); renderPoison(); } },
      });
    } catch (err) { $('zp-status').className = 'status error'; $('zp-status').textContent = err.message; }
  });

  function renderPoison() {
    const { job } = pruns;
    const def = job.defences[1];
    const series = ['none', def].map((d, i) => ({ name: d === 'none' ? 'No check' : `Server requires: ${DEFENCES[d].name}`, colour: SERIES_COLOURS[i], shape: SERIES_SHAPES[i], points: pruns[d].map((h) => ({ x: h.round, y: h.accuracy })) }));
    $('zp-legend').innerHTML = legendHtml(series);
    renderLineChart($('zp-chart'), series, { yMin: 0, yMax: 1, yTicks: [0, 0.2, 0.4, 0.6, 0.8, 1], yFormat: (v, e) => (e ? `${(v * 100).toFixed(1)}%` : `${Math.round(v * 100)}%`), xLabel: 'Round', height: 240 });
    const row = (d) => {
      const h = pruns[d];
      if (!h.length) return '';
      const last = h[h.length - 1];
      const caught = h.reduce((s, x) => s + x.caught, 0), wrong = h.reduce((s, x) => s + x.wronglyRejected, 0);
      return `<tr><td>${d === 'none' ? 'No check' : DEFENCES[d].name}</td><td class="num">${(last.accuracy * 100).toFixed(1)}%</td>
        <td class="num">${d === 'none' ? '—' : `${caught} of ${job.attackers.length * h.length}`}</td><td class="num">${d === 'none' ? '—' : wrong}</td>
        <td class="num">${(last.zeroRate * 100).toFixed(0)}%</td></tr>`;
    };
    $('zp-table').innerHTML = `<thead><tr><th>Server</th><th class="num">Final test accuracy</th><th class="num">Attacker updates rejected</th><th class="num">Honest updates rejected</th><th class="num">Other digits read as “0”</th></tr></thead>
      <tbody>${row('none')}${row(def)}</tbody>`;
  }

  renderAll();
}

const esc = (s) => s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c]);

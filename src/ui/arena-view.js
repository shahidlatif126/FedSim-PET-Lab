// arena-view.js — the Secure Aggregation Arena (Lab 5): run SecAgg and SecAgg+ for real, see the
// neighbour graph, the four rounds, what the server receives, and how costs scale to 10,000 clients.
import { formatBytes } from '../eventlog.js';
import { defaultNeighbours, projectCost, thresholdFor } from '../crypto/secagg.js';
import { renderLineChart, legendHtml, SERIES_COLOURS, SERIES_SHAPES } from './linechart.js';
import { secaggWorker, runWorker } from './workers.js';

const NAMES = { secagg: 'SecAgg', secaggplus: 'SecAgg+' };
const STYLE = { secagg: { colour: SERIES_COLOURS[0], shape: SERIES_SHAPES[0] }, secaggplus: { colour: SERIES_COLOURS[1], shape: SERIES_SHAPES[1] } };
const SCALE_N = [10, 30, 100, 300, 1000, 3000, 10000];
const ROUND_TEXT = [
  ['Advertise keys', 'Each client makes two key pairs and publishes the public halves.'],
  ['Share keys', 'Each client splits its self-mask seed and its mask key into Shamir shares, one per neighbour, encrypted for that neighbour and relayed by the server.'],
  ['Masked input', 'Survivors send x + self-mask + pairwise masks. Dropped clients send nothing.'],
  ['Unmasking', 'Survivors return a self-mask share for each surviving neighbour and a mask-key share for each dropped one; the server removes every mask.'],
];
const fmtMs = (ms) => (ms < 1 ? `${ms.toFixed(2)} ms` : ms < 1000 ? `${ms.toFixed(ms < 10 ? 1 : 0)} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : `${(ms / 60000).toFixed(1)} min`);

export function mountArena(root) {
  const runs = {};
  let shown = null;

  root.innerHTML = `
    <div class="intro">
      <h2>Secure Aggregation Arena</h2>
      <p>Real deployments hide updates with <strong>masks</strong>. Every pair of clients agrees on a random mask by Diffie–Hellman; one adds it, the
        other subtracts it, so all masks cancel in the sum. If a client drops out, its masks would not cancel, so every client also leaves
        encrypted <em>Shamir shares</em> of its secrets with its neighbours, which survivors use to help the server clean up.
        <strong>SecAgg</strong> makes every client everyone's neighbour; <strong>SecAgg+</strong> gives each only about 2·log₂ n neighbours.</p>
    </div>
    <div class="controls">
      <label>Clients n <input id="ar-n" type="range" min="10" max="150" step="10" value="50" /><span class="range-val" id="ar-n-val">50</span></label>
      <label>Weights per client <select id="ar-d"><option>100</option><option selected>1000</option><option>10000</option></select></label>
      <label>Drop out after sharing keys <input id="ar-drop" type="range" min="0" max="60" step="5" value="10" /><span class="range-val" id="ar-drop-val">10%</span></label>
      <label>Threshold (share of neighbours needed) <select id="ar-theta"><option value="0.34">⅓</option><option value="0.5" selected>½</option><option value="0.67">⅔</option></select></label>
      <label>SecAgg+ neighbours <input id="ar-k" type="number" min="2" max="148" step="2" value="12" /></label>
      <button class="run" id="ar-both">Run both</button>
      <button class="secondary" id="ar-secagg">SecAgg only</button>
      <button class="secondary" id="ar-plus">SecAgg+ only</button>
    </div>
    <p class="hint" id="ar-hint"></p>
    <div class="status" id="ar-status"></div>
    <div id="ar-out" hidden>
      <h3>Results <small>(click a row to inspect that run)</small></h3>
      <div class="table-wrap"><table class="compare" id="ar-table"></table></div>
      <div class="arena-grid">
        <div><h3 id="ar-graph-title">Neighbour graph</h3><div id="ar-graph"></div>
          <p class="hint">Each line is a pair of clients that share masks. Red = dropped after sharing keys.</p></div>
        <div><h3>What the server receives from client 1</h3><div id="ar-view"></div></div>
      </div>
      <h3>The four rounds <small id="ar-rounds-who"></small></h3>
      <div class="table-wrap"><table class="compare" id="ar-rounds"></table></div>
      <h3>Scaling up <small>(cost model calibrated with the timings measured in your browser; log scales)</small></h3>
      <div id="ar-legend"></div>
      <div class="scale-grid">
        <div><h4>Time per client</h4><div class="line-chart" id="ar-c1"></div></div>
        <div><h4>Data per client (up + down)</h4><div class="line-chart" id="ar-c2"></div></div>
        <div><h4>Server time to unmask</h4><div class="line-chart" id="ar-c3"></div></div>
      </div>
      <p class="note" id="ar-scale-note"></p>
    </div>`;

  const $ = (id) => root.querySelector(`#${id}`);
  const params = () => ({
    n: Number($('ar-n').value), d: Number($('ar-d').value), dropout: Number($('ar-drop').value) / 100,
    theta: Number($('ar-theta').value), k: Math.max(2, Math.min(Number($('ar-n').value) - 2, Math.round(Number($('ar-k').value) / 2) * 2)), seed: 7,
  });
  const hint = () => {
    const p = params();
    $('ar-n-val').textContent = p.n;
    $('ar-drop-val').textContent = `${Math.round(p.dropout * 100)}%`;
    $('ar-hint').textContent = `SecAgg: ${p.n - 1} neighbours each, needs ${thresholdFor(p.n - 1, p.theta)} to survive per client. SecAgg+: ${p.k} neighbours each, needs ${thresholdFor(p.k, p.theta)}. About ${Math.round(p.dropout * p.n)} clients will drop out. SecAgg with 150 clients takes several seconds.`;
  };
  $('ar-n').addEventListener('input', () => { $('ar-k').value = String(defaultNeighbours(Number($('ar-n').value))); hint(); });
  ['ar-drop', 'ar-theta', 'ar-k', 'ar-d'].forEach((id) => $(id).addEventListener('input', hint));
  hint();

  async function run(variants) {
    const p = params();
    $('ar-out').hidden = false;
    for (const variant of variants) {
      try {
        const r = await runWorker(secaggWorker, { ...p, variant }, { statusEl: $('ar-status'), button: $('ar-both') });
        runs[variant] = { ...r, params: p };
        shown = variant;
        render();
      } catch (err) {
        $('ar-status').className = 'status error';
        $('ar-status').textContent = err.message;
        return;
      }
    }
  }
  const lock = (on) => ['ar-secagg', 'ar-plus'].forEach((id) => { $(id).disabled = on; });
  $('ar-both').addEventListener('click', async () => { lock(true); await run(['secagg', 'secaggplus']); lock(false); });
  $('ar-secagg').addEventListener('click', async () => { lock(true); await run(['secagg']); lock(false); });
  $('ar-plus').addEventListener('click', async () => { lock(true); await run(['secaggplus']); lock(false); });
  $('ar-table').addEventListener('click', (ev) => {
    const tr = ev.target.closest('tr[data-v]');
    if (tr) { shown = tr.dataset.v; render(); }
  });
  window.addEventListener('resize', () => { if (!$('ar-out').hidden) renderScaling(); });

  function render() {
    renderTable();
    const r = runs[shown];
    if (!r) return;
    $('ar-graph-title').textContent = `Neighbour graph: ${NAMES[r.variant]}, ${r.n} clients, ${r.k} neighbours each`;
    $('ar-graph').innerHTML = graphSvg(r);
    renderView(r);
    renderRounds(r);
    renderScaling();
  }

  function renderTable() {
    const rows = ['secagg', 'secaggplus'].filter((v) => runs[v]).map((v) => {
      const r = runs[v];
      const client = r.rounds.reduce((s, x) => s + x.clientMs, 0);
      const outcome = r.ok
        ? `<span class="good-text">✓ exact sum of ${r.survivors.length} survivors</span>`
        : `<span class="bad-text">✗ aborted</span>`;
      return `<tr data-v="${v}" class="${v === shown ? 'row-on' : ''}"><td><span class="swatch" style="background:${STYLE[v].colour}"></span>${NAMES[v]}</td>
        <td class="num">${r.n}</td><td class="num">${r.k}</td><td class="num">${r.dropped.length}</td><td>${outcome}</td>
        <td class="num">${fmtMs(client)}</td><td class="num">${r.ok ? fmtMs(r.rounds[3].serverMs) : '—'}</td>
        <td class="num">${formatBytes(Math.round(r.upPerClient))}</td><td class="num">${formatBytes(Math.round(r.downPerClient))}</td>
        <td class="num">${r.ok ? r.maxError.toExponential(1) : '—'}</td></tr>
        ${r.ok ? '' : `<tr class="reason-row"><td></td><td colspan="9" class="bad-text">${r.reason}</td></tr>`}`;
    }).join('');
    $('ar-table').innerHTML = `<thead><tr><th>Protocol</th><th class="num">Clients</th><th class="num">Neighbours each</th><th class="num">Dropped</th><th>Outcome</th>
      <th class="num">Time per client</th><th class="num">Server unmasking</th><th class="num">Upload per client</th><th class="num">Download per client</th><th class="num">Largest error</th></tr></thead><tbody>${rows}</tbody>`;
  }

  function renderView(r) {
    const truth = r.preview.truth.map((v) => Math.max(0, Math.min(255, Math.round(128 + (v / 0.025) * 127))));
    const masked = r.preview.masked ? r.preview.masked.map((w) => w >>> 24) : null;
    $('ar-view').innerHTML = `<div class="view-pair">
        <figure>${px(truth)}<figcaption>Client 1's real update<br>(first 64 values)</figcaption></figure>
        <figure>${masked ? px(masked) : '<div class="px-empty">dropped out</div>'}<figcaption>${masked ? 'What the server receives' : 'Client 1 dropped out'}</figcaption></figure>
      </div>
      <ul class="checks">
        <li class="${r.safety.both === 0 ? 'pass' : 'fail'}">Safety rule: the server received self-mask shares for ${r.safety.bFor} survivors and mask-key shares for ${r.safety.sFor} dropped clients — never both for the same client, so no single update can be unmasked.</li>
        <li class="${r.ok ? 'pass' : 'fail'}">${r.ok ? `Unmasked sum matches the true sum of the ${r.survivors.length} survivors (largest difference ${r.maxError.toExponential(1)}, from fixed-point rounding).` : 'The round was aborted: some secret had too few surviving neighbours to rebuild it.'}</li>
      </ul>`;
  }

  function renderRounds(r) {
    $('ar-rounds-who').textContent = `(${NAMES[r.variant]}, ${r.n} clients, ${r.dropped.length} dropped)`;
    $('ar-rounds').innerHTML = `<thead><tr><th>Round</th><th>What happens</th><th class="num">Active clients</th><th class="num">Messages</th><th class="num">Time per client</th><th class="num">Server</th></tr></thead><tbody>
      ${r.rounds.map((x, i) => `<tr><td><b>${i}. ${ROUND_TEXT[i][0]}</b></td><td class="wrap">${ROUND_TEXT[i][1]}</td><td class="num">${x.active}</td><td class="num">${x.messages.toLocaleString('en-US')}</td><td class="num">${fmtMs(x.clientMs)}</td><td class="num">${i === 3 && r.ok ? fmtMs(x.serverMs) : '—'}</td></tr>`).join('')}</tbody>`;
  }

  function renderScaling() {
    const base = runs[shown] || runs.secagg || runs.secaggplus;
    if (!base) return;
    const units = base.units, p = base.params;
    const series = (pick) => ['secagg', 'secaggplus'].map((v) => ({
      name: NAMES[v], ...STYLE[v],
      points: SCALE_N.map((n) => ({ x: Math.log10(n), y: Math.log10(Math.max(1e-3, pick(projectCost(units, { n, d: p.d, dropout: p.dropout, variant: v, k: v === 'secaggplus' ? defaultNeighbours(n) : undefined })))) })),
    }));
    $('ar-legend').innerHTML = legendHtml(series(() => 1));
    const xFormat = (x) => Math.round(10 ** x).toLocaleString('en-US');
    // round labels on the log axis (1 KB, 10 KB …); exact values in the tooltip
    const tickMs = (ms) => (ms < 1000 ? `${+ms.toPrecision(2)} ms` : ms < 60000 ? `${+(ms / 1000).toPrecision(2)} s` : `${Math.round(ms / 60000)} min`);
    const tickBytes = (b) => (b < 1e3 ? `${Math.round(b)} B` : b < 1e6 ? `${+(b / 1e3).toPrecision(2)} KB` : `${+(b / 1e6).toPrecision(2)} MB`);
    const draw = (id, pick, fmt, tick) => {
      const s = series(pick);
      const ys = s.flatMap((q) => q.points.map((pt) => pt.y));
      const lo = Math.floor(Math.min(...ys)), hi = Math.ceil(Math.max(...ys));
      renderLineChart($(id), s, { yMin: lo, yMax: Math.max(hi, lo + 1), yTicks: Array.from({ length: Math.max(hi, lo + 1) - lo + 1 }, (_, i) => lo + i), yFormat: (v, exact) => (exact ? fmt(10 ** v) : tick(10 ** v)), xLabel: 'Clients', xFormat, height: 230 });
    };
    draw('ar-c1', (c) => c.clientMs, fmtMs, tickMs);
    draw('ar-c2', (c) => c.upBytes + c.downBytes, (b) => formatBytes(Math.round(b)), tickBytes);
    draw('ar-c3', (c) => c.serverMs, fmtMs, tickMs);
    const at = (v, n) => projectCost(units, { n, d: p.d, dropout: p.dropout, variant: v, k: v === 'secaggplus' ? defaultNeighbours(n) : undefined });
    const a = at('secagg', 10000), b = at('secaggplus', 10000);
    $('ar-scale-note').innerHTML = `At 10,000 clients with ${p.d.toLocaleString('en-US')} weights and ${Math.round(p.dropout * 100)}% dropouts, each SecAgg client would spend about <b>${fmtMs(a.clientMs)}</b> and move <b>${formatBytes(Math.round(a.upBytes + a.downBytes))}</b>, and the server about <b>${fmtMs(a.serverMs)}</b> unmasking; with SecAgg+ (${b.k} neighbours) it is <b>${fmtMs(b.clientMs)}</b>, <b>${formatBytes(Math.round(b.upBytes + b.downBytes))}</b> and <b>${fmtMs(b.serverMs)}</b>. SecAgg's per-client cost grows with n and its server cost with n²; SecAgg+ grows only with log n per client.`;
  }
}

function px(greys) {
  const cell = 9, s = 8 * cell;
  const rects = Array.from(greys, (g, i) => `<rect x="${(i % 8) * cell}" y="${Math.floor(i / 8) * cell}" width="${cell}" height="${cell}" fill="rgb(${g},${g},${g})"/>`).join('');
  return `<svg class="px" width="${s}" height="${s}" viewBox="0 0 ${s} ${s}" role="img" aria-label="64 values as an image">${rects}</svg>`;
}

/** Clients on a circle, neighbour pairs as lines, dropped clients in red. */
function graphSvg(r) {
  const size = 300, c = size / 2, R = size / 2 - 18;
  const pos = (u) => { const a = (2 * Math.PI * (u - 1)) / r.n - Math.PI / 2; return [c + R * Math.cos(a), c + R * Math.sin(a)]; };
  const dropped = new Set(r.dropped);
  const opacity = Math.max(0.04, Math.min(0.5, 30 / (r.n * r.k / 2) * 6));
  let edges = '';
  r.graph.forEach((nb, i) => nb.forEach((v) => {
    if (v <= i + 1) return;
    const [x1, y1] = pos(i + 1), [x2, y2] = pos(v);
    const bad = dropped.has(i + 1) || dropped.has(v);
    edges += `<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${bad ? '#d93b3c' : '#257de0'}" stroke-opacity="${bad ? Math.min(0.8, opacity * 1.6) : opacity}" stroke-width="1"/>`;
  }));
  const nodes = Array.from({ length: r.n }, (_, i) => {
    const [x, y] = pos(i + 1);
    return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${r.n > 80 ? 3 : 4.5}" fill="${dropped.has(i + 1) ? '#d93b3c' : '#022241'}" stroke="#fff" stroke-width="1.5"><title>Client ${i + 1}${dropped.has(i + 1) ? ' (dropped)' : ''}: ${r.graph[i].length} neighbours</title></circle>`;
  }).join('');
  return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" role="img" aria-label="Neighbour graph">${edges}${nodes}</svg>`;
}

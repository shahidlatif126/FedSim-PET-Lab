// training-view.js — Encrypted Training dashboard (Lab 2): federated training on handwritten
// digits with the server summing updates in the clear, under Paillier, or under CKKS.
import { formatBytes } from '../eventlog.js';
import { MODES } from '../crypto/aggregators.js';
import { renderLineChart, legendHtml, SERIES_COLOURS, SERIES_SHAPES } from './linechart.js';
import { trainWorker, runWorker } from './workers.js';

const ORDER = ['plain', 'paillier', 'ckks'];
const STYLE = Object.fromEntries(ORDER.map((m, i) => [m, { colour: SERIES_COLOURS[i], shape: SERIES_SHAPES[i] }]));
const BLUE_RAMP = ['#f4f8fe', '#cce3fd', '#9dc8f7', '#6aabf1', '#338ced', '#2370cd', '#1757ac', '#0f4a96'];

const fmtMs = (ms) => (ms < 1 ? `${ms.toFixed(2)} ms` : ms < 1000 ? `${ms.toFixed(0)} ms` : `${(ms / 1000).toFixed(2)} s`);
const pct = (v) => `${(v * 100).toFixed(1)}%`;

export function mountTraining(root, { onEvent = () => {}, onStart = () => {} } = {}) {
  let runs = {}, partition = null, lastJob = null;

  root.innerHTML = `
    <div class="intro">
      <h2>Encrypted federated training</h2>
      <p>Train a digit recogniser (logistic regression, 650 weights) on 1,500 handwritten digits spread across clients.
        Each round, the server needs only the <em>sum</em> of the clients' updates — exactly what additively homomorphic
        encryption can compute without reading them. Run the same training with no protection, Paillier and CKKS, and compare
        accuracy, time and bytes.</p>
    </div>
    <div class="controls">
      <fieldset class="modes"><legend>Protection</legend>
        ${ORDER.map((m) => `<label class="check-inline"><input type="checkbox" value="${m}" checked /> ${MODES[m]}</label>`).join('')}
      </fieldset>
      <label>Clients <input id="tr-clients" type="number" min="2" max="20" value="10" /></label>
      <label>Rounds <input id="tr-rounds" type="number" min="1" max="30" value="10" /></label>
      <label>How the data is split
        <select id="tr-split"><option value="iid">Evenly (IID)</option><option value="0.5" selected>Unevenly (Dirichlet α = 0.5)</option><option value="0.1">Very unevenly (α = 0.1)</option></select></label>
      <label>Local epochs <input id="tr-epochs" type="number" min="1" max="10" value="2" /></label>
      <label>Paillier key <select id="tr-key"><option>1024</option><option selected>2048</option><option>3072</option></select></label>
      <button class="run" id="tr-run">Train</button>
    </div>
    <p class="hint">Paillier is the slow one: about 5 seconds per round with 10 clients and a 2048-bit key. A 1024-bit key is
      faster but no longer considered secure. CKKS uses Microsoft SEAL with N = 8192 at the 128-bit security level.</p>
    <div class="status" id="tr-status"></div>
    <div id="tr-out" hidden>
      <h3>The clients' data <small>(how many images of each digit each client holds)</small></h3>
      <div class="table-wrap" id="tr-part"></div>
      <h3>Test accuracy after each round</h3>
      <div id="tr-legend"></div>
      <div id="tr-chart" class="line-chart"></div>
      <p class="note" id="tr-same"></p>
      <details class="table-view"><summary>Show the accuracy as a table</summary><div class="table-wrap" id="tr-acc-table"></div></details>
      <h3>What each protection costs <small>(per round; clients work in parallel in a real deployment)</small></h3>
      <div class="table-wrap"><table class="compare" id="tr-cost"></table></div>
      <h3>What the server sees <small>(client 1's update in round 1)</small></h3>
      <div class="server-view" id="tr-view"></div>
    </div>`;

  const $ = (id) => root.querySelector(`#${id}`);
  const int = (id, lo, hi) => Math.max(lo, Math.min(hi, Math.round(Number($(id).value) || lo)));

  $('tr-run').addEventListener('click', async () => {
    const modes = [...root.querySelectorAll('.modes input:checked')].map((i) => i.value);
    if (!modes.length) { $('tr-status').className = 'status error'; $('tr-status').textContent = 'Tick at least one protection to compare.'; return; }
    const job = {
      modes: ORDER.filter((m) => modes.includes(m)), clients: int('tr-clients', 2, 20), rounds: int('tr-rounds', 1, 30),
      split: $('tr-split').value, epochs: int('tr-epochs', 1, 10), keyBits: Number($('tr-key').value), polyDegree: 8192, lr: 0.5, seed: 1,
    };
    runs = {}; partition = null; lastJob = job;
    $('tr-out').hidden = false;
    onStart();
    render();
    try {
      await runWorker(trainWorker, job, {
        statusEl: $('tr-status'), button: $('tr-run'), onEvent,
        onMessage: (msg) => {
          if (msg.type === 'partition') partition = msg;
          else if (msg.type === 'setup') runs[msg.mode] = { history: [], setupMs: msg.setupMs };
          else if (msg.type === 'round') runs[msg.mode].history.push(msg.rec);
          else if (msg.type === 'mode-done') Object.assign(runs[msg.mode], { done: true, totalMs: msg.totalMs, firstView: msg.firstView });
          render();
        },
      });
    } catch (err) {
      $('tr-status').className = 'status error';
      $('tr-status').textContent = err.message;
    }
  });

  window.addEventListener('resize', () => { if (!$('tr-out').hidden) renderChart(); });

  function render() {
    renderPartition();
    renderChart();
    renderCost();
    renderView();
  }

  function renderPartition() {
    if (!partition) { $('tr-part').innerHTML = ''; return; }
    const max = Math.max(...partition.counts.flat());
    const cell = (v) => {
      const k = v === 0 ? 0 : Math.min(BLUE_RAMP.length - 1, 1 + Math.floor((v / max) * (BLUE_RAMP.length - 2)));
      return `<td class="num" style="background:${BLUE_RAMP[k]};color:${k >= 5 ? '#fff' : '#1d2430'}">${v}</td>`;
    };
    $('tr-part').innerHTML = `<table class="heat"><thead><tr><th>Client</th>${Array.from({ length: 10 }, (_, d) => `<th class="num">${d}</th>`).join('')}<th class="num">Total</th></tr></thead><tbody>
      ${partition.counts.map((row, c) => `<tr><th>Client ${c + 1}</th>${row.map(cell).join('')}<td class="num"><b>${partition.sizes[c]}</b></td></tr>`).join('')}</tbody></table>`;
  }

  function series() {
    return ORDER.filter((m) => runs[m]).map((m) => ({ name: MODES[m], ...STYLE[m], points: runs[m].history.map((h) => ({ x: h.round, y: h.accuracy })) }));
  }

  function renderChart() {
    const s = series();
    $('tr-legend').innerHTML = s.length ? legendHtml(s) : '';
    if (!s.length) { $('tr-chart').innerHTML = ''; return; }
    const all = s.flatMap((x) => x.points.map((p) => p.y));
    const lo = Math.max(0, Math.floor((Math.min(...all, 0.5) - 0.05) * 10) / 10);
    const ticks = [];
    for (let t = lo; t <= 1.0001; t += 0.1) ticks.push(Math.round(t * 10) / 10);
    renderLineChart($('tr-chart'), s, { yMin: lo, yMax: 1, yTicks: ticks, yFormat: (v, exact) => (exact ? pct(v) : `${Math.round(v * 100)}%`), xLabel: 'Round' });

    // Do the protected runs match the unprotected one?
    const done = ORDER.filter((m) => runs[m]?.done);
    if (done.length > 1 && runs.plain?.done) {
      const parts = done.filter((m) => m !== 'plain').map((m) => {
        const diff = Math.max(...runs[m].history.map((h, i) => Math.abs(h.accuracy - (runs.plain.history[i]?.accuracy ?? h.accuracy))));
        const err = Math.max(...runs[m].history.map((h) => h.aggError));
        return `${MODES[m]}: accuracy differs from no protection by at most ${(diff * 100).toFixed(1)} points; the decrypted sums differ by at most ${err.toExponential(1)}`;
      });
      $('tr-same').innerHTML = `<strong>Same model, different cost.</strong> ${parts.join('. ')}. Where the lines lie on top of each other, encryption changed nothing about what the model learned.`;
    } else {
      $('tr-same').textContent = done.length ? '' : 'Training…';
    }
    const rounds = Math.max(0, ...s.map((x) => x.points.length));
    $('tr-acc-table').innerHTML = `<table><thead><tr><th>Round</th>${s.map((x) => `<th class="num">${x.name}</th>`).join('')}</tr></thead><tbody>
      ${Array.from({ length: rounds }, (_, i) => `<tr><td>${i + 1}</td>${s.map((x) => `<td class="num">${x.points[i] ? pct(x.points[i].y) : ''}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  }

  function renderCost() {
    const rows = ORDER.filter((m) => runs[m]?.history.length).map((m) => {
      const h = runs[m].history, n = h.length;
      const avg = (k) => h.reduce((sum, r) => sum + r[k], 0) / n;
      const train = avg('trainMs'), enc = avg('encryptMs'), add = avg('addMs'), dec = avg('decryptMs');
      const bytes = h[n - 1].bytesPerClient;
      const plainBytes = 650 * 4;
      const err = Math.max(...h.map((r) => r.aggError));
      return `<tr><td><span class="swatch" style="background:${STYLE[m].colour}"></span>${MODES[m]}${runs[m].done ? '' : ' …'}</td>
        <td class="num">${pct(h[n - 1].accuracy)}</td><td class="num">${m === 'plain' ? '—' : fmtMs(runs[m].setupMs)}</td>
        <td class="num">${fmtMs(train)}</td><td class="num">${m === 'plain' ? '—' : fmtMs(enc)}</td><td class="num">${fmtMs(add)}</td>
        <td class="num">${m === 'plain' ? '—' : fmtMs(dec)}</td><td class="num"><b>${fmtMs(train + enc + add + dec)}</b></td>
        <td class="num">${formatBytes(bytes)}</td><td class="num">${(bytes / plainBytes).toFixed(1)}×</td>
        <td class="num">${m === 'plain' ? '0' : err.toExponential(1)}</td></tr>`;
    }).join('');
    $('tr-cost').innerHTML = `<thead><tr><th>Protection</th><th class="num">Final accuracy</th><th class="num">Key setup (once)</th>
      <th class="num">Local training</th><th class="num">Encrypt (per client)</th><th class="num">Server adds</th><th class="num">Decrypt</th>
      <th class="num">Round time</th><th class="num">Upload per client</th><th class="num">vs plain</th><th class="num">Largest error in the sum</th></tr></thead><tbody>${rows}</tbody>`;
  }

  function renderView() {
    const plain = runs.plain?.firstView;
    const enc = ['paillier', 'ckks'].filter((m) => runs[m]?.firstView);
    if (!plain && !enc.length) { $('tr-view').innerHTML = ''; return; }
    let html = '';
    if (plain) {
      const delta = plain.values.map((v) => v / plain.share);
      const W = (c) => delta.slice(c * 64, c * 64 + 64);
      const bias = delta.slice(640, 650);
      const maxW = Math.max(...delta.slice(0, 640).map(Math.abs)) || 1;
      const maxB = Math.max(...bias.map(Math.abs)) || 1;
      const have = partition ? partition.counts[0] : Array(10).fill(0);
      html += `<div class="view-card">
        <h4><span class="swatch" style="background:${STYLE.plain.colour}"></span>No protection: the server reads the update</h4>
        <p class="hint">The change to the weights for each digit, drawn as 8 × 8 pictures (red = up, blue = down). Then the change to each digit's bias, next to what client 1 really holds.</p>
        <div class="weight-grid">${Array.from({ length: 10 }, (_, c) => `<figure>${heatSvg(W(c), maxW)}<figcaption>${c}</figcaption></figure>`).join('')}</div>
        <table class="bias"><thead><tr><th>Digit</th>${bias.map((_, c) => `<th class="num">${c}</th>`).join('')}</tr></thead><tbody>
          <tr><th>Bias change</th>${bias.map((b) => `<td class="num"><div class="bias-bar"><span style="${b >= 0 ? 'left:50%' : `left:${50 - (Math.abs(b) / maxB) * 50}%`};width:${(Math.abs(b) / maxB) * 50}%;background:${b >= 0 ? '#d93b3c' : '#2370cd'}"></span></div>${b.toFixed(2)}</td>`).join('')}</tr>
          <tr><th>Images client 1 holds</th>${have.map((v) => `<td class="num"><b>${v}</b></td>`).join('')}</tr></tbody></table>
        <p class="note">A digit's bias rises when that digit makes up a large share of client 1's data, and falls when it is rare or missing.
          So from one plain update the server can tell which digits a client mostly holds — a privacy leak without rebuilding any image.
          It is clearest with an uneven split; with an even split every client looks alike.</p>
      </div>`;
    }
    enc.forEach((m) => {
      const v = runs[m].firstView;
      html += `<div class="view-card">
        <h4><span class="swatch" style="background:${STYLE[m].colour}"></span>${MODES[m]}: the server holds a ciphertext</h4>
        <div class="cipher-row">${bytesSvg(v.bytes)}<p class="hint">The first 64 bytes of client 1's ciphertext as grey levels. They look like noise to anyone without the secret key, and the server never gets that key — it only adds ciphertexts and passes the encrypted sum to the key holder.</p></div>
      </div>`;
    });
    $('tr-view').innerHTML = html;
  }
}

/** 64 values as an 8 × 8 diverging heatmap: blue (negative) – light grey (0) – red (positive). */
function heatSvg(values, max) {
  const mix = (a, b, t) => a.map((x, i) => Math.round(x + (b[i] - x) * t));
  const mid = [239, 239, 239], pos = [217, 59, 60], neg = [35, 112, 205];
  const cells = Array.from(values, (v, i) => {
    const t = Math.min(1, Math.abs(v) / max);
    const [r, g, b] = mix(mid, v >= 0 ? pos : neg, t);
    return `<rect x="${(i % 8) * 8}" y="${Math.floor(i / 8) * 8}" width="8" height="8" fill="rgb(${r},${g},${b})"/>`;
  }).join('');
  return `<svg width="64" height="64" viewBox="0 0 64 64" role="img" aria-label="Weight change map">${cells}</svg>`;
}

function bytesSvg(bytes) {
  const cells = Array.from(bytes, (v, i) => `<rect x="${(i % 8) * 12}" y="${Math.floor(i / 8) * 12}" width="12" height="12" fill="rgb(${v},${v},${v})"/>`).join('');
  return `<svg width="96" height="96" viewBox="0 0 96 96" role="img" aria-label="Ciphertext bytes">${cells}</svg>`;
}

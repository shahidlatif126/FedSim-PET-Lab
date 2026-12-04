// tradeoff-view.js — the Trade-off Explorer: compare techniques on one set of axes and see how
// their costs scale to real model and client sizes.
import { TECHS, AXES, scores, costs, UNITS } from '../tradeoffs.js';
import { formatBytes } from '../eventlog.js';
import { renderLineChart, legendHtml, SERIES_COLOURS, SERIES_SHAPES } from './linechart.js';

const BLUE_RAMP = ['#f4f8fe', '#cce3fd', '#9dc8f7', '#6aabf1', '#338ced', '#2370cd'];
const MODEL_SIZES = [650, 10_000, 100_000, 1_000_000, 10_000_000];
const CLIENTS = [10, 100, 1000, 10000];
const fmtMs = (ms) => (ms < 1 ? `${ms.toFixed(2)} ms` : ms < 1000 ? `${ms.toFixed(0)} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : ms < 3.6e6 ? `${(ms / 60000).toFixed(1)} min` : `${(ms / 3.6e6).toFixed(1)} h`);
const fmtInt = (n) => n.toLocaleString('en-US');
const compact = (n) => (n >= 1e6 ? `${n / 1e6}M` : n >= 1e3 ? `${n / 1e3}K` : String(n));

export function mountTradeoffs(root) {
  // Each selected technique keeps its colour slot until it is deselected.
  const slots = ['paillier', 'secaggplus', 'zknorm'];
  const state = { d: 650, n: 100 };

  root.innerHTML = `
    <div class="intro">
      <h2>Trade-off Explorer</h2>
      <p>Every technique in this lab buys one kind of protection and pays for it somewhere else. Pick up to three to compare, and set the
        model size and number of clients: the costs are projected from timings measured in Labs 2–6.</p>
    </div>
    <div class="controls">
      <label>Model size (weights) <select id="tx-d">${MODEL_SIZES.map((d) => `<option value="${d}" ${d === 650 ? 'selected' : ''}>${fmtInt(d)}</option>`).join('')}</select></label>
      <label>Clients per round <select id="tx-n">${CLIENTS.map((n) => `<option value="${n}" ${n === 100 ? 'selected' : ''}>${fmtInt(n)}</option>`).join('')}</select></label>
      <div><span class="ctl-label">Compare (up to 3)</span><div class="chips" id="tx-pick"></div></div>
    </div>
    <div class="tx-grid">
      <div><h3>Profile <small>(5 = best on that axis)</small></h3><div id="tx-legend"></div><div id="tx-radar"></div></div>
      <div><h3>All techniques <small>(scores 0–5 at this scale)</small></h3><div class="table-wrap" id="tx-table"></div></div>
    </div>
    <h3>Costs per round at ${'<span id="tx-scale"></span>'}</h3>
    <div class="table-wrap"><table class="compare" id="tx-costs"></table></div>
    <h3>How costs scale <small>(log scales)</small></h3>
    <div id="tx-legend2"></div>
    <div class="scale-grid">
      <div><h4>Upload per client vs model size</h4><div class="line-chart" id="tx-c1"></div></div>
      <div><h4>Client time vs model size</h4><div class="line-chart" id="tx-c2"></div></div>
      <div><h4>Server time vs number of clients</h4><div class="line-chart" id="tx-c3"></div></div>
    </div>
    <p class="hint">Calibrated with: Paillier ${UNITS.paillierEncryptMs} ms per 2048-bit ciphertext of ${UNITS.paillierSlots} values (Lab 2); CKKS 14 ms per 384 KB ciphertext of 4,096 values
      (Labs 2–3); SecAgg key agreement ${UNITS.secagg.ecdhMs} ms and mask expansion (Lab 5); ZK proofs about ${UNITS.zkMsPerRow} ms per circuit row on one thread,
      ${UNITS.zkGatesPerValue} gates per weight (Lab 6). DP's accuracy cost depends on the number of clients (Lab 7). Real systems vary; the shapes of the curves do not.</p>`;

  const $ = (id) => root.querySelector(`#${id}`);
  $('tx-pick').innerHTML = Object.entries(TECHS).map(([k, t]) => `<button class="chip" data-t="${k}">${t.name}</button>`).join('');
  $('tx-pick').addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-t]');
    if (!b) return;
    const k = b.dataset.t, i = slots.indexOf(k);
    if (i >= 0) slots[i] = null;
    else { const free = slots.indexOf(null); if (free >= 0) slots[free] = k; else return; }
    render();
  });
  $('tx-d').addEventListener('change', () => { state.d = Number($('tx-d').value); render(); });
  $('tx-n').addEventListener('change', () => { state.n = Number($('tx-n').value); render(); });
  window.addEventListener('resize', () => { if (root.offsetParent) render(); });

  const picked = () => slots.map((k, i) => (k ? { k, colour: SERIES_COLOURS[i], shape: SERIES_SHAPES[i], name: TECHS[k].name } : null)).filter(Boolean);

  function render() {
    const scale = { n: state.n, d: state.d, dropout: 0.1 };
    root.querySelectorAll('#tx-pick .chip').forEach((b) => {
      const i = slots.indexOf(b.dataset.t);
      b.classList.toggle('on', i >= 0);
      b.style.background = i >= 0 ? SERIES_COLOURS[i] : '';
      b.style.borderColor = i >= 0 ? SERIES_COLOURS[i] : '';
      b.disabled = i < 0 && !slots.includes(null);
    });
    const sel = picked();
    $('tx-legend').innerHTML = sel.length ? legendHtml(sel) : '<p class="hint">Pick a technique to draw its profile.</p>';
    $('tx-radar').innerHTML = radarSvg(sel.map((s) => ({ ...s, values: AXES.map((a) => scores(s.k, scale)[a.id]) })));
    $('tx-scale').textContent = `${fmtInt(state.d)} weights and ${fmtInt(state.n)} clients`;

    const cell = (v) => {
      const k = Math.min(BLUE_RAMP.length - 1, Math.round(v));
      return `<td class="num" style="background:${BLUE_RAMP[k]};color:${k >= 4 ? '#fff' : '#1d2430'}">${v.toFixed(1)}</td>`;
    };
    $('tx-table').innerHTML = `<table class="heat score-table"><thead><tr><th></th>${AXES.map((a) => `<th class="num">${a.name}</th>`).join('')}</tr></thead><tbody>
      ${Object.keys(TECHS).map((k) => { const s = scores(k, scale); return `<tr class="${slots.includes(k) ? 'row-on' : ''}"><th>${TECHS[k].name}</th>${AXES.map((a) => cell(s[a.id])).join('')}</tr>`; }).join('')}</tbody></table>`;

    $('tx-costs').innerHTML = `<thead><tr><th>Technique</th><th class="num">Client time</th><th class="num">Upload per client</th><th class="num">× plain</th><th class="num">Server time</th></tr></thead><tbody>
      ${Object.keys(TECHS).map((k) => { const c = costs(k, scale); return `<tr class="${slots.includes(k) ? 'row-on' : ''}"><td>${TECHS[k].name}</td><td class="num">${fmtMs(c.clientMs)}</td><td class="num">${formatBytes(Math.round(c.upBytes))}</td><td class="num">${(c.upBytes / (4 * state.d)).toFixed(1)}×</td><td class="num">${fmtMs(c.serverMs)}</td></tr>`; }).join('')}</tbody>`;

    $('tx-legend2').innerHTML = sel.length ? legendHtml(sel) : '';
    const curve = (xs, pick, scaleOf) => sel.map((s) => ({ ...s, points: xs.map((x) => ({ x: Math.log10(x), y: Math.log10(Math.max(1e-3, pick(costs(s.k, scaleOf(x))))) })) }));
    const tickMs = (ms) => (ms < 1000 ? `${+ms.toPrecision(2)} ms` : ms < 60000 ? `${+(ms / 1000).toPrecision(2)} s` : ms < 3.6e6 ? `${Math.round(ms / 60000)} min` : `${Math.round(ms / 3.6e6)} h`);
    const tickBytes = (b) => (b < 1e3 ? `${Math.round(b)} B` : b < 1e6 ? `${+(b / 1e3).toPrecision(2)} KB` : b < 1e9 ? `${+(b / 1e6).toPrecision(2)} MB` : `${+(b / 1e9).toPrecision(2)} GB`);
    const draw = (id, series, fmt, tick, xLabel) => {
      if (!series.length) { $(id).innerHTML = ''; return; }
      const ys = series.flatMap((q) => q.points.map((p) => p.y));
      const lo = Math.floor(Math.min(...ys)), hi = Math.max(Math.ceil(Math.max(...ys)), lo + 1);
      const step = hi - lo > 6 ? 2 : 1;
      const ticks = [];
      for (let t = lo; t <= hi; t += step) ticks.push(t);
      renderLineChart($(id), series, { yMin: lo, yMax: hi, yTicks: ticks, yFormat: (v, e) => (e ? fmt(10 ** v) : tick(10 ** v)), xLabel, xFormat: (x) => compact(Math.round(10 ** x)), height: 230 });
    };
    const ds = [100, 1000, 10_000, 100_000, 1_000_000, 10_000_000];
    draw('tx-c1', curve(ds, (c) => c.upBytes, (d) => ({ n: state.n, d })), (b) => formatBytes(Math.round(b)), tickBytes, 'Weights');
    draw('tx-c2', curve(ds, (c) => c.clientMs, (d) => ({ n: state.n, d })), fmtMs, tickMs, 'Weights');
    draw('tx-c3', curve([10, 30, 100, 300, 1000, 3000, 10000], (c) => c.serverMs, (n) => ({ n, d: state.d, dropout: 0.1 })), fmtMs, tickMs, 'Clients');
  }
  render();
}

/** A profile (radar) chart for up to three techniques on the shared 0–5 axes. */
function radarSvg(series) {
  const W = 520, H = 330, cx = W / 2, cy = 165, R = 112, k = 7;
  const pt = (i, v) => { const a = -Math.PI / 2 + (2 * Math.PI * i) / k; return [cx + (R * v / 5) * Math.cos(a), cy + (R * v / 5) * Math.sin(a)]; };
  let g = '';
  for (const lv of [1, 2, 3, 4, 5]) g += `<polygon points="${Array.from({ length: k }, (_, i) => pt(i, lv).join(',')).join(' ')}" fill="none" stroke="${lv === 5 ? '#c2c2c2' : '#e7e7e7'}"/>`;
  AXES.forEach((a, i) => {
    const [x, y] = pt(i, 5), [lx, ly] = pt(i, 6.15);
    g += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="#e7e7e7"/>`;
    g += `<text x="${lx}" y="${ly + 4}" text-anchor="${Math.abs(lx - cx) < 8 ? 'middle' : lx > cx ? 'start' : 'end'}" class="radar-axis">${a.name}</text>`;
  });
  const shape = (s, x, y) => (s === 'square' ? `<rect x="${x - 4}" y="${y - 4}" width="8" height="8" rx="1.5"/>` : s === 'diamond' ? `<path d="M${x} ${y - 5}L${x + 5} ${y}L${x} ${y + 5}L${x - 5} ${y}Z"/>` : `<circle cx="${x}" cy="${y}" r="4"/>`);
  series.forEach((s) => {
    const pts = s.values.map((v, i) => pt(i, v));
    g += `<polygon points="${pts.map((p) => p.join(',')).join(' ')}" fill="${s.colour}" fill-opacity="0.1" stroke="${s.colour}" stroke-width="2" stroke-linejoin="round"/>`;
    g += `<g fill="${s.colour}" stroke="#fff" stroke-width="2">${pts.map(([x, y], i) => `<g><title>${s.name} · ${AXES[i].name}: ${s.values[i].toFixed(1)}</title>${shape(s.shape, x, y)}</g>`).join('')}</g>`;
  });
  return `<svg width="100%" viewBox="0 0 ${W} ${H}" role="img" aria-label="Profile chart" style="max-width:${W}px">${g}</svg>`;
}

// pipeline-view.js — the Pipeline Builder (Lab 7): stack privacy techniques, run a real federated
// training, compare saved runs, export them, and score designs against the hospital-consortium challenge.
import { AGGREGATORS, DP_MODES, ROBUST, checkConfig, pipelineStack, DELTA } from '../fl/pipeline.js';
import { computeEpsilon } from '../fedsim/privacy.js';
import { coverage, THREATS } from '../threats.js';
import { ATTACKS } from '../fl/poison.js';
import { HOSPITAL, scoreRun } from '../challenge.js';
import { formatBytes } from '../eventlog.js';
import { renderLineChart, legendHtml, SERIES_COLOURS, SERIES_SHAPES } from './linechart.js';
import { pipelineWorker, runWorker } from './workers.js';

const VERDICT = [['Exposed', 'bad'], ['Partly', 'part'], ['Protected', 'good']];
const fmtMs = (ms) => (ms < 1000 ? `${ms.toFixed(0)} ms` : `${(ms / 1000).toFixed(1)} s`);

export function mountPipeline(root) {
  const saved = []; // finished runs
  const compare = [null, null, null]; // run ids in chart colour slots
  let live = null;

  root.innerHTML = `
    <div class="intro">
      <h2>Pipeline Builder</h2>
      <p>Combine the techniques from Labs 1–6 into one federated training and run it for real: secure aggregation and encryption use real
        cryptography, differential privacy is accounted with the RDP accountant from FedSim Studio, and proofs use the circuits' exact checks.
        See what the whole stack protects, what it costs, and whether it still learns.</p>
    </div>
    <div class="mode-row">
      <div class="seg" id="pb-mode"><button data-m="challenge" class="on">Lab 7 challenge: ${HOSPITAL.title}</button><button data-m="free">Free design</button></div>
    </div>
    <div class="challenge-box" id="pb-story"></div>

    <div class="pb-grid">
      <div class="tm-box"><h3>Scenario</h3>
        <label>Clients <select id="pb-clients"><option>10</option><option selected>20</option><option>50</option></select></label>
        <label>Data split <select id="pb-split"><option value="iid">Even (IID)</option><option value="0.5" selected>Uneven (α = 0.5)</option><option value="0.1">Very uneven (α = 0.1)</option></select></label>
        <label>Dropouts per round <select id="pb-drop"><option value="0">None</option><option value="0.1" selected>10%</option><option value="0.2">20%</option></select></label>
        <label>Attack <select id="pb-attack">${['boost', 'concentrate', 'flip', 'labelflip'].map((a) => `<option value="${a}">${ATTACKS[a].name}</option>`).join('')}</select></label>
        <label>Attackers <select id="pb-att"><option value="0">None</option><option value="1">1</option><option value="2" selected>2</option><option value="3">3</option></select></label>
        <label>Rounds <input id="pb-rounds" type="number" min="1" max="30" value="10" /></label>
      </div>
      <div class="tm-box"><h3>Protect the updates</h3>
        ${Object.entries(AGGREGATORS).map(([k, a]) => `<label class="radio"><input type="radio" name="pb-agg" value="${k}" ${k === 'plain' ? 'checked' : ''}/> ${a.name}</label>`).join('')}
      </div>
      <div class="tm-box"><h3>Differential privacy</h3>
        ${Object.entries(DP_MODES).map(([k, n]) => `<label class="radio"><input type="radio" name="pb-dp" value="${k}" ${k === 'none' ? 'checked' : ''}/> ${n}</label>`).join('')}
        <div class="pb-inline"><label>Noise σ <input id="pb-sigma" type="number" min="0.3" max="5" step="0.05" value="1" /></label>
        <label>Clip S <input id="pb-clip" type="number" min="0.1" max="10" step="0.05" value="1" /></label></div>
        <p class="eps" id="pb-eps"></p>
      </div>
      <div class="tm-box"><h3>Check the clients</h3>
        <label class="radio"><input type="checkbox" id="pb-zk" /> Zero-knowledge norm proofs</label>
        <label>Proof bound B <input id="pb-B" type="number" min="0.5" max="20" step="0.5" value="5" /></label>
        <p class="hint" id="pb-B-note"></p>
        <label>Aggregation rule <select id="pb-robust">${Object.entries(ROBUST).map(([k, n]) => `<option value="${k}">${n}</option>`).join('')}</select></label>
      </div>
    </div>
    <div class="pb-check" id="pb-check"></div>
    <div class="pb-cover" id="pb-cover"></div>
    <div class="ops"><button class="run" id="pb-run">Train with this pipeline</button></div>
    <div class="status" id="pb-status"></div>

    <div id="pb-out" hidden>
      <h3>Test accuracy after each round</h3>
      <div id="pb-legend"></div><div class="line-chart" id="pb-chart"></div>
      <div id="pb-score"></div>
      <h3>Saved runs <small>(tick up to three to compare in the chart)</small></h3>
      <div class="table-wrap"><table class="compare" id="pb-runs"></table></div>
      <div class="ops"><button class="secondary" id="pb-csv">Export runs (CSV)</button><button class="secondary" id="pb-json">Export runs with round-by-round data (JSON)</button></div>
    </div>`;

  const $ = (id) => root.querySelector(`#${id}`);
  const radio = (name) => root.querySelector(`input[name="${name}"]:checked`).value;
  let mode = 'challenge';

  function config() {
    const fixed = mode === 'challenge' ? HOSPITAL.fixed : null;
    const nAtt = fixed ? fixed.attackers.length : Number($('pb-att').value);
    return {
      clients: fixed ? fixed.clients : Number($('pb-clients').value),
      split: fixed ? fixed.split : $('pb-split').value,
      dropout: fixed ? fixed.dropout : Number($('pb-drop').value),
      attack: fixed ? fixed.attack : $('pb-attack').value,
      attackers: fixed ? fixed.attackers : [3, 7, 5].slice(0, nAtt),
      rounds: Math.max(1, Math.min(30, Math.round(Number($('pb-rounds').value) || 10))),
      aggregator: radio('pb-agg'), dp: radio('pb-dp'),
      sigma: Math.max(0.3, Number($('pb-sigma').value) || 1), clip: Math.max(0.1, Number($('pb-clip').value) || 1),
      zk: $('pb-zk').checked, B: Math.max(0.5, Number($('pb-B').value) || 5), robust: $('pb-robust').value,
      epochs: 2, lr: 0.5, seed: 1,
    };
  }

  function syncControls() {
    const ch = mode === 'challenge';
    ['pb-clients', 'pb-split', 'pb-drop', 'pb-attack', 'pb-att'].forEach((id) => { $(id).disabled = ch; });
    if (ch) {
      $('pb-clients').value = String(HOSPITAL.fixed.clients); $('pb-split').value = HOSPITAL.fixed.split;
      $('pb-drop').value = String(HOSPITAL.fixed.dropout); $('pb-attack').value = HOSPITAL.fixed.attack; $('pb-att').value = String(HOSPITAL.fixed.attackers.length);
    }
    $('pb-story').innerHTML = ch
      ? `<b>${HOSPITAL.title}.</b> ${HOSPITAL.story} <b>Scored out of 100</b> on the requirements shown after each run. The scenario is fixed; you choose everything else.`
      : 'Free design: change the scenario too. Runs are not scored, but you can still compare and export them.';
    const cfg = config();
    const dp = cfg.dp !== 'none';
    $('pb-sigma').disabled = !dp; $('pb-clip').disabled = !dp;
    $('pb-B').disabled = !cfg.zk || dp;
    $('pb-B-note').textContent = cfg.zk ? (dp ? `With DP the proof shows each client clipped its update: B = S = ${cfg.clip}.` : 'Clients prove the length of their update is at most B.') : '';
    $('pb-eps').innerHTML = dp
      ? `After ${cfg.rounds} rounds: <b>ε = ${computeEpsilon(1, cfg.sigma, cfg.rounds, DELTA).toFixed(1)}</b> (δ = 10⁻⁵, every client every round). More noise or fewer rounds lowers ε.`
      : 'No formal guarantee for the released model (ε = ∞).';
    const { errors, warnings } = checkConfig(cfg);
    $('pb-check').innerHTML = [...errors.map((e) => `<li class="conflict"><strong>Conflict.</strong> ${e}</li>`), ...warnings.map((w) => `<li>${w}</li>`)].join('');
    $('pb-check').className = `warnings pb-check ${errors.length || warnings.length ? '' : 'empty'}`;
    $('pb-run').disabled = errors.length > 0;
    const cov = coverage(pipelineStack(cfg));
    $('pb-cover').innerHTML = `<span class="cover-label">Threat coverage of this stack (TLS assumed):</span>${THREATS.map((t) => `<span class="pill ${VERDICT[cov[t.id].level][1]}" title="${t.desc}">${t.name}: ${VERDICT[cov[t.id].level][0]}</span>`).join('')}`;
  }

  $('pb-mode').addEventListener('click', (ev) => {
    const b = ev.target.closest('button');
    if (!b) return;
    mode = b.dataset.m;
    root.querySelectorAll('#pb-mode button').forEach((x) => x.classList.toggle('on', x === b));
    syncControls();
  });
  root.querySelectorAll('input, select').forEach((el) => el.addEventListener('input', syncControls));
  root.querySelectorAll('input, select').forEach((el) => el.addEventListener('change', syncControls));

  $('pb-run').addEventListener('click', async () => {
    const cfg = config();
    const run = { id: saved.length + 1, cfg, mode, history: [], done: false };
    live = run;
    $('pb-out').hidden = false;
    renderChart();
    try {
      const res = await runWorker(pipelineWorker, cfg, {
        statusEl: $('pb-status'), button: $('pb-run'),
        onMessage: (m) => { if (m.type === 'round') { run.history.push(m.rec); renderChart(); } },
      });
      Object.assign(run, { done: true, coverage: res.coverage, wallMs: res.wallMs });
      if (mode === 'challenge') run.score = scoreRun(cfg, run.history, res.coverage);
      saved.push(run);
      const free = compare.indexOf(null);
      if (free >= 0) compare[free] = run.id; else compare[2] = run.id;
      live = null;
      renderAll(run);
    } catch (err) {
      $('pb-status').className = 'status error';
      $('pb-status').textContent = err.message;
      live = null;
      renderChart();
    } finally {
      syncControls();
    }
  });

  $('pb-runs').addEventListener('change', (ev) => {
    const cb = ev.target.closest('input[data-run]');
    if (!cb) return;
    const id = Number(cb.dataset.run), i = compare.indexOf(id);
    if (i >= 0) compare[i] = null;
    else { const free = compare.indexOf(null); if (free >= 0) compare[free] = id; else cb.checked = false; }
    renderAll();
  });
  $('pb-csv').addEventListener('click', () => download('pet-lab-runs.csv', toCsv(saved), 'text/csv'));
  $('pb-json').addEventListener('click', () => download('pet-lab-runs.json', JSON.stringify(saved.map(exportable), null, 2), 'application/json'));
  window.addEventListener('resize', () => { if (!$('pb-out').hidden && root.offsetParent) renderChart(); });

  function renderAll(justFinished) {
    renderChart();
    renderRuns();
    const show = justFinished || saved[saved.length - 1];
    $('pb-score').innerHTML = show?.score ? scoreHtml(show) : '';
  }

  function renderChart() {
    const series = [];
    compare.forEach((id, i) => {
      const r = saved.find((x) => x.id === id);
      if (r) series.push({ name: `Run ${r.id}: ${label(r.cfg)}`, colour: SERIES_COLOURS[i], shape: SERIES_SHAPES[i], points: r.history.map((h) => ({ x: h.round, y: h.accuracy })) });
    });
    if (live) {
      const i = compare.indexOf(null) >= 0 ? compare.indexOf(null) : 2;
      series.push({ name: `Running: ${label(live.cfg)}`, colour: SERIES_COLOURS[i], shape: SERIES_SHAPES[i], points: live.history.map((h) => ({ x: h.round, y: h.accuracy })) });
    }
    $('pb-legend').innerHTML = series.length ? legendHtml(series) : '';
    if (!series.length) { $('pb-chart').innerHTML = ''; return; }
    renderLineChart($('pb-chart'), series, { yMin: 0, yMax: 1, yTicks: [0, 0.2, 0.4, 0.6, 0.8, 1], yFormat: (v, e) => (e ? `${(v * 100).toFixed(1)}%` : `${Math.round(v * 100)}%`), xLabel: 'Round', height: 250 });
  }

  function renderRuns() {
    $('pb-runs').innerHTML = `<thead><tr><th></th><th>#</th><th>Design</th><th class="num">Accuracy</th><th class="num">ε</th><th class="num">Attackers stopped</th><th class="num">Honest rejected</th>
      <th class="num">Upload / client</th><th class="num">Client time</th><th class="num">Server time</th><th class="num">Score</th></tr></thead><tbody>
      ${saved.slice().reverse().map((r) => {
        const s = summary(r), slot = compare.indexOf(r.id);
        return `<tr class="${slot >= 0 ? 'row-on' : ''}"><td><input type="checkbox" data-run="${r.id}" ${slot >= 0 ? 'checked' : ''} aria-label="Compare run ${r.id}" />${slot >= 0 ? `<span class="swatch" style="background:${SERIES_COLOURS[slot]};margin-left:6px"></span>` : ''}</td>
          <td>${r.id}</td><td class="wrap">${label(r.cfg)}</td><td class="num">${(s.accuracy * 100).toFixed(1)}%</td><td class="num">${Number.isFinite(s.epsilon) ? s.epsilon.toFixed(1) : '∞'}</td>
          <td class="num">${r.cfg.attackers.length ? `${s.caught} / ${s.attackerUpdates}` : '—'}</td><td class="num">${s.wrong}</td><td class="num">${formatBytes(Math.round(s.upBytes))}</td>
          <td class="num">${fmtMs(s.clientMs)}</td><td class="num">${fmtMs(s.serverMs)}</td><td class="num">${r.score ? `<b>${r.score.total}</b>/100` : '—'}</td></tr>`;
      }).join('')}</tbody>`;
  }

  syncControls();
}

function label(c) {
  const parts = [AGGREGATORS[c.aggregator].name.split(' (')[0]];
  if (c.dp !== 'none') parts.push(`${c.dp === 'central' ? 'central' : 'distributed'} DP σ ${c.sigma}, S ${c.clip}`);
  if (c.zk) parts.push('ZK proofs');
  if (c.robust !== 'none') parts.push(ROBUST[c.robust]);
  return `${parts.join(' + ')}; ${c.rounds} rounds`;
}

function summary(r) {
  const h = r.history, last = h[h.length - 1];
  const avg = (k) => h.reduce((s, x) => s + x[k], 0) / h.length;
  return {
    accuracy: last.accuracy, epsilon: last.epsilon,
    caught: h.reduce((s, x) => s + x.caught, 0), attackerUpdates: r.cfg.attackers.length * h.length,
    wrong: h.reduce((s, x) => s + x.wronglyRejected, 0),
    upBytes: avg('upBytes'), clientMs: avg('clientMs'), serverMs: avg('serverMs'),
  };
}

function scoreHtml(r) {
  return `<div class="scorecard"><h3>Lab 7 scorecard: run ${r.id} <span class="score-total">${r.score.total} / 100</span></h3>
    <ul class="checks">${r.score.items.map((it) => `<li class="${it.ok ? 'pass' : 'fail'}"><b>${it.points}/${it.max}</b> · ${it.text}. <span class="detail">${it.detail}</span></li>`).join('')}</ul>
    <p class="hint">Client time includes the measured local training and cryptography plus about 6.5 s per round for the proof when proofs are on (the
      ZKP Studio's cost for this circuit). Upload includes the proof.</p></div>`;
}

const exportable = (r) => ({ run: r.id, mode: r.mode, config: r.cfg, score: r.score?.total ?? null, rounds: r.history });

function toCsv(runs) {
  const head = ['run', 'mode', 'aggregator', 'dp', 'sigma', 'clip', 'zk_proofs', 'proof_bound', 'robust_rule', 'clients', 'split', 'dropout', 'attack', 'attackers', 'rounds',
    'final_accuracy', 'epsilon', 'attacker_updates_stopped', 'honest_rejected', 'upload_bytes_per_client', 'client_ms_per_round', 'server_ms_per_round', 'score'];
  const rows = runs.map((r) => {
    const c = r.cfg, s = summary(r);
    return [r.id, r.mode, c.aggregator, c.dp, c.dp === 'none' ? '' : c.sigma, c.dp === 'none' ? '' : c.clip, c.zk, c.zk ? (c.dp === 'none' ? c.B : c.clip) : '', c.robust,
      c.clients, c.split, c.dropout, c.attackers.length ? c.attack : 'none', c.attackers.length, c.rounds,
      s.accuracy.toFixed(4), Number.isFinite(s.epsilon) ? s.epsilon.toFixed(3) : 'inf', s.caught, s.wrong, Math.round(s.upBytes), Math.round(s.clientMs), Math.round(s.serverMs), r.score?.total ?? ''];
  });
  return [head, ...rows].map((row) => row.join(',')).join('\n') + '\n';
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export { toCsv as runsToCsv };

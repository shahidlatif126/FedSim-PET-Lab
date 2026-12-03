// threat-view.js — the Threat Model Builder dashboard.
import { THREATS, TECHNIQUES, MATRIX, SCENARIOS, coverage, effectiveLevel, stackWarnings, stackCost, suggestStack } from '../threats.js';

const SYMBOL = ['–', '½', '✓'];
const VERDICT = [['Exposed', 'bad'], ['Partly protected', 'part'], ['Protected', 'good']];

export function mountThreatBuilder(root) {
  const state = { scenario: 'hospitals', threats: new Set(SCENARIOS[0].threats), stack: new Set(['tls']), detail: null, suggested: false };

  root.innerHTML = `
    <div class="intro">
      <h2>Threat Model Builder</h2>
      <p>Every privacy technique protects against <em>some</em> adversaries and not others, and some cannot be combined.
        Pick a scenario (or tick threats yourself), build a stack of techniques, and see which threats stay exposed.
        Click any cell for the reason behind it.</p>
    </div>
    <div class="scenario-row" id="tm-scenarios"></div>
    <p class="scenario-desc" id="tm-desc"></p>
    <div class="tm-grid">
      <div class="tm-box"><h3>1 · Who might attack?</h3><div id="tm-threats"></div></div>
      <div class="tm-box"><h3>2 · Your stack</h3><div class="chips" id="tm-stack"></div>
        <div class="tm-actions"><button class="run" id="tm-suggest">Suggest a stack</button><button class="secondary" id="tm-clear">Clear stack</button></div>
        <p class="hint" id="tm-suggest-note"></p>
      </div>
    </div>
    <h3>3 · Coverage <small>(✓ protects · ½ partly · – no; struck through = cancelled by another technique in your stack)</small></h3>
    <div class="table-wrap"><table class="matrix" id="tm-matrix"></table></div>
    <div class="tm-detail" id="tm-detail"></div>
    <div class="tm-grid">
      <div class="tm-box"><h3>Warnings</h3><ul class="warnings" id="tm-warn"></ul></div>
      <div class="tm-box"><h3>What your stack costs</h3><div id="tm-cost"></div></div>
    </div>`;

  const $ = (id) => root.querySelector(`#${id}`);

  $('tm-scenarios').innerHTML = [...SCENARIOS.map((s) => `<button class="scenario" data-id="${s.id}">${s.name}</button>`), '<button class="scenario" data-id="custom">Your own</button>'].join('');
  $('tm-scenarios').addEventListener('click', (ev) => {
    const b = ev.target.closest('button.scenario');
    if (!b) return;
    state.scenario = b.dataset.id;
    const sc = SCENARIOS.find((s) => s.id === state.scenario);
    if (sc) state.threats = new Set(sc.threats);
    state.stack = new Set(['tls']);
    state.suggested = false;
    state.detail = null;
    render();
  });

  $('tm-threats').innerHTML = THREATS.map((t) => `<label class="check"><input type="checkbox" value="${t.id}" /><span><strong>${t.name}</strong><br><small>${t.desc}</small></span></label>`).join('');
  $('tm-threats').addEventListener('change', (ev) => {
    const id = ev.target.value;
    ev.target.checked ? state.threats.add(id) : state.threats.delete(id);
    state.scenario = SCENARIOS.some((s) => s.id === state.scenario && sameSet(s.threats, state.threats)) ? state.scenario : 'custom';
    state.suggested = false;
    render();
  });

  $('tm-stack').innerHTML = TECHNIQUES.map((t) => `<button class="chip" data-id="${t.id}" title="${t.name}">${t.short}</button>`).join('');
  $('tm-stack').addEventListener('click', (ev) => {
    const b = ev.target.closest('button.chip');
    if (!b) return;
    const id = b.dataset.id;
    state.stack.has(id) ? state.stack.delete(id) : state.stack.add(id);
    state.suggested = false;
    render();
  });
  $('tm-suggest').addEventListener('click', () => {
    state.stack = new Set(suggestStack([...state.threats]));
    state.suggested = true;
    render();
  });
  $('tm-clear').addEventListener('click', () => { state.stack = new Set(); state.suggested = false; render(); });

  $('tm-matrix').addEventListener('click', (ev) => {
    const td = ev.target.closest('td[data-tech]');
    if (!td) return;
    state.detail = { tech: td.dataset.tech, threat: td.dataset.threat };
    render();
  });

  function render() {
    const stack = TECHNIQUES.map((t) => t.id).filter((id) => state.stack.has(id));
    const cov = coverage(stack);
    root.querySelectorAll('button.scenario').forEach((b) => b.classList.toggle('active', b.dataset.id === state.scenario));
    const sc = SCENARIOS.find((s) => s.id === state.scenario);
    $('tm-desc').textContent = sc ? sc.desc : 'Tick the threats that matter in your own scenario.';
    root.querySelectorAll('#tm-threats input').forEach((i) => { i.checked = state.threats.has(i.value); });
    root.querySelectorAll('#tm-stack .chip').forEach((b) => b.classList.toggle('on', state.stack.has(b.dataset.id)));
    $('tm-suggest-note').textContent = state.suggested
      ? 'Suggested: the cheapest stack without conflicts that best protects your threats, giving priority to threats higher in the list.'
      : '';

    // matrix
    const head = `<thead><tr><th>Threat</th>${TECHNIQUES.map((t) => `<th class="${state.stack.has(t.id) ? 'col-on' : ''}" title="${t.name}">${t.short}</th>`).join('')}<th class="verdict-col">Your stack</th></tr></thead>`;
    const rows = THREATS.map((th) => {
      const on = state.threats.has(th.id);
      const cells = TECHNIQUES.map((t) => {
        const base = MATRIX[t.id][th.id].level;
        const inStack = state.stack.has(t.id);
        const eff = inStack ? effectiveLevel(t.id, th.id, stack) : base;
        const voided = inStack && eff < base;
        const sel = state.detail && state.detail.tech === t.id && state.detail.threat === th.id;
        return `<td data-tech="${t.id}" data-threat="${th.id}" class="lv${base} ${inStack ? 'col-on' : ''} ${voided ? 'voided' : ''} ${sel ? 'sel' : ''}">${SYMBOL[base]}</td>`;
      }).join('');
      const [word, cls] = VERDICT[cov[th.id].level];
      return `<tr class="${on ? '' : 'off'}"><th>${th.name}</th>${cells}<td class="verdict ${on ? cls : ''}">${on ? word : 'not selected'}</td></tr>`;
    }).join('');
    $('tm-matrix').innerHTML = head + `<tbody>${rows}</tbody>`;

    // detail
    if (state.detail) {
      const t = TECHNIQUES.find((x) => x.id === state.detail.tech), th = THREATS.find((x) => x.id === state.detail.threat);
      const cell = MATRIX[t.id][th.id];
      const voided = state.stack.has(t.id) && effectiveLevel(t.id, th.id, stack) < cell.level;
      $('tm-detail').innerHTML = `<strong>${t.name} vs ${th.name.toLowerCase()}: ${['does not protect', 'partly protects', 'protects'][cell.level]}.</strong> ${cell.note}${voided ? ' <em>In your stack this is cancelled, because another technique hides the individual updates.</em>' : ''}`;
    } else {
      $('tm-detail').innerHTML = '<span class="hint">Click a cell to see why.</span>';
    }

    // warnings
    const warns = stackWarnings(stack);
    const exposed = THREATS.filter((th) => state.threats.has(th.id) && cov[th.id].level === 0);
    const items = [
      ...warns.map((w) => `<li class="${w.type}">${w.type === 'conflict' ? '<strong>Conflict.</strong> ' : ''}${w.text}</li>`),
      ...exposed.map((th) => `<li class="conflict"><strong>${th.name}</strong> is not covered by anything in your stack.</li>`),
    ];
    $('tm-warn').innerHTML = items.length ? items.join('') : '<li class="ok">No conflicts, and every selected threat has some protection.</li>';

    // costs
    const c = stackCost(stack);
    const max = stack.length * 3 || 1;
    const bar = (label, v) => `<div class="cost-row"><span>${label}</span><div class="cost-bar"><div style="width:${Math.min(100, (v / Math.max(max, 6)) * 100)}%"></div></div><b>${v}</b></div>`;
    $('tm-cost').innerHTML = bar('Computation', c.compute) + bar('Communication', c.comm) + bar('Accuracy loss', c.accuracy) + bar('Extra trust needed', c.trust)
      + `<p class="hint">Each technique scores 0 (none) to 3 (high) per row. The Protocol Playground and the measured runs show where the numbers come from.</p>`;
  }

  render();
}

function sameSet(list, set) {
  return list.length === set.size && list.every((x) => set.has(x));
}

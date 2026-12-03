// inspector-view.js — the HE Inspector dashboard (Lab 3): choose CKKS or BFV parameters, see the
// 128-bit security check, pack a model into slots, and apply operations to an encrypted update
// while watching levels (CKKS) or the noise budget (BFV), precision and ciphertext size.
import { formatBytes } from '../eventlog.js';
import { RING_SIZES, MAX_BITS_128 } from '../crypto/he-inspector.js';
import { renderLineChart } from './linechart.js';

const PRESETS = [
  { label: '2 levels, 40-bit scale', bits: '60, 40, 40, 60', scale: 40 },
  { label: '1 level, 40-bit scale', bits: '60, 40, 60', scale: 40 },
  { label: '4 levels, 40-bit scale', bits: '60, 40, 40, 40, 40, 60', scale: 40 },
  { label: '2 levels, 30-bit scale', bits: '60, 30, 30, 60', scale: 30 },
  { label: '2 levels, 20-bit scale', bits: '40, 20, 20, 40', scale: 20 },
];
const MODEL_SIZES = [650, 50000, 1000000];
const fmtMs = (ms) => (ms < 1000 ? `${ms.toFixed(ms < 10 ? 1 : 0)} ms` : `${(ms / 1000).toFixed(2)} s`);
const fmtInt = (n) => n.toLocaleString('en-US');

/** A small request/reply client for the long-lived inspector worker. */
class InspectorClient {
  constructor() {
    this.worker = new Worker(new URL('../workers/inspector.worker.js', import.meta.url), { type: 'module' });
    this.pending = new Map();
    this.next = 1;
    this.worker.onmessage = ({ data }) => {
      const p = this.pending.get(data.id);
      if (!p) return;
      this.pending.delete(data.id);
      data.error ? p.reject(new Error(data.error)) : p.resolve(data.result);
    };
  }
  call(cmd, args) {
    const id = this.next++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.worker.postMessage({ id, cmd, args });
    });
  }
}

export function mountInspector(root) {
  let client = null, info = null, history = [], busy = false;

  root.innerHTML = `
    <div class="intro">
      <h2>HE Inspector</h2>
      <p>Homomorphic encryption is only as useful as its parameters. Choose them yourself, see which settings are refused as
        insecure, then compute on an encrypted model update and watch what each operation costs. <strong>CKKS</strong> works on real numbers
        and spends one <em>level</em> per multiplication; <strong>BFV</strong> works on exact integers and spends <em>noise budget</em>.</p>
    </div>
    <div class="tm-grid">
      <div class="tm-box">
        <h3>1 · Parameters</h3>
        <div class="seg" id="in-scheme"><button data-s="ckks" class="on">CKKS (real numbers)</button><button data-s="bfv">BFV (integers)</button></div>
        <div class="param-grid">
          <label>Ring dimension N <select id="in-n">${RING_SIZES.map((n) => `<option ${n === 8192 ? 'selected' : ''}>${n}</option>`).join('')}</select></label>
          <label class="ckks-only">Preset <select id="in-preset">${PRESETS.map((p, i) => `<option value="${i}">${p.label}</option>`).join('')}<option value="custom">Custom</option></select></label>
          <label class="ckks-only wide">Modulus chain: prime sizes in bits <input id="in-bits" type="text" value="${PRESETS[0].bits}" /></label>
          <label class="ckks-only">Scale (bits) <input id="in-scale" type="number" min="15" max="60" value="40" /></label>
          <label class="bfv-only" hidden>Plaintext modulus (bits) <input id="in-plain" type="number" min="14" max="30" value="20" /></label>
        </div>
        <p class="hint bfv-only" hidden>BFV uses SEAL's default modulus chain for the chosen N, the largest that is still 128-bit secure.</p>
        <div class="secbar" id="in-sec"></div>
        <button class="run" id="in-setup">Create keys</button>
        <div class="status" id="in-status"></div>
        <div class="cards small" id="in-info"></div>
      </div>
      <div class="tm-box">
        <h3>2 · Pack a model into ciphertexts</h3>
        <label class="inline-label">Model size (weights)
          <select id="in-model">${MODEL_SIZES.map((m) => `<option value="${m}">${fmtInt(m)}${m === 650 ? ' (Lab 2’s digit model)' : ''}</option>`).join('')}</select></label>
        <div id="in-pack"><p class="hint">Create keys to see how the model fits.</p></div>
      </div>
    </div>
    <div class="tm-box ops-box">
      <h3>3 · Compute on an encrypted update</h3>
      <div class="ops">
        <button class="run" id="op-encrypt" disabled>Encrypt a client update</button>
        <button class="secondary" id="op-add" disabled>+ Add another client's update</button>
        <button class="secondary" id="op-scale" disabled>× 0.1 (averaging)</button>
        <button class="secondary" id="op-square" disabled>Square (x²)</button>
      </div>
      <div class="status" id="op-status"></div>
      <div class="gauge-row" id="op-gauge"></div>
      <div class="ops-grid">
        <div><h4 id="op-chart-title"></h4><div id="op-chart" class="line-chart"></div></div>
        <div><h4>Latest decryption <small>(first values)</small></h4><div id="op-sample"></div></div>
      </div>
      <div class="table-wrap"><table class="compare" id="op-history"></table></div>
    </div>`;

  const $ = (id) => root.querySelector(`#${id}`);
  const scheme = () => root.querySelector('#in-scheme .on').dataset.s;

  // ---------- parameters ----------
  root.querySelector('#in-scheme').addEventListener('click', (ev) => {
    const b = ev.target.closest('button');
    if (!b) return;
    root.querySelectorAll('#in-scheme button').forEach((x) => x.classList.toggle('on', x === b));
    root.querySelectorAll('.ckks-only').forEach((el) => { el.hidden = scheme() !== 'ckks'; });
    root.querySelectorAll('.bfv-only').forEach((el) => { el.hidden = scheme() !== 'bfv'; });
    $('op-scale').textContent = scheme() === 'ckks' ? '× 0.1 (averaging)' : '× 3';
    invalidate();
  });
  $('in-preset').addEventListener('change', () => {
    const p = PRESETS[Number($('in-preset').value)];
    if (p) { $('in-bits').value = p.bits; $('in-scale').value = p.scale; }
    invalidate();
  });
  $('in-bits').addEventListener('input', () => { $('in-preset').value = 'custom'; invalidate(); });
  ['in-n', 'in-scale', 'in-plain'].forEach((id) => $(id).addEventListener('input', invalidate));
  $('in-model').addEventListener('change', renderPack);

  function parsedBits() {
    const bits = $('in-bits').value.split(/[\s,+]+/).filter(Boolean).map(Number);
    return bits.every((b) => Number.isInteger(b) && b >= 20 && b <= 60) && bits.length >= 2 ? bits : null;
  }

  function renderSecurity() {
    const N = Number($('in-n').value), max = MAX_BITS_128[N];
    if (scheme() === 'bfv') {
      $('in-sec').innerHTML = `<div class="secline"><span>Modulus: SEAL's default, ${max} of ${max} bits allowed</span><span class="badge good">128-bit secure</span></div><div class="secfill"><div style="width:100%" class="ok"></div></div>`;
      return;
    }
    const bits = parsedBits();
    if (!bits) { $('in-sec').innerHTML = '<div class="secline"><span class="bad-text">Enter at least two prime sizes, each a whole number from 20 to 60.</span></div>'; return; }
    const total = bits.reduce((a, b) => a + b, 0), ok = total <= max;
    const scaleBits = Number($('in-scale').value);
    const mid = bits.slice(1, -1);
    const warn = mid.length && mid.some((b) => b !== scaleBits)
      ? `<p class="hint">Tip: the middle primes (${mid.join(', ')}) should equal the scale (${scaleBits} bits), so each rescale brings the scale back to where it started.</p>` : '';
    $('in-sec').innerHTML = `<div class="secline"><span>Modulus: <b>${total}</b> of ${max} bits allowed for N = ${fmtInt(N)}</span>
        <span class="badge ${ok ? 'good' : 'bad'}">${ok ? '128-bit secure' : 'Not secure: will be refused'}</span></div>
      <div class="secfill"><div style="width:${Math.min(100, (total / max) * 100)}%" class="${ok ? 'ok' : 'over'}"></div></div>
      <p class="hint">${bits.length - 2 >= 0 ? `${bits.length - 2} level${bits.length - 2 === 1 ? '' : 's'}: one multiplication each. ` : ''}The first prime holds the result; the last is a special prime for key switching.</p>${warn}`;
  }

  function invalidate() {
    renderSecurity();
    info = null;
    history = [];
    ['op-encrypt', 'op-add', 'op-scale', 'op-square'].forEach((id) => { $(id).disabled = true; });
    $('in-info').innerHTML = '';
    $('op-status').textContent = '';
    renderPack();
    renderOps();
  }

  $('in-setup').addEventListener('click', async () => {
    if (busy) return;
    client ??= new InspectorClient();
    const N = Number($('in-n').value);
    const args = scheme() === 'ckks'
      ? { scheme: 'ckks', N, bits: parsedBits(), scaleBits: Number($('in-scale').value) }
      : { scheme: 'bfv', N, plainBits: Number($('in-plain').value) };
    if (args.scheme === 'ckks' && !args.bits) return;
    busy = true;
    $('in-setup').disabled = true;
    $('in-status').className = 'status';
    $('in-status').textContent = 'Generating keys…';
    try {
      const r = await client.call('setup', args);
      history = [];
      if (!r.ok) {
        info = null;
        $('in-status').className = 'status error';
        $('in-status').textContent = r.reason;
        $('in-info').innerHTML = '';
      } else {
        info = r;
        $('in-status').textContent = '';
        $('in-info').innerHTML = [
          ['Slots per ciphertext', fmtInt(r.slots)],
          [r.scheme === 'ckks' ? 'Levels (multiplications)' : 'Plaintext modulus', r.scheme === 'ckks' ? r.levels : fmtInt(r.plainModulus)],
          ['Fresh ciphertext', formatBytes(r.freshCtBytes)],
          ['Public key', formatBytes(r.publicKeyBytes)],
          ['Relinearisation keys', formatBytes(r.relinKeyBytes)],
          ['Key generation', fmtMs(r.setupMs)],
        ].map(([k, v]) => `<div class="card"><div class="k">${k}</div><div class="v">${v}</div></div>`).join('');
        $('op-encrypt').disabled = false;
      }
    } catch (err) {
      $('in-status').className = 'status error';
      $('in-status').textContent = err.message;
    }
    busy = false;
    $('in-setup').disabled = false;
    renderPack();
    renderOps();
  });

  // ---------- packing ----------
  function renderPack() {
    if (!info) { $('in-pack').innerHTML = '<p class="hint">Create keys to see how the model fits.</p>'; return; }
    const d = Number($('in-model').value), slots = info.slots;
    const cts = Math.ceil(d / slots), lastFill = d - (cts - 1) * slots;
    const upload = cts * info.freshCtBytes, plain = d * 4;
    const firstFill = Math.min(d, slots);
    $('in-pack').innerHTML = `
      <div class="cards small">
        <div class="card"><div class="k">Ciphertexts per client</div><div class="v">${fmtInt(cts)}</div></div>
        <div class="card"><div class="k">Slots used</div><div class="v">${((d / (cts * slots)) * 100).toFixed(d / (cts * slots) < 0.1 ? 1 : 0)}%</div><div class="s">${fmtInt(d)} of ${fmtInt(cts * slots)}</div></div>
        <div class="card"><div class="k">Upload per client per round</div><div class="v">${formatBytes(upload)}</div><div class="s">plain: ${formatBytes(plain)} · ${(upload / plain).toFixed(upload / plain < 10 ? 1 : 0)}×</div></div>
      </div>
      <p class="hint">The first ciphertext's ${fmtInt(slots)} slots (blue = holds a weight${cts > 1 ? `; the last of the ${fmtInt(cts)} ciphertexts holds ${fmtInt(lastFill)}` : ''}):</p>
      <canvas id="in-slots" width="384" height="${Math.max(12, Math.ceil(slots / 128) * 3)}" aria-label="Slot usage"></canvas>`;
    const cv = $('in-slots'), g = cv.getContext('2d');
    const cols = 128, cell = 3;
    for (let i = 0; i < slots; i++) {
      g.fillStyle = i < firstFill ? '#257de0' : '#e3e8ef';
      g.fillRect((i % cols) * cell, Math.floor(i / cols) * cell, cell - 0.5, cell - 0.5);
    }
  }

  // ---------- operations ----------
  const ops = { 'op-encrypt': ['encrypt'], 'op-add': ['apply', 'add'], 'op-scale': ['apply', 'scale'], 'op-square': ['apply', 'square'] };
  Object.entries(ops).forEach(([id, [cmd, kind]]) => $(id).addEventListener('click', async () => {
    if (busy || !info) return;
    busy = true;
    $('op-status').className = 'status';
    $('op-status').textContent = 'Working…';
    try {
      const r = cmd === 'encrypt'
        ? await client.call('encrypt', { d: Number($('in-model').value), seed: 11 })
        : await client.call('apply', { kind, value: info.scheme === 'ckks' ? 0.1 : 3 });
      if (r.refused) {
        $('op-status').className = 'status error';
        $('op-status').textContent = r.reason;
      } else {
        if (cmd === 'encrypt') history = [];
        history.push(r);
        $('op-status').textContent = '';
        ['op-add', 'op-scale', 'op-square'].forEach((x) => { $(x).disabled = false; });
      }
    } catch (err) {
      $('op-status').className = 'status error';
      $('op-status').textContent = err.message;
    }
    busy = false;
    renderOps();
  }));

  function renderOps() {
    const ckks = info?.scheme !== 'bfv';
    if (!info || !history.length) {
      $('op-gauge').innerHTML = '';
      $('op-chart').innerHTML = '';
      $('op-chart-title').textContent = '';
      $('op-sample').innerHTML = info ? '<p class="hint">Encrypt a client update to start.</p>' : '';
      $('op-history').innerHTML = '';
      return;
    }
    const last = history[history.length - 1];
    if (ckks) {
      const segs = Array.from({ length: info.levels }, (_, i) => `<span class="seg-cell ${i < last.level ? 'on' : ''}"></span>`).join('');
      $('op-gauge').innerHTML = `<span class="gauge-label">Levels left: <b>${last.level}</b> of ${info.levels}</span><span class="segs">${segs}</span>
        <span class="gauge-note">${last.level === 0 ? 'No multiplications left. Additions still work.' : 'Each multiplication uses one level.'}</span>`;
    } else {
      const top = history[0].budget || 1;
      $('op-gauge').innerHTML = `<span class="gauge-label">Noise budget: <b>${last.budget}</b> bits</span>
        <span class="budget"><span style="width:${(last.budget / top) * 100}%" class="${last.budget === 0 ? 'empty' : last.budget < top * 0.25 ? 'low' : ''}"></span></span>
        <span class="gauge-note">${last.budget === 0 ? '<b class="bad-text">Budget exhausted: decryption is now wrong.</b>' : 'Squaring costs far more budget than adding.'}</span>`;
    }
    $('op-chart-title').textContent = ckks ? 'Correct decimal digits after each step' : 'Noise budget (bits) after each step';
    const pts = history.map((h, i) => ({ x: i + 1, y: ckks ? h.digits : h.budget }));
    const yMax = ckks ? 12 : Math.max(20, Math.ceil(history[0].budget / 20) * 20);
    const step = ckks ? 2 : yMax / 5;
    renderLineChart($('op-chart'), [{ name: ckks ? 'Correct digits' : 'Noise budget', colour: '#257de0', shape: 'circle', points: pts }], {
      yMin: 0, yMax, yTicks: Array.from({ length: Math.round(yMax / step) + 1 }, (_, i) => i * step),
      yFormat: (v, exact) => (exact ? (ckks ? v.toFixed(1) : `${v} bits`) : String(Math.round(v))), xLabel: 'Step', height: 220,
    });
    $('op-sample').innerHTML = `<table><thead><tr><th>True value</th><th>Decrypted</th></tr></thead><tbody>${last.sample.map((s) => `<tr><td class="num">${fmtVal(s.truth, ckks)}</td><td class="num ${!ckks && s.truth !== s.got ? 'bad-text' : ''}">${fmtVal(s.got, ckks)}</td></tr>`).join('')}</tbody></table>${ckks ? '' : `<p class="hint">BFV arithmetic wraps around modulo the plaintext modulus (${fmtInt(info.plainModulus)}), like a clock, so squared values soon look large or negative. That is expected; a wrong decryption is not.</p>`}`;
    $('op-history').innerHTML = `<thead><tr><th>#</th><th>Operation</th><th class="num">${ckks ? 'Levels left' : 'Noise budget'}</th>${ckks ? '<th class="num">Scale</th>' : ''}
      <th class="num">${ckks ? 'Largest error' : 'Wrong slots'}</th>${ckks ? '<th class="num">Correct digits</th>' : ''}<th class="num">Ciphertext size</th><th class="num">Time</th></tr></thead><tbody>
      ${history.map((h, i) => `<tr><td>${i + 1}</td><td>${h.op}</td><td class="num">${ckks ? h.level : `${h.budget} bits`}</td>${ckks ? `<td class="num">2^${h.scaleBits.toFixed(1)}</td>` : ''}
        <td class="num ${!ckks && h.wrong ? 'bad-text' : ''}">${ckks ? h.error.toExponential(1) : `${h.wrong} of ${h.used}`}</td>${ckks ? `<td class="num">${h.digits.toFixed(1)}</td>` : ''}
        <td class="num">${formatBytes(h.bytes)}</td><td class="num">${fmtMs(h.ms)}</td></tr>`).join('')}</tbody>`;
  }

  renderSecurity();
}

const fmtVal = (v, ckks) => {
  if (!ckks) return String(v);
  const x = Number(v);
  return x !== 0 && Math.abs(x) < 1e-3 ? x.toExponential(6) : x.toFixed(8);
};

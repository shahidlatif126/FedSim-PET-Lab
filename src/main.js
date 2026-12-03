// main.js — the PET Lab page: tabs, controls, workers and the shared message log.
import { EventLog, formatBytes } from './eventlog.js';

const $ = (id) => document.getElementById(id);
const log = new EventLog();

// ---------------- environment ----------------
function showEnvironment() {
  const pills = [];
  const wasm = typeof WebAssembly === 'object';
  pills.push([`WebAssembly: ${wasm ? 'available' : 'missing'}`, wasm ? 'good' : 'warn']);
  pills.push([`CPU threads: ${navigator.hardwareConcurrency || '?'}`, '']);
  pills.push(self.crossOriginIsolated
    ? ['Multi-threaded proving: on', 'good']
    : ['Proving runs on one thread (GitHub Pages cannot enable multi-threading)', '']);
  $('env').innerHTML = pills.map(([t, c]) => `<span class="pill ${c}">${t}</span>`).join('');
}

// ---------------- tabs ----------------
document.querySelectorAll('.tab[data-tab]').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab[data-tab]').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === `panel-${btn.dataset.tab}`));
    history.replaceState(null, '', `#${btn.dataset.tab}`);
  });
});
const start = location.hash.slice(1);
if (['he', 'smpc', 'zk'].includes(start)) document.querySelector(`.tab[data-tab="${start}"]`).click();

// ---------------- helpers ----------------
const fmtMs = (ms) => (ms == null ? '—' : ms < 1 ? `${ms.toFixed(2)} ms` : ms < 1000 ? `${ms.toFixed(0)} ms` : `${(ms / 1000).toFixed(2)} s`);
const fmtNum = (n) => n.toLocaleString('en-US');
const card = (k, v, s = '') => `<div class="card"><div class="k">${k}</div><div class="v">${v}</div>${s ? `<div class="s">${s}</div>` : ''}</div>`;
const check = (ok, text) => `<li class="${ok ? 'pass' : 'fail'}">${text}</li>`;
const intIn = (id, lo, hi) => Math.max(lo, Math.min(hi, Math.round(Number($(id).value) || lo)));

/** Run a job in a fresh module worker; stream its events into the log and its progress into `statusEl`. */
function runWorker(makeWorker, message, statusEl, button) {
  return new Promise((resolve, reject) => {
    const worker = makeWorker();
    button.disabled = true;
    statusEl.className = 'status';
    worker.onmessage = ({ data }) => {
      if (data.type === 'progress') statusEl.textContent = data.text;
      else if (data.type === 'event') { log.add(data.event); renderLog(); }
      else if (data.type === 'done') { finish(); statusEl.textContent = ''; resolve(data.result); }
      else if (data.type === 'error') { finish(); reject(new Error(data.message)); }
    };
    worker.onerror = (e) => { finish(); reject(new Error(e.message || 'The worker failed to start.')); };
    function finish() { worker.terminate(); button.disabled = false; }
    worker.postMessage(message);
  });
}
function showError(statusEl, err) {
  statusEl.className = 'status error';
  statusEl.textContent = err.message;
}

// ---------------- 1. homomorphic encryption ----------------
// Vite only bundles a worker when `new Worker(new URL(...))` is written as one expression.
const heWorker = () => new Worker(new URL('./workers/he.worker.js', import.meta.url), { type: 'module' });
function heSchemeChanged() {
  const pai = $('he-scheme').value === 'paillier';
  document.querySelectorAll('.only-paillier').forEach((el) => { el.hidden = !pai; });
  document.querySelectorAll('.only-ckks').forEach((el) => { el.hidden = pai; });
  $('he-d').value = pai ? 2000 : 10000;
  $('he-hint').textContent = pai
    ? 'Paillier is slow: 2,000 weights per client keeps a run short. The results show the projected time for a 10,000-weight model.'
    : 'CKKS packs thousands of real numbers into each ciphertext, so 10,000 weights per client is quick.';
}
$('he-scheme').addEventListener('change', heSchemeChanged);
heSchemeChanged();

$('he-run').addEventListener('click', async () => {
  const scheme = $('he-scheme').value;
  const job = {
    scheme, clients: intIn('he-clients', 2, 50), d: intIn('he-d', 64, 50000),
    keyBits: Number($('he-key').value), polyDegree: Number($('he-n').value), seed: Date.now() % 100000,
  };
  try {
    const r = await runWorker(heWorker, job, $('he-status'), $('he-run'));
    renderHe(scheme, job, r);
  } catch (err) { showError($('he-status'), err); }
});

function renderHe(scheme, job, r) {
  const t = r.timings, perClient = t.encryptMs / r.clients;
  const expansion = r.bytesPerClient / r.plainBytesPerClient;
  let extra = '';
  if (scheme === 'paillier') {
    const ctFor10k = Math.ceil(10000 / r.layout.slots);
    const projected = r.msPerEncryption * ctFor10k;
    extra = card('Projected for 10,000 weights', fmtMs(projected), `per client (${ctFor10k} ciphertexts)`)
      + card('Values per ciphertext', r.layout.slots, `${r.layout.slotBits}-bit slots in a ${job.keyBits}-bit key`);
  } else {
    extra = card('Values per ciphertext', fmtNum(r.slots), `N = ${r.polyDegree}, modulus ${r.bitSizes.join('+')} bits`)
      + card('Loading SEAL', fmtMs(t.loadMs), 'WebAssembly start-up (first run only)');
  }
  $('he-results').innerHTML = `<div class="cards">
      ${card('Key setup', fmtMs(t.keygenMs), 'key holder, once')}
      ${card('Encrypt, per client', fmtMs(perClient), `${fmtNum(r.d)} weights`)}
      ${card('Server adds ciphertexts', fmtMs(t.addMs), `${r.clients} clients`)}
      ${card('Decrypt the sum', fmtMs(t.decryptMs), 'key holder')}
      ${card('Upload per client', formatBytes(r.bytesPerClient), `${r.ciphertextsPerClient} ciphertext(s) · plain: ${formatBytes(r.plainBytesPerClient)}`)}
      ${card('Size expansion', `${expansion.toFixed(1)}×`, 'encrypted ÷ plain')}
      ${card('Largest error in the sum', r.maxError.toExponential(1), scheme === 'paillier' ? 'from fixed-point rounding' : 'CKKS is approximate')}
      ${extra}
    </div>
    <ul class="checks">
      ${check(r.maxError < 1e-3, `Decrypted sum matches the plain sum (largest difference ${r.maxError.toExponential(1)})`)}
      ${check(true, 'The server only ever held ciphertexts: see “Can read it?” in the message log below (view as the server).')}
    </ul>`;
  const row = document.createElement('tr');
  row.innerHTML = `<td>${scheme === 'paillier' ? `Paillier ${job.keyBits}` : `CKKS N=${r.polyDegree}`}</td>
    <td>${r.clients} × ${fmtNum(r.d)}</td><td class="num">${fmtMs(t.keygenMs)}</td><td class="num">${fmtMs(perClient)}</td>
    <td class="num">${fmtMs(t.addMs)}</td><td class="num">${fmtMs(t.decryptMs)}</td><td class="num">${formatBytes(r.bytesPerClient)}</td>
    <td class="num">${expansion.toFixed(1)}×</td><td class="num">${r.maxError.toExponential(1)}</td>`;
  $('he-compare').tBodies[0].prepend(row);
}

// ---------------- 2. secret sharing ----------------
// Vite only bundles a worker when `new Worker(new URL(...))` is written as one expression.
const smpcWorker = () => new Worker(new URL('./workers/smpc.worker.js', import.meta.url), { type: 'module' });
$('sm-run').addEventListener('click', async () => {
  const n = intIn('sm-n', 3, 20);
  const job = {
    clients: intIn('sm-clients', 2, 50), d: intIn('sm-d', 10, 50000), n,
    t: intIn('sm-t', 2, n), dropouts: intIn('sm-drop', 0, n - 1), seed: Date.now() % 100000,
  };
  $('sm-t').value = job.t; $('sm-drop').value = job.dropouts;
  try {
    const r = await runWorker(smpcWorker, job, $('sm-status'), $('sm-run'));
    renderSmpc(r);
  } catch (err) { showError($('sm-status'), err); $('sm-results').innerHTML = ''; }
});

function renderSmpc(r) {
  const used = new Set(r.alive.slice(0, r.t));
  const parties = Array.from({ length: r.n }, (_, i) => i + 1).map((p) => {
    const dropped = r.dropped.includes(p);
    return `<div class="party ${dropped ? 'dropped' : ''} ${used.has(p) ? 'used' : ''}">Party ${p}<br>${dropped ? 'dropped out' : used.has(p) ? 'used' : 'standby'}</div>`;
  }).join('');
  const fmt = (a) => a.map((x) => x.toFixed(4)).join(', ');
  $('sm-results').innerHTML = `<div class="cards">
      ${card('Split into shares, all clients', fmtMs(r.timings.shareMs), `${r.clients} × ${fmtNum(r.d)} weights`)}
      ${card('Parties add their shares', fmtMs(r.timings.addMs), `${r.alive.length} surviving parties`)}
      ${card('Server rebuilds the sum', fmtMs(r.timings.reconstructMs), `from t = ${r.t} parties`)}
      ${card('Upload per client', formatBytes(r.bytesPerClient), `${r.n} shares · plain: ${formatBytes(r.plainBytesPerClient)}`)}
      ${card('Size expansion', `${(r.bytesPerClient / r.plainBytesPerClient).toFixed(0)}×`, 'one share per party')}
      ${card('Largest error in the sum', r.maxError.toExponential(1), `rounding step ${r.quantStep.toExponential(1)}`)}
    </div>
    <h3>Aggregation parties <small>(blue outline = used to rebuild the sum)</small></h3>
    <div class="parties">${parties}</div>
    <ul class="checks">
      ${check(r.maxError <= r.clients * r.quantStep, `The sum is exact (up to fixed-point rounding) even though ${r.dropped.length} part${r.dropped.length === 1 ? 'y' : 'ies'} dropped out`)}
      ${check(r.guessError > 0.05, `${r.t - 1} colluding parties (one fewer than t) pooled their shares of client 1's update and got nonsense`)}
    </ul>
    <div class="note"><strong>Client 1's real first values:</strong> <span class="mono">${fmt(r.truthSample)}</span><br>
      <strong>What ${r.t - 1} colluders rebuilt:</strong> <span class="mono">${fmt(r.colluderSample)}</span><br>
      With fewer than t shares, every possible secret is equally likely, so the guess is random.</div>`;
}

// ---------------- 3. zero-knowledge proofs ----------------
// Vite only bundles a worker when `new Worker(new URL(...))` is written as one expression.
const zkWorker = () => new Worker(new URL('./workers/zk.worker.js', import.meta.url), { type: 'module' });
$('zk-run').addEventListener('click', async () => {
  const job = { bound: Math.max(0.05, Number($('zk-bound').value) || 0.2), cheatFactor: Number($('zk-cheat').value), seed: Date.now() % 100000 };
  try {
    const r = await runWorker(zkWorker, job, $('zk-status'), $('zk-run'));
    renderZk(r);
  } catch (err) {
    const crs = /crs|fetch|network|load/i.test(err.message);
    showError($('zk-status'), new Error(crs
      ? `The prover could not download its public setup (${err.message}). Check your connection, or that crs.aztec-cdn.foundation is not blocked, then try again.`
      : err.message));
  }
});

function renderZk(r) {
  const honestOk = r.norm <= r.bound;
  $('zk-results').innerHTML = `<div class="cards">
      ${card('Honest update norm', r.norm.toFixed(4), `bound B = ${r.bound}`)}
      ${card('Prover start-up', fmtMs(r.setupMs), `${r.threads} thread${r.threads === 1 ? '' : 's'} · first run only`)}
      ${card('Build witness', fmtMs(r.executeMs), `${r.vectorLength} values`)}
      ${card('Generate proof', fmtMs(r.proveMs), 'client side')}
      ${card('Verify proof', fmtMs(r.verifyMs), 'server side')}
      ${card('Proof size', formatBytes(r.proofBytes), 'sent with the commitment')}
    </div>
    <ul class="checks">
      ${honestOk ? check(r.honestVerified, `Honest client: the proof that ‖Δ‖ ≤ ${r.bound} verifies`) : check(false, `This update's norm ${r.norm.toFixed(3)} is above the bound: raise B`)}
      ${check(r.commitmentMatches, 'The proof is tied to the client’s posted commitment (the hash of its exact update)')}
      ${check(!r.tamperedVerified, 'A proof with one byte changed is rejected')}
      ${check(!r.swappedVerified, 'The same proof with a different commitment is rejected')}
      ${check(r.cheatBlocked, `Cheating client (norm ${r.cheatNorm.toFixed(3)} > ${r.bound}) cannot produce a proof at all`)}
    </ul>
    <div class="note"><strong>What the server received:</strong> a 32-byte commitment
      <span class="mono">${String(r.commitment).slice(0, 26)}…</span> and a ${formatBytes(r.proofBytes)} proof
      <span class="mono">${r.proofPreview}…</span>. It learned that the update is within bounds — and nothing about its values.</div>`;
}

// ---------------- shared message log ----------------
const canRead = (e, viewer) => e.readableBy.includes('everyone') || e.readableBy.includes(viewer);
function renderLog() {
  const filter = $('log-filter').value, viewer = $('log-viewer').value;
  const rows = log.events.map((e, i) => [e, i]).filter(([e]) => filter === 'all' || e.technique === filter);
  const shown = rows.slice(-400);
  $('log-count').textContent = `(${fmtNum(rows.length)} messages${rows.length > shown.length ? ', newest 400 shown' : ''})`;
  $('log-table').tBodies[0].innerHTML = shown.map(([e, i]) => {
    const r = canRead(e, viewer);
    return `<tr><td class="num">${i + 1}</td><td>${e.from}</td><td>${e.to}</td><td>${e.label}</td>
      <td><span class="kind kind-${e.kind}">${e.kind}</span></td><td class="num">${formatBytes(e.bytes)}</td>
      <td class="${r ? 'readable-yes' : 'readable-no'}">${r ? 'yes' : 'no'}</td></tr>`;
  }).join('');
  const readable = rows.filter(([e]) => canRead(e, viewer)).length;
  const total = rows.reduce((s, [e]) => s + e.bytes, 0);
  $('log-bytes').innerHTML = rows.length
    ? `<span class="pill">Total sent: ${formatBytes(total)}</span><span class="pill ${readable ? 'warn' : 'good'}">${$('log-viewer').selectedOptions[0].text} can read ${readable} of ${rows.length} messages</span>`
    : '';
  const wrap = document.querySelector('.log-wrap');
  wrap.scrollTop = wrap.scrollHeight;
}
['log-filter', 'log-viewer'].forEach((id) => $(id).addEventListener('change', renderLog));
$('log-clear').addEventListener('click', () => { log.clear(); renderLog(); });

showEnvironment();
renderLog();

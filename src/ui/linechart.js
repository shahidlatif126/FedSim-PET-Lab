// linechart.js — a small SVG line chart with a legend, marker shapes, and a hover crosshair.
// Series colours come from the validated categorical palette (blue, orange, aqua: all three pass
// colour-blindness checks as a set). Orange and aqua sit below 3:1 contrast on white, so every
// series also has its own marker shape and the legend names it; the caller offers a table view.

export const SERIES_COLOURS = ['#257de0', '#f47230', '#00b894'];
export const SERIES_SHAPES = ['circle', 'square', 'diamond'];

function marker(shape, x, y, colour, size = 8) {
  const h = size / 2;
  const ring = 'stroke="#ffffff" stroke-width="2"';
  if (shape === 'square') return `<rect x="${x - h}" y="${y - h}" width="${size}" height="${size}" rx="1.5" fill="${colour}" ${ring}/>`;
  if (shape === 'diamond') return `<path d="M${x} ${y - h - 1}L${x + h + 1} ${y}L${x} ${y + h + 1}L${x - h - 1} ${y}Z" fill="${colour}" ${ring}/>`;
  return `<circle cx="${x}" cy="${y}" r="${h}" fill="${colour}" ${ring}/>`;
}

export function legendHtml(series) {
  return `<div class="legend">${series.map((s) => `<span class="legend-item"><svg width="14" height="14" viewBox="0 0 14 14">${marker(s.shape, 7, 7, s.colour, 9)}</svg>${s.name}</span>`).join('')}</div>`;
}

/**
 * series: [{ name, colour, shape, points: [{ x, y }] }]
 * opts: { yMin, yMax, yTicks, yFormat, xLabel, height, xFormat (tick and tooltip labels for x values) }
 */
export function renderLineChart(container, series, { yMin = 0, yMax = 1, yTicks = [0, 0.25, 0.5, 0.75, 1], yFormat = (v) => v, xLabel = '', height = 280, xFormat = (x) => x } = {}) {
  const width = Math.max(320, container.clientWidth || 640);
  const m = { top: 14, right: 18, bottom: 40, left: 60 };
  const xs = [...new Set(series.flatMap((s) => s.points.map((p) => p.x)))].sort((a, b) => a - b);
  if (!xs.length) { container.innerHTML = ''; return; }
  const xMin = Math.min(1, xs[0]), xMax = Math.max(xs[xs.length - 1], xMin + 1);
  const X = (x) => m.left + ((x - xMin) / (xMax - xMin)) * (width - m.left - m.right);
  const Y = (y) => m.top + (1 - (y - yMin) / (yMax - yMin)) * (height - m.top - m.bottom);
  const step = Math.max(1, Math.ceil(xs.length / 12));
  const grid = yTicks.map((t) => `<line x1="${m.left}" x2="${width - m.right}" y1="${Y(t)}" y2="${Y(t)}" class="grid"/><text x="${m.left - 8}" y="${Y(t) + 4}" text-anchor="end" class="tick">${yFormat(t)}</text>`).join('');
  const xticks = xs.filter((_, i) => i % step === 0 || i === xs.length - 1).map((x) => `<text x="${X(x)}" y="${height - m.bottom + 18}" text-anchor="middle" class="tick">${xFormat(x)}</text>`).join('');
  const lines = series.map((s) => {
    if (!s.points.length) return '';
    const d = s.points.map((p, i) => `${i ? 'L' : 'M'}${X(p.x).toFixed(1)} ${Y(p.y).toFixed(1)}`).join('');
    return `<path d="${d}" fill="none" stroke="${s.colour}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`
      + s.points.map((p) => marker(s.shape, X(p.x), Y(p.y), s.colour)).join('');
  }).join('');
  container.innerHTML = `<div class="chart-wrap"><svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="Line chart">
      ${grid}<line x1="${m.left}" x2="${width - m.right}" y1="${Y(yMin)}" y2="${Y(yMin)}" class="axis"/>
      ${xticks}<text x="${(m.left + width - m.right) / 2}" y="${height - 6}" text-anchor="middle" class="axis-label">${xLabel}</text>
      ${lines}<line class="crosshair" y1="${m.top}" y2="${height - m.bottom}" x1="-10" x2="-10"/>
      <rect class="hover-zone" x="${m.left}" y="${m.top}" width="${width - m.left - m.right}" height="${height - m.top - m.bottom}" fill="transparent"/>
    </svg><div class="chart-tip" hidden></div></div>`;

  const svg = container.querySelector('svg'), tip = container.querySelector('.chart-tip'), cross = container.querySelector('.crosshair');
  const zone = container.querySelector('.hover-zone');
  zone.addEventListener('mousemove', (ev) => {
    const r = svg.getBoundingClientRect();
    const px = ev.clientX - r.left;
    const x = xs.reduce((best, v) => (Math.abs(X(v) - px) < Math.abs(X(best) - px) ? v : best), xs[0]);
    cross.setAttribute('x1', X(x)); cross.setAttribute('x2', X(x));
    const rows = series.map((s) => {
      const p = s.points.find((q) => q.x === x);
      return p ? `<div><svg width="12" height="12" viewBox="0 0 12 12">${marker(s.shape, 6, 6, s.colour, 8)}</svg> ${s.name}: <b>${yFormat(p.y, true)}</b></div>` : '';
    }).join('');
    tip.innerHTML = `<div class="tip-title">${xLabel} ${xFormat(x)}</div>${rows}`;
    tip.hidden = false;
    const left = X(x) + 14 + 190 > width ? X(x) - 14 - 190 : X(x) + 14;
    tip.style.left = `${left}px`;
    tip.style.top = `${m.top + 4}px`;
  });
  zone.addEventListener('mouseleave', () => { tip.hidden = true; cross.setAttribute('x1', -10); cross.setAttribute('x2', -10); });
}

// sequence.js — lays out a message-sequence chart from event-log records (pure, testable).
// Parties become vertical lanes; each message becomes one row, drawn as an arrow between lanes.

const RANK = (name) => {
  if (name.startsWith('client-')) return [0, Number(name.slice(7))];
  if (name === 'server') return [1, 0];
  if (name === 'key-holder') return [2, 0];
  if (name.startsWith('party-')) return [3, Number(name.slice(6))];
  if (name === 'verifier') return [4, 0];
  return [5, 0];
};

/** Lanes in display order: clients, server, key holder, aggregation parties, others. */
export function laneOrder(events) {
  const names = new Set();
  events.forEach((e) => { [e.from, e.to].forEach((p) => { if (p !== 'all-clients') names.add(p); }); });
  if (events.some((e) => e.to === 'all-clients') && ![...names].some((n) => n.startsWith('client-'))) names.add('client-1');
  return [...names].sort((a, b) => {
    const [ga, na] = RANK(a), [gb, nb] = RANK(b);
    return ga - gb || na - nb || a.localeCompare(b);
  });
}

/** 'client-3' → 'Client 3', 'key-holder' → 'Key holder'. */
export function partyLabel(name) {
  if (name === 'eavesdropper') return 'Eavesdropper';
  const m = name.match(/^(client|party)-(\d+)$/);
  if (m) return `${m[1] === 'client' ? 'Client' : 'Party'} ${m[2]}`;
  const s = name.replace(/-/g, ' ');
  return s[0].toUpperCase() + s.slice(1);
}

/**
 * Geometry for the chart.
 * Returns { width, height, lanes: [{ name, x }], rows: [{ index, y, x1, x2, self, targets }] }.
 * A broadcast to 'all-clients' gets `targets`: the x of every client lane.
 */
export function layoutSequence(events, { minWidth = 600, laneGap = 104, margin = 50, top = 58, rowHeight = 34 } = {}) {
  const names = laneOrder(events);
  const gap = names.length > 1 ? Math.max(laneGap, (minWidth - 2 * margin) / (names.length - 1)) : 0;
  const lanes = names.map((name, i) => ({ name, x: margin + i * gap }));
  const xOf = Object.fromEntries(lanes.map((l) => [l.name, l.x]));
  const clientXs = lanes.filter((l) => l.name.startsWith('client-')).map((l) => l.x);
  const rows = events.map((e, index) => {
    const y = top + index * rowHeight + rowHeight / 2;
    if (e.to === 'all-clients') {
      const far = xOf[e.from] > Math.min(...clientXs) ? Math.min(...clientXs) : Math.max(...clientXs);
      return { index, y, x1: xOf[e.from], x2: far, self: false, targets: clientXs };
    }
    return { index, y, x1: xOf[e.from], x2: xOf[e.to], self: e.from === e.to, targets: null };
  });
  const width = Math.max(minWidth, 2 * margin + (names.length - 1) * gap);
  return { width, height: top + events.length * rowHeight + 20, lanes, rows };
}

// plain-agg.js — ordinary federated averaging with no protection: the baseline every privacy
// technique is compared against. The server (and anyone on an unencrypted network) reads every update.
import { previewFromValues } from '../eventlog.js';

export async function plainAggregate(updates, { onEvent = () => {} } = {}) {
  const clients = updates.length, d = updates[0].length;
  onEvent({ from: 'server', to: 'all-clients', kind: 'plaintext', technique: 'none', label: 'Global model', bytes: d * 4, readableBy: ['everyone'], step: 0 });
  const sum = new Float64Array(d);
  updates.forEach((u, c) => {
    for (let j = 0; j < d; j++) sum[j] += u[j];
    onEvent({ from: `client-${c + 1}`, to: 'server', kind: 'plaintext', technique: 'none', label: `Δ${c + 1} (in the clear)`, bytes: d * 4, readableBy: ['server', 'eavesdropper'], preview: previewFromValues(u), step: 1 });
  });
  onEvent({ from: 'server', to: 'server', kind: 'result', technique: 'none', label: 'ΣΔ computed', bytes: 0, readableBy: ['server'], preview: previewFromValues(sum.map((v) => v / clients)), step: 2 });
  return { sum };
}

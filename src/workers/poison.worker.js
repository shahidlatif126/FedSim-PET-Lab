// poison.worker.js — FedAvg with poisoning clients under a chosen zero-knowledge check (Lab 6).
import digitsUrl from '../data/digits.bin?url';
import { parseDigits, splitDigits } from '../data/digits.js';
import { makePartition } from '../fl/fedavg.js';
import { runPoisoned } from '../fl/poison.js';

let dataPromise = null;
self.onmessage = async ({ data: job }) => {
  const send = (type, payload) => self.postMessage({ type, ...payload });
  try {
    dataPromise ??= fetch(digitsUrl).then((r) => r.arrayBuffer()).then((b) => splitDigits(parseDigits(new Uint8Array(b))));
    const { train, test } = await dataPromise;
    const { parts } = makePartition(train, 10, job.split, 1);
    for (const defence of job.defences) {
      send('progress', { text: `Training with ${job.attackers.length} attacker(s): ${defence === 'none' ? 'no check' : 'proof check'}…` });
      const { history } = await runPoisoned({
        train, test, parts, attackers: new Set(job.attackers), attack: job.attack, defence, params: job.params, rounds: job.rounds, seed: 1,
        onRound: (rec) => { send('round', { defence, rec }); return new Promise((r) => setTimeout(r, 0)); },
      });
      send('defence-done', { defence, history });
    }
    send('done', { result: true });
  } catch (err) {
    send('error', { message: err.message || String(err) });
  }
};

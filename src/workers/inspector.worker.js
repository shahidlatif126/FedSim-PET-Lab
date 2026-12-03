// inspector.worker.js — keeps one HE Inspector session (keys, current ciphertext) alive between
// clicks. Requests: { id, cmd: 'check' | 'setup' | 'encrypt' | 'apply', args }; replies { id, result } or { id, error }.
import { loadSeal } from '../crypto/seal-loader.js';
import { Inspector, securityCheck } from '../crypto/he-inspector.js';

let sealPromise = null;
let inspector = null;

self.onmessage = async ({ data: { id, cmd, args = {} } }) => {
  try {
    sealPromise ??= loadSeal();
    const seal = await sealPromise;
    inspector ??= new Inspector(seal);
    let result;
    if (cmd === 'check') result = securityCheck(seal, args.N, args.total);
    else if (cmd === 'setup') result = inspector.setup(args);
    else if (cmd === 'encrypt') result = inspector.encrypt(args.d, args.seed);
    else if (cmd === 'apply') result = inspector.apply(args.kind, args.value);
    else throw new Error(`unknown command "${cmd}"`);
    self.postMessage({ id, result });
  } catch (err) {
    self.postMessage({ id, error: String(err && err.message ? err.message : err) });
  }
};

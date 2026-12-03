// seal-loader.js — loads Microsoft SEAL (node-seal) in the browser.
// node-seal looks for its .wasm file next to its own script, which a bundler moves and renames,
// so we hand it the bundled file's address directly ('node-seal-dist' is an alias in vite.config.js).
import SEAL from 'node-seal';
import sealWasmUrl from 'node-seal-dist/seal_throws.wasm?url';

export const loadSeal = () => SEAL({ locateFile: () => sealWasmUrl });

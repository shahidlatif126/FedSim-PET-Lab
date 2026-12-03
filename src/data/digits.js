// digits.js — the UCI "Optical Recognition of Handwritten Digits" dataset as distributed with
// scikit-learn: 1,797 images of 8 × 8 pixels (values 0–16) with labels 0–9.
// Licence: CC BY 4.0 (Alpaydin & Kaynak, UCI Machine Learning Repository).
// File format (digits.bin): 1,797 records of 65 bytes = 64 pixels, then the label.
import { makeRng, shuffle } from '../fedsim/fl-core.js';

export const RECORD = 65;
export const FEATURES = 64;
export const CLASSES = 10;

/** Parse digits.bin into { x: Float64Array[] scaled to 0–1, y: number[] }. */
export function parseDigits(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (b.length % RECORD !== 0) throw new Error('digits.bin has an unexpected size');
  const n = b.length / RECORD, x = [], y = [];
  for (let i = 0; i < n; i++) {
    const r = b.subarray(i * RECORD, (i + 1) * RECORD);
    x.push(Float64Array.from(r.subarray(0, FEATURES), (v) => v / 16));
    y.push(r[FEATURES]);
  }
  return { x, y };
}

/** A fixed, seeded train/test split (the test set is the same for every run with the same seed). */
export function splitDigits(data, testSize = 297, seed = 2024) {
  const idx = shuffle(Array.from({ length: data.y.length }, (_, i) => i), makeRng(seed));
  const pick = (ids) => ({ x: ids.map((i) => data.x[i]), y: ids.map((i) => data.y[i]) });
  return { train: pick(idx.slice(testSize)), test: pick(idx.slice(0, testSize)) };
}

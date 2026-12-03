// logreg.js — multinomial logistic regression (softmax) in plain JavaScript.
// Parameters are one flat vector: W (classes × features, row by row) followed by b (classes).
// Small enough (650 numbers for 8 × 8 digits) to encrypt every round, and its weights for each
// class look like that digit — which is what makes a plain update so revealing.

export const paramCount = (features, classes) => classes * features + classes;

export function zeros(features, classes) {
  return new Float64Array(paramCount(features, classes));
}

/** Class probabilities for one input. */
export function predictProba(w, x, features, classes) {
  const logits = new Float64Array(classes);
  for (let c = 0; c < classes; c++) {
    let s = w[classes * features + c];
    const row = c * features;
    for (let j = 0; j < features; j++) s += w[row + j] * x[j];
    logits[c] = s;
  }
  const m = Math.max(...logits);
  let z = 0;
  for (let c = 0; c < classes; c++) { logits[c] = Math.exp(logits[c] - m); z += logits[c]; }
  for (let c = 0; c < classes; c++) logits[c] /= z;
  return logits;
}

/** Accuracy and mean cross-entropy loss on a dataset { x, y }. */
export function evaluate(w, data, features, classes) {
  let correct = 0, loss = 0;
  data.x.forEach((x, i) => {
    const p = predictProba(w, x, features, classes);
    let best = 0;
    for (let c = 1; c < classes; c++) if (p[c] > p[best]) best = c;
    if (best === data.y[i]) correct++;
    loss -= Math.log(Math.max(p[data.y[i]], 1e-12));
  });
  return { accuracy: correct / data.y.length, loss: loss / data.y.length };
}

/**
 * Local training: `epochs` passes of mini-batch SGD over the client's samples, starting from the
 * global model. Returns the new parameters. `rng` shuffles the batches (seeded, so runs repeat).
 */
export function trainLocal(global, data, idx, { features, classes, epochs = 2, lr = 0.5, batch = 16, rng }) {
  const w = Float64Array.from(global);
  const grad = new Float64Array(w.length);
  const order = idx.slice();
  for (let ep = 0; ep < epochs; ep++) {
    for (let i = order.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [order[i], order[j]] = [order[j], order[i]];
    }
    for (let s = 0; s < order.length; s += batch) {
      const ids = order.slice(s, s + batch);
      grad.fill(0);
      for (const k of ids) {
        const x = data.x[k], p = predictProba(w, x, features, classes);
        p[data.y[k]] -= 1; // d(cross-entropy)/d(logits)
        for (let c = 0; c < classes; c++) {
          const row = c * features, g = p[c];
          for (let j = 0; j < features; j++) grad[row + j] += g * x[j];
          grad[classes * features + c] += g;
        }
      }
      const step = lr / ids.length;
      for (let q = 0; q < w.length; q++) w[q] -= step * grad[q];
    }
  }
  return w;
}

// glyphs.js — demo client updates that carry a visible pattern (a digit), standing in for the
// information a real model update leaks (FedSim Studio's gradient-inversion lab recovers images
// from updates). In the Protocol Playground, a readable update shows its digit; a ciphertext or
// a share looks like noise.
import { makeRng } from '../fedsim/fl-core.js';

const FONT = {
  0: ['..####..', '.##..##.', '.##..##.', '.##..##.', '.##..##.', '.##..##.', '..####..', '........'],
  1: ['...##...', '..###...', '...##...', '...##...', '...##...', '...##...', '..####..', '........'],
  2: ['..####..', '.##..##.', '.....##.', '....##..', '...##...', '..##....', '.######.', '........'],
  3: ['..####..', '.##..##.', '.....##.', '...###..', '.....##.', '.##..##.', '..####..', '........'],
  4: ['....##..', '...###..', '..####..', '.##.##..', '.######.', '....##..', '....##..', '........'],
  5: ['.######.', '.##.....', '.#####..', '.....##.', '.....##.', '.##..##.', '..####..', '........'],
  6: ['..####..', '.##.....', '.#####..', '.##..##.', '.##..##.', '.##..##.', '..####..', '........'],
  7: ['.######.', '.....##.', '....##..', '...##...', '...##...', '...##...', '...##...', '........'],
  8: ['..####..', '.##..##.', '.##..##.', '..####..', '.##..##.', '.##..##.', '..####..', '........'],
  9: ['..####..', '.##..##.', '.##..##.', '..#####.', '.....##.', '....##..', '..###...', '........'],
};

/** 64 pixels (0 or 1) of a digit, row by row. */
export function glyphPixels(digit) {
  return FONT[digit].join('').split('').map((c) => (c === '#' ? 1 : 0));
}

/** The digit shown by each client in the demo (different digits, so they can be told apart). */
export const clientDigit = (c) => (c * 3 + 2) % 10;

/**
 * `clients` updates of 64 values: the client's digit drawn with weight `ink` on top of small noise.
 * Norm ≈ ink · √(pixels lit) ≈ 0.09 for ink = 0.02, well inside the ZK lab's default bound.
 */
export function glyphUpdates(clients, seed = 7, ink = 0.02, noise = 0.002) {
  const rng = makeRng(seed);
  const gauss = () => {
    let u = 0;
    while (u === 0) u = rng();
    return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * rng());
  };
  return Array.from({ length: clients }, (_, c) => Float64Array.from(glyphPixels(clientDigit(c)), (p) => p * ink + gauss() * noise));
}

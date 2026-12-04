# Third-party licence register

Every library the PET Lab ships to the browser or uses to build it, with its licence.
Update this file whenever a dependency is added, removed or upgraded.

| Library | Version | Used for | Licence | Ships in the website? |
|---|---|---|---|---|
| [paillier-bigint](https://github.com/juanelas/paillier-bigint) | 3.4.3 | Paillier encryption (Lab 1) | MIT | Yes |
| [node-seal](https://github.com/s0l0ist/node-seal) (Microsoft SEAL 4.1 in WebAssembly) | 7.0.0 | CKKS encryption (Lab 1) | MIT (SEAL itself: MIT) | Yes |
| [@aztec/bb.js](https://github.com/AztecProtocol/aztec-packages) (Barretenberg) | 5.3.0 | UltraHonk proving and verification (Lab 3) | MIT | Yes |
| [@noir-lang/noir_js](https://github.com/noir-lang/noir) | 1.0.0 | Running the Noir circuit (Lab 3) | MIT OR Apache-2.0 | Yes |
| [@noir-lang/acvm_js](https://github.com/noir-lang/noir) | 1.0.0 | Noir witness execution (WebAssembly) | MIT | Yes |
| [@noir-lang/noirc_abi](https://github.com/noir-lang/noir) | 1.0.0 | Noir input encoding (WebAssembly) | MIT OR Apache-2.0 | Yes |
| [@noir-lang/noir_wasm](https://github.com/noir-lang/noir) | 1.0.0 | Compiling the circuit (build tool only) | MIT OR Apache-2.0 | No |
| [Vite](https://vite.dev) | 8.4.1 | Building the website (build tool only) | MIT | No |

**Downloaded at run time (not stored in this repository):** the Aztec Ignition trusted setup
(“CRS”, the first 131,072 BN254 points, about 4 MB) is fetched by the prover from
`crs.aztec-cdn.foundation` when a student first runs Lab 3.

**Data:** `src/data/digits.bin` is the UCI "Optical Recognition of Handwritten Digits" dataset
(E. Alpaydin and C. Kaynak, UCI Machine Learning Repository, https://doi.org/10.24432/C50P49), in the
8 × 8 form distributed with scikit-learn. Licence: CC BY 4.0, which allows reuse with attribution.

**Reused code:** `src/fedsim/` is copied from FedSim Studio (same author).

The PET Lab itself is released under the **MIT License** (see [LICENSE](LICENSE)). All licences above are permissive and
compatible with it; the dataset's CC BY 4.0 licence requires the attribution given above.

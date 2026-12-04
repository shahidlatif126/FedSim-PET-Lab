<p align="center">
  <img src="public/fedsim-pet-logo.png" alt="FedSim Studio — Federated Learning &amp; Privacy Simulation Platform" width="560">
</p>

<h1 align="center">FedSim Studio · PET Lab</h1>

<p align="center"><strong>Privacy-Enhancing Technologies for Federated Learning — real cryptography, running in your browser</strong></p>

<p align="center">Developed by: <strong>Shahid Latif</strong></p>

<p align="center">
  <a href="https://shahidlatif126.github.io/FedSim-PET-Lab/"><b>▶ Open the lab</b></a> ·
  <a href="https://shahidlatif126.github.io/FedSim-Studio/">Companion: FedSim Studio</a> ·
  <a href="#the-seven-labs">Labs</a> ·
  <a href="LICENSE">MIT License</a>
</p>

---

## Overview

**FedSim Studio · PET Lab** is an open, interactive teaching lab for the privacy-enhancing technologies that protect federated
learning: **homomorphic encryption**, **secret sharing and secure aggregation**, **zero-knowledge proofs** and **differential privacy**.

Students do not watch animations of these techniques. They run them: Paillier and CKKS (Microsoft SEAL) encrypt real model
updates, the SecAgg and SecAgg+ protocols agree keys and mask updates with the browser's own cryptography, Noir circuits produce
real zero-knowledge proofs, and a Rényi-DP accountant tracks the privacy budget. Every message is recorded, so students can see
exactly what each party — the server, a key holder, an aggregation party, an eavesdropper, or a group of colluders — can and cannot learn.

Everything runs locally in the browser. There is no server, no account and no data upload; a static site on GitHub Pages is all it needs.
The lab is the companion to [FedSim Studio](https://shahidlatif126.github.io/FedSim-Studio/), whose federated-learning engine it reuses.

## Key features

- **Real cryptography, at classroom scale.** Paillier (paillier-bigint), CKKS and BFV (Microsoft SEAL via node-seal), Shamir sharing,
  SecAgg/SecAgg+ (WebCrypto ECDH, AES-GCM, AES-CTR), and UltraHonk proofs of Noir circuits (Barretenberg).
- **Real federated training.** A digit recogniser trained across up to 50 clients on the UCI handwritten-digits data, with every protection
  applied inside the training loop — and the accuracy cost of each measured, not assumed.
- **The attacker's view.** A shared message log and a replayable sequence chart show who can read every message, alone, colluding, or
  on the network, with message contents drawn as images: readable updates show a digit, ciphertexts and shares look like noise.
- **Honest limits.** Insecure parameters are refused by the 128-bit security check; levels and noise budgets run out; secure aggregation
  aborts when too few clients survive; proofs stop only what their statement covers. The labs make these limits visible.
- **Design and trade-offs.** A Threat Model Builder, a Trade-off Explorer calibrated with the lab's own measurements, and a Pipeline Builder
  that combines techniques into one real training run and scores it against a capstone brief.
- **Ready for class.** Seven worksheets with teacher reference answers, all reproducible from fixed seeds; 109 self-tests that run in the
  browser and before every deployment.

## Dashboards

| Tab | Dashboard | What students do |
|---|---|---|
| Threat Model Builder | Threat Model Builder | Choose a scenario (hospitals, phones, banks) or threats; build a stack from 11 techniques; read a coverage matrix with a reason in every cell, conflict warnings, costs, and a suggested stack |
| Protocol Playground | Protocol Playground | Replay one round (no protection, Paillier, CKKS, Shamir, ZK) message by message; pick any coalition as the attacker, with or without TLS |
| Encryption (HE) | Encrypted training | Train with plain, Paillier and CKKS aggregation; compare accuracy, time and bytes; see what a plain update reveals |
| | HE Inspector | Choose CKKS or BFV parameters; see insecure settings refused; pack models into slots; spend levels and noise budget |
| Secret Sharing & SecAgg | Share Explorer | Split a handwritten digit into shares; collude on a threshold ring; see that too few shares fit any other digit; aggregate with dropouts |
| | SecAgg Arena | Run SecAgg and SecAgg+ with up to 150 clients; neighbour graph, the four rounds, dropout recovery, cost curves to 10,000 clients |
| Zero-Knowledge | ZKP Studio | Prove "length ≤ B" or "every weight ≤ c" for a whole hidden model update; a gallery of cheating clients; catch poisoners hidden by secure aggregation |
| Design & Trade-offs | Trade-off Explorer | Compare techniques on seven axes and scale costs to real model and client sizes |
| | Pipeline Builder | Combine secure aggregation or HE, distributed or central DP, ZK proofs and robust rules into one training run; saved runs, CSV/JSON export, capstone scoring |

## The seven labs

Each worksheet takes about an hour and ends with teacher reference answers.

| Lab | Question | Dashboards |
|---|---|---|
| [1 · Who do you trust?](LAB1.md) | Which party could learn or break what — and which technique stops them? | Threat Model Builder, Protocol Playground |
| [2 · Adding encrypted numbers](LAB2.md) | Can a server sum updates it cannot read — and what does that cost? | Encrypted training |
| [3 · Inside CKKS](LAB3.md) | What do homomorphic encryption's parameters really control? | HE Inspector |
| [4 · Splitting secrets](LAB4.md) | How many colluders does it take — and how many dropouts can it survive? | Share Explorer |
| [5 · Secure aggregation at scale](LAB5.md) | How do real systems hide updates when thousands of clients drop out? | SecAgg Arena |
| [6 · Proving without showing](LAB6.md) | Can zero-knowledge proofs catch a poisoner nobody can see? | ZKP Studio |
| [7 · Capstone: design a PET stack](LAB7.md) | What would you deploy for a hospital consortium, and what would it cost? | Trade-off Explorer, Pipeline Builder |

**Suggested course of use.** Labs 1–2 introduce the threat model and encrypted aggregation; Labs 3–6 each go deep on one family of
techniques; Lab 7 is a scored design challenge (100 points) that brings them together. Labs can also be used on their own.

## Measured performance

Chrome on a 2-thread test machine (zero-knowledge proofs on a 12-thread PC, one thread used). Times vary by computer; ratios do not.

| Operation | Per client | Upload per client | Error in the sum |
|---|---|---|---|
| Federated training, 650 weights, 10 clients — no protection | 2 ms per round | 2.5 KB | 0 |
| … Paillier, 2048-bit key | 0.65 s per round | 4.0 KB (1.6×) | 5 × 10⁻⁵ |
| … CKKS, N = 8192 | 20 ms per round | 384 KB (151×) | 2 × 10⁻⁸ |
| Shamir sharing, n = 10, t = 6, 10,000 weights | ≈ 11 ms | 391 KB (10×) | 5 × 10⁻⁵ |
| SecAgg, 50 clients, 1,000 weights, 10% dropout | 12 ms; server 42 ms | 10.3 KB up, 11.5 KB down | 1 × 10⁻⁴ |
| SecAgg+, same, 12 neighbours | 3.4 ms; server 14 ms | 5.3 KB up, 2.9 KB down | 1 × 10⁻⁴ |
| ZK norm proof, 64 values (28,680 gates) | 3.3 s to prove, 1 s to verify | 14.3 KB proof | — |

All three aggregation methods give exactly the same model: 92.9% test accuracy after 10 rounds on the uneven split. The capstone's
reference design (SecAgg+, distributed DP with ε = 9.6, and ZK proofs) reaches 82.5% while stopping every poisoned update.

## Using it in class

1. Open the [live lab](https://shahidlatif126.github.io/FedSim-PET-Lab/) — nothing to install. Chrome, Edge or Firefox on a laptop is recommended.
2. Hand out a worksheet (`LAB1.md` … `LAB7.md`). Students work in pairs; each lab takes about an hour.
3. Use the teacher reference at the end of each worksheet. Outcomes are reproducible: the data split, dropouts and attackers use fixed seeds.
4. The first zero-knowledge proof downloads 4 MB of public setup data from Aztec's CDN; on a restricted school network, check that
   `crs.aztec-cdn.foundation` is reachable.

## Running it locally

Requires [Node.js](https://nodejs.org) 22 or later.

```bash
npm install
npm run dev        # development server with live reload
npm test           # run all 109 self-tests in Node.js
npm run build      # production build into dist/
npm run preview    # serve the production build
npm run compile-circuit   # recompile the Noir circuits after editing them
```

## Deploying your own copy

The site is built and tested by GitHub Actions and published to GitHub Pages.

1. Create a **public** repository using the **SHA-1** object format (the standard checkout action cannot read SHA-256 repositories).
2. Upload the project (keep the folder structure), including `.github/workflows/deploy.yml`.
3. In **Settings → Pages**, set **Source** to **GitHub Actions**.
4. Every push to `main` runs the self-tests, builds the site and deploys it; a failing test stops the deployment.

## Self-tests

109 tests: 44 carried over from FedSim Studio's engine and 65 for the PET Lab, covering the message log and its readability rules,
Paillier packing, CKKS and BFV behaviour, the 128-bit security limits, Shamir sharing (every t-subset rebuilds; every (t − 1)-subset is
consistent with any other secret), SecAgg and SecAgg+ (exact sums with dropouts, aborts below threshold, the never-both-shares safety rule),
the zero-knowledge circuits (their JavaScript mirror agrees with the real circuits), the poisoning experiments, the trade-off model, the
pipeline (real SecAgg+ training equals plain aggregation) and the capstone scoring. Run them on the site with **Run the self-tests**
(top of the page), or with `npm test`.

## Project structure

```
index.html, tests.html        the lab and the self-test page
src/main.js                   page controller and message log view
src/eventlog.js               the shared message log and the "who can read it" rules
src/threats.js                threat model: threats × techniques, conflicts, suggestions
src/tradeoffs.js              Trade-off Explorer model, calibrated with the labs' measurements
src/challenge.js              Lab 7 brief and scoring
src/sequence.js               sequence-chart layout
src/crypto/                   paillier-agg, ckks-agg, aggregators, he-inspector, shamir, share-explorer,
                              secagg, zk-norm, zk-update, plain-agg, seal-loader, compiled circuits (*.json)
src/fl/                       logreg (model), fedavg, poison (attacks), pipeline (combined training)
src/data/                     digits.bin + digits.js (UCI handwritten digits), synthetic and glyph updates
src/fedsim/                   the FedSim Studio engine, reused unchanged (partitions, DP accountant, robust rules)
src/workers/                  Web Workers: all cryptography and training run off the main thread
src/ui/                       one module per dashboard, plus the shared chart
circuits/                     Noir sources: norm_bound (64 values), update_norm and update_maxabs (650 values)
tests/                        fedsim-tests.js, pet-tests.js, run-node.mjs
LAB1.md … LAB7.md             worksheets with teacher reference answers
.github/workflows/deploy.yml  test, build and deploy to GitHub Pages
```

## Scope and limitations

This is a teaching tool. The cryptography comes from established libraries, but the protocols around it are simplified for
teaching and **have not been audited: do not use this code to protect real data.** In particular:

- Protocols assume honest-but-curious parties unless a lab says otherwise; malicious-security extensions are discussed, not implemented.
- Single-key HE uses one key holder; threshold HE appears in the threat model but is not implemented.
- In the poisoning and pipeline experiments, each client's statement is checked with the circuits' exact arithmetic, and the proof's cost is
  the one measured in the ZKP Studio; producing a real proof for every client in every round would take minutes per round. The ZKP Studio
  produces and verifies real proofs.
- The zero-knowledge proofs bind each statement to a commitment; linking that commitment to the masked update inside secure aggregation
  (as research systems do) is described rather than implemented.
- Proving runs on one thread, because GitHub Pages cannot send the headers that enable multi-threaded WebAssembly.
- Costs at large scale (Trade-off Explorer, SecAgg Arena) are projections from measured unit costs, not runs at that scale.

## Licence and data

The PET Lab is released under the **[MIT License](LICENSE)** © 2026 Shahid Latif.

Third-party libraries are all permissively licensed (MIT or Apache-2.0); see [LICENSES-THIRD-PARTY.md](LICENSES-THIRD-PARTY.md).
The handwritten-digits data is the UCI *Optical Recognition of Handwritten Digits* dataset by E. Alpaydin and C. Kaynak
(doi:10.24432/C50P49), licensed under CC BY 4.0. The public setup for zero-knowledge proofs is downloaded at run time from Aztec's CDN.

## How to cite

If you use the PET Lab in teaching or research, please cite it:

```bibtex
@software{latif2026fedsimpetlab,
  author  = {Latif, Shahid},
  title   = {{FedSim Studio PET Lab}: Privacy-Enhancing Technologies for Federated Learning},
  year    = {2026},
  url     = {https://github.com/shahidlatif126/FedSim-PET-Lab},
  note    = {Interactive browser-based teaching lab. Live version: https://shahidlatif126.github.io/FedSim-PET-Lab/}
}
```

## Acknowledgements

The PET Lab builds on open-source work by the teams behind Microsoft SEAL and node-seal, paillier-bigint, Noir and Barretenberg (Aztec),
and Vite. The techniques it teaches come from, among others: Paillier (EUROCRYPT 1999); Shamir, "How to share a secret" (CACM 1979);
Cheon, Kim, Kim and Song, CKKS (ASIACRYPT 2017); Fan and Vercauteren, BFV (2012); McMahan et al., FedAvg (AISTATS 2017);
Bonawitz et al., "Practical Secure Aggregation for Privacy-Preserving Machine Learning" (CCS 2017); Bell et al., "Secure Single-Server
Aggregation with (Poly)Logarithmic Overhead" (CCS 2020); McMahan et al., DP-FedAvg (ICLR 2018); Mironov, Rényi differential privacy
(CSF 2017); and Bagdasaryan et al., "How To Backdoor Federated Learning" (AISTATS 2020).

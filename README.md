<p align="center">
  <img src="public/fedsim-pet-logo.png" alt="FedSim Studio — Federated Learning &amp; Privacy Simulation Platform" width="560">
</p>

<h1 align="center">FedSim Studio · PET Lab</h1>
<p align="center"><strong>Privacy-Enhancing Technologies for Federated Learning, running in your browser</strong></p>
<p align="center">Developed by: <strong>Shahid Latif</strong></p>

**▶ Run the lab:** https://shahidlatif126.github.io/FedSim-PET-Lab/ <br>
**Companion simulator:** [FedSim Studio](https://shahidlatif126.github.io/FedSim-Studio/)

---

## What it is

The PET Lab lets students run real privacy-enhancing cryptography on federated-learning model
updates and see what every party can and cannot learn. All computation happens in the
student's browser. Nothing is uploaded and there is no server.

The lab is organised as **dashboards** (the tabs on the page) and **labs** (worksheets that use them).

| Dashboard | What students do |
|---|---|
| **Threat Model Builder** | Pick a scenario (hospitals, phones, banks) or tick threats; build a stack from 11 techniques; see a threats × techniques coverage matrix with a reason in every cell, conflict warnings, costs and a suggested stack |
| **Protocol Playground** | Run one round (no protection, Paillier, CKKS, Shamir, ZK proof) with four clients and replay it message by message on a sequence chart; tick parties in the **attacker's view** (alone or colluding, with or without TLS) and everything they cannot read turns grey; click any message to see its bytes as a picture |
| **Encryption (HE)** | **Encrypted training:** train a digit recogniser with federated learning while the server sums updates in the clear, under **Paillier**, or under **CKKS** (Microsoft SEAL); compare accuracy per round, time and bytes, and see what a plain update reveals. **HE Inspector:** choose CKKS or BFV parameters, see the 128-bit security check refuse unsafe settings, pack a model into slots, and apply operations while watching levels, noise budget, precision and ciphertext size. **One-round benchmark:** time a single encrypted round at larger sizes |
| **Secret Sharing & SecAgg** | **Share Explorer:** split a handwritten digit with additive (n-of-n) or Shamir (t-of-n) sharing and see each share as noise; pick colluders on a threshold ring and see that too few shares fit *any* other digit; aggregate five clients with parties and clients dropping out, with a who-sends-to-whom table. **SecAgg Arena:** run the real SecAgg and SecAgg+ protocols (Diffie–Hellman masks, encrypted Shamir shares, dropout recovery) with up to 150 clients; see the neighbour graph, the four rounds, the safety rule, and cost curves projected to 10,000 clients. **One-round benchmark:** Shamir aggregation at 10,000 weights |
| **Zero-Knowledge** | **ZKP Studio:** clients prove statements about their *whole* hidden model update (650 weights) — "length ≤ B" or "every weight ≤ c" — with real Noir circuits and UltraHonk proofs; a cheating gallery (boosted, concentrated, reversed, label-flipped, forged, loose-bound and borrowed proofs) shows which server check stops each; **Catch the poisoner** trains with attackers hidden by secure aggregation, with and without proof checks. **Quick proof:** the original 64-value norm proof |

A shared **message log** records every message the protocols send: its size, a picture of its bytes,
and who can read it. Every dashboard is a view of that log.

### Labs

| Lab | Question | Status |
|---|---|---|
| [**1 · Who do you trust?**](LAB1.md) | Which party could learn or break what? | ✅ Ready |
| [**2 · Adding encrypted numbers**](LAB2.md) | Can a server sum updates it cannot read? | ✅ Ready |
| [**3 · Inside CKKS**](LAB3.md) | What do the parameters really control? | ✅ Ready |
| [**4 · Splitting secrets**](LAB4.md) | How many colluders does it take? | ✅ Ready |
| [**5 · Secure aggregation at scale**](LAB5.md) | What happens when clients drop out? | ✅ Ready |
| [**6 · Proving without showing**](LAB6.md) | Can we catch a poisoner we cannot see? | ✅ Ready |
| 7 · Capstone: design a PET stack | What would you deploy, and at what cost? | Next |

## Measured performance (Chrome)

| Run | Per client | Upload per client | Error in the sum |
|---|---|---|---|
| Federated training, 650 weights, 10 clients: no protection | 2 ms per round | 2.5 KB | 0 |
| … with Paillier 2048-bit | 0.65 s per round | 4.0 KB (1.6×) | 5 × 10⁻⁵ |
| … with CKKS N = 8192 | 20 ms per round | 384 KB (151×) | 2 × 10⁻⁸ |
| Shamir n = 10, t = 6, 2 dropouts, 10,000 weights | ≈ 11 ms to share | 391 KB (10×) | 5 × 10⁻⁵ |
| SecAgg, 50 clients, 1,000 weights, 10% dropout | 12 ms per client; server 42 ms | 10.3 KB up, 11.5 KB down | 1 × 10⁻⁴ |
| SecAgg+, same, 12 neighbours | 3.4 ms per client; server 14 ms | 5.3 KB up, 2.9 KB down | 1 × 10⁻⁴ |
| ZK norm proof (64 values, 28,680 gates), one thread | 3.3 s to prove, 1 s to verify | 14.3 KB proof | — |

All three protections give exactly the same test accuracy in every round (92.9% after 10 rounds on the uneven split).
Timings are from a 2-thread test machine, except the ZK proof, which was measured on the live site on a 12-thread PC.

## Repository layout

```
index.html, tests.html      the lab page and the self-test page
src/main.js                 page controller (tabs, crypto dashboards, message log view)
src/eventlog.js             the shared message-log format and the "who can read it" rules
src/threats.js              the Threat Model Builder's knowledge: threats × techniques, conflicts, suggestions
src/sequence.js             sequence-chart layout for the Protocol Playground
src/ui/                     threat-view.js, playground-view.js, training-view.js, inspector-view.js, share-view.js,
                            arena-view.js, studio-view.js, linechart.js, workers.js
src/crypto/                 plain-agg.js, paillier-agg.js, ckks-agg.js, shamir.js, zk-norm.js, seal-loader.js,
                            norm_bound.json (compiled circuit)
src/workers/                he.worker.js, smpc.worker.js, zk.worker.js (cryptography runs off the main thread)
src/data/                   digits.bin + digits.js (UCI handwritten digits), updates.js, glyphs.js
src/fl/                     logreg.js (softmax regression), fedavg.js (FedAvg with a pluggable summing step)
src/crypto/aggregators.js   plain / Paillier / CKKS summing with keys set up once
src/crypto/he-inspector.js  HE Inspector engine: security check, CKKS levels and scale, BFV noise budget
src/crypto/share-explorer.js  Share Explorer engine: splitting, rebuilding, "any other secret fits", dropouts
src/crypto/secagg.js        SecAgg / SecAgg+ (WebCrypto ECDH, AES-GCM, AES-CTR masks), Harary graph, cost model
src/crypto/zk-update.js     encoding and bounds for the update circuits, and a JavaScript mirror of their checks
src/fl/poison.js            attacks and FedAvg rounds where the server accepts only clients whose statements hold
src/fedsim/                 the FedSim Studio engine, reused unchanged
circuits/                   Noir sources: norm_bound (64 values), update_norm and update_maxabs (650 values, packed
                            Pedersen commitment); compiled with `npm run compile-circuit`
tests/                      fedsim-tests.js, pet-tests.js, run-node.mjs
LAB1.md – LAB6.md           lab worksheets with teacher reference values
scripts/compile-circuit.mjs recompiles the circuits into src/crypto/*.json
public/                     logo and icons
.github/workflows/deploy.yml  test, build and deploy to GitHub Pages
```

## Self-tests

105 tests: 44 carried over from FedSim Studio, plus 61 for the PET Lab: the event log and its
"who can read it" rules (including collusion thresholds and TLS), Paillier packing, CKKS, Shamir
sharing (prime, reconstruction, dropouts, collusion, uniformity), the circuit, the threat model
(complete matrix, conflicts, scenario suggestions, every one of the 63 threat combinations), the sequence chart,
the digits data, the model, encrypted training (Paillier and CKKS give exactly the plain accuracy every round), and the
HE Inspector (security limits match SEAL, levels, scale vs precision, BFV noise budget), and the Share Explorer
(every t-subset rebuilds; every (t − 1)-subset fits any other secret; dropout limits), and secure aggregation (masks cancel,
exact sums with 20% dropouts, aborts below threshold, never both shares of one client, cost-model growth rates), and the
ZKP Studio (the JavaScript mirror and the real circuits agree in 20 cases; commitments; which attacks each proof stops).

* In the browser: open **Self-tests** on the site.
* On a computer with Node.js 22: `npm install`, then `npm test`.
* On GitHub: the deploy workflow runs them first, and a failing test stops the deployment.

## Updating the site

Upload the changed and new files with **Add file → Upload files** (drag the folders, so the structure is kept)
and commit to `main`. GitHub re-tests and re-deploys automatically; check the **Actions** tab for the green tick.

First-time setup (already done): a repository using the **SHA-1** object format, **Settings → Pages → Source:
GitHub Actions**, and the workflow file `.github/workflows/deploy.yml`.

## Running it on your own computer

```
npm install
npm run dev        # live development server
npm run build      # production build into dist/
npm run preview    # serve the production build
```

## Notes

* **Data.** The handwritten-digits dataset is the UCI "Optical Recognition of Handwritten Digits" set
  (CC BY 4.0) as distributed with scikit-learn; see LICENSES-THIRD-PARTY.md.
* **Trusted setup for the ZK proofs.** The first proof downloads 4 MB of Aztec's public trusted-setup
  data from `crs.aztec-cdn.foundation`. A network that blocks that address will show a clear error.
* **Single-threaded proving.** GitHub Pages cannot send the headers that enable multi-threaded
  WebAssembly, so proofs use one thread. The banner at the top of the page shows the status.
* **Teaching code.** The cryptography uses established libraries, but the protocols are simplified
  for teaching (for example, one key holder in Lab 1 and an honest-but-curious setting in Lab 2).
  Do not use this code to protect real data.

## Licence

The licence for the PET Lab code has not been chosen yet. All third-party libraries are permissive
(MIT or Apache-2.0); see [LICENSES-THIRD-PARTY.md](LICENSES-THIRD-PARTY.md).

## Roadmap

Done: Phase 0 (crypto spikes, event log, reused FL engine); Phase 1 (homomorphic encryption): Threat Model Builder,
Protocol Playground, encrypted federated training, HE Inspector; Phase 2 (secret sharing and secure aggregation):
SMPC Share Explorer and SecAgg Arena; Phase 3 (zero-knowledge): ZKP Studio. Labs 1–6 are ready.

Next, Phase 4 (integration): the **Trade-off Explorer** (privacy, accuracy and cost of every technique on one chart, fed by the
measurements from Labs 2–6), the **Pipeline Builder** (combine DP, secure aggregation, HE and proofs into one training run) and the
capstone **Lab 7**: design and defend a PET stack for a real scenario.

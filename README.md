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

This first release contains the three technical foundations of the lab, each working end to end:

| Lab | What students do | What it shows |
|---|---|---|
| **1 · Homomorphic Encryption** | Encrypt 10 clients' updates with **Paillier** or **CKKS** (Microsoft SEAL), add them as ciphertexts, decrypt only the sum | Encryption cost, upload size, precision; why packing matters; Paillier vs CKKS side by side |
| **2 · Secret Sharing (SMPC)** | Split updates into **Shamir shares** across *n* parties, drop parties out, rebuild the sum from any *t* | Dropout tolerance; *t − 1* colluders learn nothing; the bandwidth cost of sharing |
| **3 · Zero-Knowledge Proofs** | Prove with a **Noir** circuit that an update's norm is ≤ *B*, verify it, try to cheat | A cheater cannot prove an oversized update; tampered proofs fail; the server learns nothing else |

A shared **message log** records every message the protocols send, with its size and whether
a chosen viewer (the server, the key holder, one aggregation party, an eavesdropper) can read
its contents.

## Measured performance (headless Chrome, 2 CPU threads)

| Run | Encrypt or share, per client | Upload per client | Error in the sum |
|---|---|---|---|
| Paillier 2048-bit, 10 clients × 2,000 weights | 1.5 s | 12 KB (1.5× plain) | 5 × 10⁻⁵ |
| CKKS N = 8192, 10 clients × 10,000 weights | 20–30 ms | 1.13 MB (29.5× plain) | 3 × 10⁻⁸ |
| Shamir n = 10, t = 6, 2 dropouts, 10 × 10,000 | ≈ 11 ms | 391 KB (10× plain) | 5 × 10⁻⁵ |

Lab 3 proofs (28,680 gates) took about 1.8 s to generate on one thread during development.

## Repository layout

```
index.html, tests.html      the lab page and the self-test page
src/main.js                 page controller (tabs, controls, message log view)
src/eventlog.js             the shared message-log format used by every dashboard
src/crypto/                 paillier-agg.js, ckks-agg.js, shamir.js, zk-norm.js, seal-loader.js,
                            norm_bound.json (compiled circuit)
src/workers/                he.worker.js, smpc.worker.js, zk.worker.js (cryptography runs off the main thread)
src/data/updates.js         synthetic client updates
src/fedsim/                 the FedSim Studio engine, reused unchanged
circuits/norm_bound/        the Noir source of the norm-bound circuit (with its own tests)
tests/                      fedsim-tests.js, pet-tests.js, run-node.mjs
scripts/compile-circuit.mjs recompiles the circuit into src/crypto/norm_bound.json
public/                     logo and icons
.github/workflows/deploy.yml  test, build and deploy to GitHub Pages
```

## Self-tests

68 tests: 44 carried over from FedSim Studio, plus 24 for the event log, Paillier packing,
CKKS, Shamir sharing (prime, reconstruction, dropouts, collusion, uniformity) and the circuit.

* In the browser: open **Self-tests** on the site.
* On a computer with Node.js 22: `npm install`, then `npm test`.
* On GitHub: the deploy workflow runs them first, and a failing test stops the deployment.

## Publishing on GitHub Pages (first time)

1. Create a new **public** repository named `FedSim-PET-Lab`.
2. Unzip the project and upload its contents with **Add file → Upload files**. Drag the folders
   themselves (`src`, `tests`, `public`, `circuits`, `scripts`) together with the files, so the
   folder structure is kept. Commit to `main`.
3. Folders that start with a dot are often skipped by the upload. Create the workflow by hand:
   **Add file → Create new file**, type the name `.github/workflows/deploy.yml`, paste the
   contents of that file from the zip, and commit.
4. Go to **Settings → Pages** and set **Source** to **GitHub Actions**.
5. Open the **Actions** tab. The “Test and deploy to GitHub Pages” run takes 2–3 minutes. When it is
   green, the lab is live at `https://<your-username>.github.io/FedSim-PET-Lab/`.

From then on, every commit to `main` re-tests and re-deploys automatically. Unlike FedSim Studio,
this site is **built** by GitHub Actions, so the “Deploy from a branch” setting will not work here.

## Running it on your own computer

```
npm install
npm run dev        # live development server
npm run build      # production build into dist/
npm run preview    # serve the production build
```

## Notes

* **Trusted setup for Lab 3.** The first proof downloads 2 MB of Aztec's public trusted-setup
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

Next: the full dashboards from the PET Lab plan — an encrypted training run inside FedSim
Studio's federated loop, a protocol replay timeline built on the message log, threshold and
multi-key HE, secure aggregation with dropout recovery, and ZK-checked robust aggregation.

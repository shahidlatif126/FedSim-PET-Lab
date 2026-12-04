# Lab 7 · Capstone: design a PET stack

**Question:** What would you actually deploy for a hospital consortium, and what would it cost?

**Dashboards:** Design & Trade-offs → *Trade-off Explorer* and *Pipeline Builder (Lab 7)*  
**Time:** about 75 minutes (individually or in pairs)  
**Before you start:** Labs 1–6. This lab uses everything.

---

## The brief

Twenty hospitals train a shared model through a cloud server that nobody fully trusts. In every round about two hospitals
drop out. Two hospitals have been compromised and send boosted, reversed updates. The finished model will be published, so it
needs a formal privacy guarantee. Each hospital has a modest network and computing budget.

The **Pipeline Builder** scores your design out of 100 on what actually happens when it runs:

| Requirement | Points |
|---|---|
| The server cannot read any hospital's update | 15 |
| No single organisation can decrypt individual updates | 15 |
| Every round completes although hospitals drop out | 10 |
| The published model has client-level DP with ε ≤ 10 (δ = 10⁻⁵), without trusting the server to add the noise | 20 |
| The compromised hospitals' boosted updates cannot steer the model | 15 |
| No honest hospital is ever turned away | 5 |
| Test accuracy of at least 80% after the final round | 10 |
| Each hospital sends at most 100 KB and computes at most 30 s per round | 10 |

---

## Part A · Survey the options (15 min)

Open **Design & Trade-offs → Trade-off Explorer**.

1. Compare **Paillier HE**, **SecAgg+** and **ZK norm proofs** on the profile chart. Which axis does each win, and which does each lose?
2. Look at the **All techniques** table. Which two techniques are the only ones that protect the published model? Which is the only
   one in the table that helps against poisoning while updates stay hidden?
3. Set the model size to 1,000,000 weights and 1,000 clients. Which technique's **server** cost becomes impractical? Which technique's
   **client** cost? Use the scaling charts to explain why.
4. Set the model back to 650 weights and 10 clients, then 20. How does the **Keeps accuracy** score of distributed DP change, and why?

---

## Part B · Learn the builder (15 min)

Open **Pipeline Builder (Lab 7)** and stay in **Lab 7 challenge** mode.

1. Run the default design (no protection, no DP, no checks). Read the scorecard. What happened to accuracy, and why?
2. Choose **SecAgg+** and **Coordinate-wise median**. What does the builder say? Connect this to the Threat Model Builder in Lab 1.
3. Choose **Distributed DP** and change σ and the number of rounds. Watch the ε line. What two things lower ε, and what does each cost?

---

## Part C · The challenge (30 min)

Design, run, read the scorecard, improve. Keep at least four of your runs (they are saved automatically) and tick up to three to
compare them on the chart.

1. Record each design you try:

   | Run | Protection | DP (mode, σ, S, rounds) | Proofs? | Score | What it lost |
   |---|---|---|---|---|---|
   | | | | | | |
   | | | | | | |
   | | | | | | |
   | | | | | | |

2. Try **SecAgg+ with distributed DP but without proofs**. What happens to accuracy, and why? *(Who does the clipping?)*
3. Try **central DP** instead of distributed DP with the same σ and rounds. Which requirement fails, and why does the brief rule it out?
4. Try **CKKS** in place of secure aggregation. Which two requirements fail?
5. Reach the highest score you can. Then press **Export runs (CSV)** and keep the file.

---

## Part D · Defend your design (15 min)

Write half a page for the consortium's board:

- **What it protects**, against whom, and what it does *not* protect against (use the threat coverage line under the builder).
- **Whom it trusts** (for example: TLS, that fewer than half of a hospital's neighbours collude with the server, the proof system's setup).
- **What it costs** per hospital per round (time and data), and how that would change for a model with a million weights
  (use the Trade-off Explorer).
- **The remaining risks** (hint: Lab 6, the quiet reversal and label flipping).

---

## Teacher reference

All results are reproducible: the scenario, data split, dropouts and attackers use fixed seeds.

**A1.** Paillier: hides updates and keeps accuracy, but is slow and needs a trusted key holder. SecAgg+: hides updates with no extra
trust and is cheap, but cannot stop poisoning or protect the model. ZK norm proofs: help against poisoning with no extra trust, but hide
nothing and are expensive to compute.
**A2.** Central DP and distributed DP protect the model. ZK norm proofs are the only technique that helps against poisoning while updates
stay hidden (robust aggregation needs to see them, so it is not in this table).
**A3.** SecAgg's server time (about 1.4 hours per round at 1,000 clients and a million weights): every dropped client's masks must be
recomputed with every survivor, so the work grows with n². ZK proofs' client time (hours): proving time grows with the size of the
circuit, which grows with the number of weights. Paillier is also slow per client (about 12 minutes).
**A4.** It rises from 0 (10 clients) to about 3.6 (20 clients) on the 0–5 scale: the same noise is spread over the average of more clients, so it
matters less. (Lab 7's measurements at σ = 2: 51% accuracy with 10 clients, 82% with 20, 91% with 50.)

**B1.** 25/100. Accuracy ends at 52.9% because the two boosted, reversed updates drag the model backwards every round; the server sees
everything, and there is no DP.
**B2.** A conflict: the median must see every update, but SecAgg+ hides them. The builder refuses to run, just as Lab 1's Threat Model
Builder flags robust aggregation + SecAgg.
**B3.** More noise (higher σ) and fewer rounds. More noise costs accuracy; fewer rounds gives the model less time to learn.

**C.** Scores of common designs:

| Design | Score | Accuracy | ε | Loses |
|---|---|---|---|---|
| No protection | 25 | 52.9% | ∞ | curious server, trust, DP, poisoning, accuracy |
| SecAgg+ only | 55 | 52.9% | ∞ | DP, poisoning, accuracy |
| SecAgg+ + ZK proofs | 80 | 92.9% | ∞ | DP |
| SecAgg+ + distributed DP (σ 1.75, S 1) | 75 | 9.4% | 9.6 | poisoning, accuracy |
| SecAgg+ + distributed DP (σ 1, S 1) + ZK | 80 | 88.6% | 19.8 | DP (ε too high) |
| **SecAgg+ + distributed DP (σ 1.75, S 1) + ZK, 10 rounds** | **100** | **82.5%** | **9.6** | — |
| SecAgg + distributed DP (σ 1.75, S 1) + ZK | 100 | 82.5% | 9.6 | — |
| SecAgg+ + distributed DP (σ 2, S 1) + ZK, 12 rounds | 100 | 82.5% | 9.1 | — |
| SecAgg+ + distributed DP (σ 2.5, S 1) + ZK | 90 | 71.0% | 6.3 | accuracy |
| SecAgg+ + central DP (σ 1.75, S 1) + ZK | 70 | 78.5% | 9.6 | DP (server adds noise), accuracy |
| CKKS + distributed DP (σ 1.75, S 1) + ZK | 75 | 82.5% | 9.6 | trust (key holder), budget (408 KB) |
| No protection + median | 50 | 91.2% | ∞ | curious server, trust, DP |

**C2.** Accuracy collapses to about 9%. With distributed DP the *clients* clip their own updates; the attackers simply do not, and
nobody can check, because secure aggregation hides the updates. Proving "‖update‖ ≤ S" with ZK makes the clipping verifiable.
**C3.** The DP requirement fails: with central DP the server adds the noise, so it sees the noise-free sum and must be trusted to add
the noise at all, which is exactly the trust the hospitals do not have. Accuracy also dropped below 80% in this run.
**C4.** Trust (the CKKS key holder could decrypt every hospital's update) and budget (each CKKS ciphertext is about 384 KB, far over 100 KB).
**C5.** 100 is reachable with several designs (see the table). Two parameter facts help: ε depends only on σ and the number of rounds,
and accuracy with 20 hospitals stays above 80% only for σ up to about 2 with 10–12 rounds.

**D.** A strong defence names: protection from the server and network (secure aggregation, TLS) and of the published model (ε ≈ 9.6);
trust in TLS, in fewer than half of each hospital's neighbours colluding with the server, and in the proof system's public setup; costs of
roughly 6.5 s (mostly the proof) and under 20 KB per hospital per round, rising sharply for large models (proof time grows with the
number of weights); and remaining risks: attacks that stay inside the bound (Lab 6's quiet reversal and label flipping), a malicious
server (only partly covered by SecAgg+), and a DP guarantee that holds per hospital but becomes weaker if hospitals share patients.

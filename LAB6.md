# Lab 6 · Proving without showing

**Question:** Secure aggregation hides poisoned updates too. Can zero-knowledge proofs catch a poisoner nobody can see — and what can they *not* catch?

**Dashboard:** Zero-Knowledge → *ZKP Studio (Lab 6)*  
**Time:** about 60 minutes (each real proof takes a few seconds; the first downloads 4 MB of public setup)  
**Before you start:** Lab 5 (secure aggregation). FedSim Studio's attack lab helps.

---

## Background in one paragraph

A **zero-knowledge proof** convinces a verifier that a statement about secret data is true, without revealing the data.
Here the secret is a client's whole model update: all 650 weight changes of Lab 2's digit model. The statement is written as a
**circuit** (in the Noir language): a list of checks the update must pass. The client runs the circuit on its private update; if every
check passes, it can produce a short proof. The circuit also outputs a **commitment** (a hash) to the exact update, which binds the
proof to that update. The server checks the proof, checks that it proves the bound the server asked for, and checks the commitment,
but it never sees the 650 values. If any check in the circuit fails, no valid proof can be made at all.

---

## Part A · Two statements (10 min)

1. Read **The circuit** for both statements (switch between them in step 1). Which inputs are **private**, which are **public**?
   Which line is the actual "rule" in each circuit?
2. Why does the circuit output a commitment? What could a client do if the proof were not tied to a specific update?
3. The length circuit has about 63,000 gates and the per-weight circuit about 30,000. Both commit to the update the same way.
   Where do you think most of the gates go?

---

## Part B · The cheating gallery (20 min)

Keep **B = 5** and **c = 1**. Press **Check every client against both statements**.

1. Fill in the table (✓ = a proof is possible, with the update's measured size in brackets):

   | Client | Length ≤ 5 | Every weight ≤ 1 |
   |---|---|---|
   | Honest | | |
   | Boosted reversal | | |
   | Concentrated push | | |
   | Quiet reversal | | |
   | Label flipping | | |

2. Which attack does the length statement miss but the per-weight statement catch? Why?
3. Two attacks pass **both** statements. Why can no statement about *size* ever catch them?
4. Select **Honest client** and press **Prove and verify**. Record the time to run the circuit, to generate the proof, to verify it,
   and the proof size. Compare the proof size with the plain update (2.5 KB).
5. Now try **Forged proof**, **Loose bound** and **Borrowed proof**. Each is rejected by a *different* server check. Which one, and why?
6. Select **Boosted reversal** and press **Prove and verify**. Which line of the circuit is highlighted, and what does that mean for the client?

---

## Part C · Catch the poisoner (20 min)

In **4 · Catch the poisoner**, keep 2 attackers of 10. For each row, press **Train with and without the check** and record the results:

| Attack | Server requires | Accuracy, no check | Accuracy, with check | Attacker updates rejected | Honest updates rejected |
|---|---|---|---|---|---|
| Boosted reversal | Length proof | | | | |
| Concentrated push | Length proof | | | | |
| Concentrated push | Per-weight proof | | | | |
| Quiet reversal | Both proofs | | | | |
| Label flipping | Both proofs | | | | |

1. For the concentrated push, also note **Other digits read as "0"**. What was the attacker trying to achieve?
2. Was any honest client ever rejected? Why does that matter as much as catching attackers?
3. Lower **B** to 3 and run the boosted reversal again with the length proof. What happens to honest clients now? What is the
   trade-off in choosing B? *(Honest updates in this model have length up to about 4.5 in round 1.)*
4. Try 4 attackers with the quiet reversal. How much damage can attackers do while staying inside every bound?

---

## Part D · Putting it together (10 min)

1. Go back to Lab 1's **Threat Model Builder**, choose **Banks**, and press **Suggest a stack**. Which technique in it did you use today,
   and which threat is it there for? Why is that threat still only *partly* protected?
2. In two or three sentences: what would you need, beyond norm proofs, to stop a quiet reversal or label flipping when updates are hidden?

---

## Teacher reference

The gallery and the poisoning results are reproducible (fixed data split and seeds). Proof timings vary by computer.

**A1.** Private: q, the 650 encoded weight changes. Public: the bound (bound_sq or c_q) and the commitment the circuit outputs. The rules
are `assert(sum_sq <= bound_sq …)` and the two `assert(q[i] … c_q …)` lines.
**A2.** It binds the proof to one exact update. Without it, a client could prove a statement about an honest update and then send a different one.
**A3.** Mostly in the Pedersen hash that builds the commitment. The length check alone costs about 46,000 gates for 650 values; the per-weight
check is cheaper (about 13,000), and the hash adds about 17,000. (Committing to each value separately would cost about 250,000 gates, so the
circuits pack 12 values into each hashed field element.)

**B1.**

| Client | Length ≤ 5 | Every weight ≤ 1 |
|---|---|---|
| Honest | ✓ (3.09) | ✓ (0.71) |
| Boosted reversal | ✗ (30.87) | ✗ (7.12) |
| Concentrated push | ✓ (4.75) | ✗ (1.94) |
| Quiet reversal | ✓ (3.09) | ✓ (0.71) |
| Label flipping | ✓ (3.09) | ✓ (0.71) |

**B2.** The concentrated push: it keeps its total length just under 5, but puts it all into six weights, each changed by 1.94.
**B3.** The quiet reversal is exactly the honest update with its sign flipped, so it has the same size. Label flipping trains on relabelled
data; starting from a blank model, that just swaps which digit's weights receive which change, so its size matches an honest update exactly.
A statement about size cannot tell them apart from honest updates; it would need to check *direction* or *behaviour*.
**B4.** On a typical laptop, one thread: running the circuit takes a few hundred milliseconds; the proof takes several seconds for the length
statement (about twice as long as the per-weight statement, which has half the gates) and about a second to verify. The proof is about 14–15 KB,
roughly 6 times the plain update, and the same size whatever the update.
**B5.** Forged proof: the cryptographic verification fails. Loose bound: the proof is genuine, but its public input is a bound 10 times looser
than the server requires, so the server rejects it. Borrowed proof: the proof is genuine and for the right bound, but its commitment does not
match the commitment the cheater posted with its own masked update.
**B6.** The length assertion (`update norm above the bound`). The client cannot even build a proof: there is no way to make one for a false statement.

**C.** (2 attackers, 10 rounds, uneven split α = 0.5)

| Attack | Server requires | No check | With check | Attackers rejected | Honest rejected |
|---|---|---|---|---|---|
| Boosted reversal | Length proof | 9.1% | 92.9% | 20 of 20 | 0 |
| Concentrated push | Length proof | 81.5% | 81.5% | 0 of 20 | 0 |
| Concentrated push | Per-weight proof | 81.5% | 92.9% | 20 of 20 | 0 |
| Quiet reversal | Both proofs | 86.5% | 86.5% | 0 of 20 | 0 |
| Label flipping | Both proofs | 90.6% | 92.3% | 4 of 20 | 0 |

(92.9% is exactly the accuracy with no attackers at all.)
**C1.** To make the model answer "0": without the check, 16% of the other test digits are read as "0".
**C2.** No. Rejecting honest clients would throw away good data and could be abused to exclude particular clients; a good bound
catches attackers without touching honest updates.
**C3.** The attackers are still caught (20 of 20), but honest clients are now rejected too: 5 in round 1, 3 in round 2 and 2 in round 3
(10 in all), because B = 3 is below their early update lengths of up to 4.5. Final accuracy drops slightly to 91.9%. B must sit above honest
updates but far below damaging ones; a bound that tightens as training settles helps.
**C4.** Accuracy falls to about 64% (from 86.5% with 2 attackers and 92.9% with none), and every proof is still accepted. Attackers inside
every bound cannot wreck the model the way a boosted update does, but enough of them can still do serious damage. Bounds limit the damage
per attacker; they do not prevent it.

**D1.** ZK norm proofs, there for poisoning clients. Partly, because a proof enforces only its statement: small or direction-based attacks that
stay inside the bounds still get through.
**D2.** For example: robust aggregation computed inside secure computation (expensive), proofs of more behavioural statements (such as
"my update was computed by training on data I committed to"), anomaly checks on the decrypted aggregate over time, or limiting how many clients
any one party can control.

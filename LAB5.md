# Lab 5 · Secure aggregation at scale

**Question:** How do real systems hide updates from the server when thousands of clients keep dropping out — and what does it cost?

**Dashboard:** Secret Sharing & SecAgg → *SecAgg Arena (Lab 5)*  
**Time:** about 60 minutes  
**Before you start:** Lab 4 (Shamir sharing and thresholds).

---

## Background in one paragraph

In **SecAgg** (Bonawitz et al., 2017) every pair of clients agrees on a secret by Diffie–Hellman key exchange and expands it
into a random **mask**. The lower-numbered client adds the mask to its update; the higher-numbered one subtracts it. The server
sees only masked updates, and in the sum every mask cancels. Each client also adds a **self-mask**. If a client drops out after
agreeing keys, its pairwise masks would not cancel, so every client first leaves **Shamir shares** of its self-mask seed and of
its mask key with its neighbours (encrypted for each one). Survivors then help the server remove exactly the masks it needs to.
**SecAgg+** (Bell et al., 2020) gives each client only about 2·log₂ n neighbours instead of everyone, so costs stay small as n grows.

---

## Part A · One round, step by step (15 min)

Keep the defaults (50 clients, 1,000 weights, 10% dropout, threshold ½, 12 SecAgg+ neighbours) and press **Run both**.

1. Did both protocols recover the exact sum? Of how many clients?
2. Look at **What the server receives from client 1**. Why does the masked update look like noise, while the final sum is exact?
3. Read the **safety rule** check. For which clients did the server get self-mask shares, and for which mask-key shares?
   Why must honest clients never hand over *both* for the same client?
4. Use **The four rounds** table. In which round do dropped clients disappear? Why is a client that drops in round 2 the
   expensive case for the server?

---

## Part B · SecAgg versus SecAgg+ (15 min)

1. Fill in from the **Results** table:

   | | Neighbours each | Time per client | Server unmasking | Upload per client | Download per client |
   |---|---|---|---|---|---|
   | SecAgg | | | | | |
   | SecAgg+ | | | | | |

2. Compare the two **neighbour graphs** (click each row in the Results table). Why does the SecAgg+ graph still let the masks cancel?
3. Set **Clients n = 150** and press **SecAgg only**. How much did the time per client and the server time grow compared with
   50 clients? Is that closer to ×3 or ×9?

---

## Part C · Dropouts and thresholds (15 min)

Set n = 50 and run **both** protocols for each setting. Record ✓ (exact sum) or ✗ (aborted):

| Dropout | 10% | 20% | 30% | 40% | 50% |
|---|---|---|---|---|---|
| SecAgg, threshold ½ | | | | | |
| SecAgg+, threshold ½ | | | | | |
| SecAgg+, threshold ⅔ | | | | | |

1. Read an abort message. Why does the whole round fail when one client's secret cannot be rebuilt?
2. With dropout 30% and threshold ½, try SecAgg+ with 6, 8, 12 and 16 neighbours. What is the smallest that works?
3. A **lower** threshold survives more dropouts. What does it cost? *(Hint: Lab 4 — how many colluding neighbours, working with the
   server, would it take to rebuild a client's secrets?)*

---

## Part D · Scaling to 10,000 clients (10 min)

Read the three **Scaling up** charts and the note under them (they use timings measured in your own browser).

1. At 10,000 clients, how long would a SecAgg client and the SecAgg server take? And SecAgg+?
2. Which line in which chart grows fastest, and why? *(Think about what the server must do for each dropped client.)*
3. Your phone keyboard is trained with secure aggregation over thousands of phones per round. Which protocol is practical, and why?

---

## Teacher reference

Timings were measured in Chrome on a 2-thread test machine and vary by computer. The ✓/✗ outcomes are reproducible: the Arena
uses a fixed random seed for who drops out.

**A1.** Yes: the exact sum of the 45 survivors (largest difference about 1 × 10⁻⁴, from fixed-point rounding).
**A2.** It carries a self-mask and 49 (SecAgg) or 12 (SecAgg+) pairwise masks, each uniformly random. Every pairwise mask is
added by one client and subtracted by another, and the server removes the self-masks, so only the true sum remains.
**A3.** Self-mask shares for the 45 survivors and mask-key shares for the 5 dropped clients, never both. With both secrets of
one client, the server could remove all of that client's masks and read its individual update. That is exactly what SecAgg
is meant to prevent.
**A4.** Round 2 (masked input). A client that drops there has already agreed masks with all its neighbours, so their masked
updates contain masks that will not cancel. The server must rebuild that client's key and recompute one mask per surviving
neighbour.

**B1.** (50 clients, 10% dropout)

| | Neighbours | Time per client | Server | Upload | Download |
|---|---|---|---|---|---|
| SecAgg | 49 | ≈ 12 ms | ≈ 40 ms | 10.3 KB | 11.5 KB |
| SecAgg+ | 12 | ≈ 3.4 ms | ≈ 14 ms | 5.3 KB | 2.9 KB |

**B2.** Masks are only ever agreed along graph edges, and each mask is added at one end of its edge and subtracted at the
other, so the sum still cancels exactly. Recovery only needs enough of a client's *neighbours* to survive.
**B3.** Per client about ×3 (≈ 39 ms), because each client deals with n − 1 neighbours. The server about ×9 (≈ 380 ms), because
three times as many dropped clients each need three times as many masks recomputed: n².

**C.** (n = 50, outcomes for this seed)

| Dropout | 10% | 20% | 30% | 40% | 50% |
|---|---|---|---|---|---|
| SecAgg, threshold ½ | ✓ | ✓ | ✓ | ✓ | ✗ |
| SecAgg+, threshold ½ | ✓ | ✓ | ✓ | ✗ | ✗ |
| SecAgg+, threshold ⅔ | ✓ | ✗ | ✗ | ✗ | ✗ |

**C1.** Every client's masks must be removed for the sum to be correct. If one survivor's self-mask or one dropped client's mask
key cannot be rebuilt, the result is garbage, so the protocol stops instead (and the round is repeated).
**C2.** 12 neighbours (6 and 8 fail; 12, 16 and more work). More neighbours means each client is less likely to lose too many of them.
**C3.** Privacy. A client's secrets can be rebuilt by any *threshold* of its neighbours; if that many collude with the server, they
could unmask its update. A lower threshold tolerates more dropouts but fewer colluders, the same trade-off as Lab 4 (t − 1 colluders,
n − t dropouts). SecAgg+'s small neighbourhoods are why its guarantees hold "with high probability" against a fraction of corrupt clients.

**D1.** With 1,000 weights and 10% dropout: roughly 2–3 s per SecAgg client and 10–20 minutes for the SecAgg server, against
roughly 5–10 ms per SecAgg+ client (28 neighbours) and 2–3 s for its server. The exact figures change from run to run, because the
projection is calibrated with timings measured during your own run; the gap between the protocols does not.
**D2.** SecAgg's server time: each dropped client (a fixed share of n) needs a mask recomputed for each surviving neighbour (about n),
so it grows with n². Per-client SecAgg costs grow with n; SecAgg+ per-client costs grow only with log n.
**D3.** SecAgg+ (or similar sparse-graph schemes). Phones drop out constantly, and SecAgg's n² server work and per-client n-sized
messages do not scale to thousands of devices per round.

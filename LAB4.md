# Lab 4 · Splitting secrets

**Question:** How many colluders does it take to break secret sharing — and how many dropouts can it survive?

**Dashboard:** Secret Sharing → *Share Explorer (Lab 4)*  
**Time:** about 60 minutes  
**Before you start:** Lab 1 (attacker's view). Lab 2 helps, since the digits are the same dataset.

---

## Background in one paragraph

**Additive sharing** splits a number x into n random numbers that add up to x (modulo a prime). All n are needed to
rebuild it. **Shamir sharing** hides x as the value at 0 of a random polynomial of degree t − 1, and gives party i the value
at i. Any t points fix the polynomial, so any t parties can rebuild x; with t − 1 points, every possible x is still equally
likely. Both are *linear*: parties can add the shares they hold, and the sums are shares of the total. That is how
secret-shared aggregation lets a server learn only the sum of the clients' updates.

---

## Part A · Three servers, additive sharing (15 min)

Choose **Additive (all n needed)** and set **Parties n = 3**. Pick a digit.

1. Look at the three shares. Can you see the digit in any of them? Click **Another handwriting** a few times: do the shares
   change in a way that tells you anything?
2. Click Party 1's share (Party 1 colludes). What do they rebuild? Now add Party 2. And Party 3?
3. With Parties 1 and 2 colluding, use **Could the secret be another digit?** to pick a different digit. What does the
   message say, and why does it prove that the two colluders learn nothing?
4. In **3 · Aggregate**, take Party 2 offline. What happens? What does this tell you about using additive sharing with
   unreliable servers?

---

## Part B · Shamir: any t of n (15 min)

Choose **Shamir (any t of n)** with **n = 5, t = 3**.

1. Press **Collude: one too few**, then **Collude: just enough**. What changes?
2. Try different groups of 3 parties on the ring (e.g. P2, P4, P5). Does it matter *which* 3?
3. Keep n = 5 and fill in the table. For each t, note how many colluding parties and how many dropped parties the scheme survives:

   | t | 2 | 3 | 4 | 5 |
   |---|---|---|---|---|
   | Colluders survived | | | | |
   | Dropped parties survived | | | | |

4. Write the general rule for n parties and threshold t. Which t makes Shamir behave like additive sharing?

---

## Part C · Aggregation with dropouts (15 min)

Keep Shamir with n = 5, t = 3 and look at **3 · Aggregate, with dropouts**.

1. What does the server rebuild? Why is it not any single client's digit?
2. Take parties offline one at a time. After how many does the round fail? Does the failure point match Part B3?
3. Bring all parties back and take **Client 3** offline. Whose digits are in the result now? Why is it fine for a client
   to drop out *before* sending, but a problem if it sends shares to only some parties? *(Think about what each party would add up.)*
4. Read the **Who sends what to whom** table. How many bytes does each client send compared with its plain update? How does
   this grow with n?
5. Press **Show this round in the message log**. In the log, choose **View as: the server**, then **aggregation party 1**.
   Which messages can each read, and why? *(Hint: the server holds at least t of the party sums.)*

---

## Part D · Design (10 min)

A consortium of 8 hospitals wants secret-shared aggregation across **7** independent aggregation servers. Servers are
run by different organisations; at most 2 might collude, and on a bad day 3 might be unreachable.

1. Which values of t work? Which would you pick, and why?
2. What else must be true for this to be safe? *(Look back at the Threat Model Builder from Lab 1: think about the network,
   about servers that cheat rather than just look, and about poisoning.)*

---

## Teacher reference

**A1.** No: each share is uniformly random, and a new handwriting gives completely different noise.
**A2.** 1 or 2 colluders rebuild noise; all 3 rebuild the digit exactly.
**A3.** It shows a valid set of shares for the other digit that agrees with every share the colluders hold. Their view is
equally consistent with any secret, so it tells them nothing: this is *perfect* (information-theoretic) secrecy, not just
"hard to break".
**A4.** The sum is lost: additive sharing needs every party. It survives 2 colluders out of 3 but no dropouts.

**B1.** With 2 of t = 3 the result is noise; with 3 it is the exact digit. **B2.** No: any 3 rebuild it.
**B3.**

| t | 2 | 3 | 4 | 5 |
|---|---|---|---|---|
| Colluders survived | 1 | 2 | 3 | 4 |
| Dropped parties survived | 3 | 2 | 1 | 0 |

**B4.** Up to t − 1 colluders and n − t dropouts. t = n behaves like additive sharing: maximum privacy, no dropout tolerance.
Raising t trades dropout tolerance for privacy, one for one.

**C1.** The average of the online clients' digits: a blur. The server learns only the sum, never an individual update.
**C2.** It survives 2 dropped parties and fails at the 3rd (only 2 left, fewer than t = 3), matching B3.
**C3.** Clients 1, 2, 4 and 5. A client that never sends is simply left out by every party. A client whose shares reach
only some parties leaves the parties adding up *different* sets of clients, so their sums are not shares of one common total
and the rebuilt result would be wrong. Real protocols first agree on the list of clients to include.
**C4.** n shares of 256 B each: 1.3 KB for n = 5, which is 5× the plain update. Upload grows linearly with n.
**C5.** The server can read the party sums (it holds at least t of them, so together they reveal the sum) and the rebuilt
result, but no client's shares. Party 1 holds one share of each client, fewer than t, so it can read nothing.

**D1.** Up to 2 colluders needs t ≥ 3; surviving 3 unreachable servers needs t ≤ 7 − 3 = 4. So t = 3 or t = 4. t = 4 gives a
safety margin against collusion (3 colluders still learn nothing) while still surviving exactly 3 dropouts. t = 3 survives
4 dropouts but only 2 colluders.
**D2.** Shares must travel over encrypted channels (an eavesdropper who captures t shares rebuilds an update). Basic secret
sharing assumes servers are honest-but-curious: a server that sends a wrong sum can corrupt the result undetected (verifiable
aggregation helps). And hiding updates means the server cannot inspect them for poisoning (ZK norm proofs help, as in Lab 1's
suggested stacks).

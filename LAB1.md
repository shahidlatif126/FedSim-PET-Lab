# Lab 1 · Who do you trust?

**Question:** Which party in federated learning could learn or break what — and which privacy techniques stop them?

**Dashboards:** Threat Model Builder, Protocol Playground  
**Time:** about 60 minutes  
**Before you start:** FedSim Studio Labs 3 (attacks) and 5 (gradient inversion) help, but are not required.

---

## Part A · Threat Model Builder (25 min)

Open the **Threat Model Builder** tab.

### A1. Read the matrix
Click at least five cells and read the reasons. Then answer:

1. Which techniques protect against a **curious server**? Which of them need an extra party you must trust?
2. Find a threat that **no single technique fully protects against**. Why is that?
3. Why does homomorphic encryption get **–** against poisoning clients, when it is such strong protection against the server?

### A2. Three scenarios
For each of **Hospitals**, **Phones** and **Banks**:

1. Read the scenario and check that the ticked threats make sense. Would you add or remove one?
2. Build your **own** stack first, by clicking techniques. Write it down with its coverage and costs.
3. Press **Suggest a stack** and compare it with yours. Where do they differ, and why?

| Scenario | Your stack | Threats left exposed or partly protected | Suggested stack |
|---|---|---|---|
| Hospitals | | | |
| Phones | | | |
| Banks | | | |

### A3. Conflicts
In the Banks scenario, add **Robust agg.** to the suggested stack.

1. What does the warning say, and what happens to the cell for robust aggregation vs poisoning clients?
2. Which technique in the suggested stack takes over the job of catching poisoned updates? What can it *not* catch?
3. Replace **Distributed DP** with **Central DP** in the Phones stack. Explain the note that appears in your own words.

---

## Part B · Protocol Playground (30 min)

Open the **Protocol Playground** tab. Each of the four clients' updates draws a digit, standing in
for the information a real update leaks (FedSim Studio's Lab 5 rebuilds training images from updates).

For each run: press **Run a round**, then **Play** and watch it once. Press **⏭** to show every message, then use the
**attacker's view** chips. Click any message to inspect it.

### B1. No protection
1. Choose **No protection** and run it. View as **Server**. How many messages can it read? Click a client's update — what do you see in the picture?
2. View as **Eavesdropper**, then tick **Network encrypted with TLS**. What changes? Does TLS help against the server?

### B2. Homomorphic encryption
1. Run **Paillier**. View as **Server**. Which messages can it read, and does it learn any client's digit?
2. Click a ciphertext and compare its picture with a plaintext update from B1.
3. Add the **Key holder** to the view (they collude). What happens? What does this tell you about who must be trusted in single-key HE?
4. Run **CKKS** and compare the message sizes with Paillier.

### B3. Secret sharing
1. Run **Shamir**. View as **Server**: what can it read? Then add **Party 1**, then **Party 2**, then **Party 3**. At which point do the digits become exposed, and why exactly then?
2. View as **Eavesdropper** with TLS off, then on. Why do shares, unlike ciphertexts, need an encrypted network?
3. One party dropped out. Did the server still get the sum? (Look for the parties with no "sum of shares" message.)

### B4. Zero-knowledge (needs an internet connection the first time)
Run **Zero-knowledge norm proof**. What does the server receive from Client 1, and what does it learn from it?
What happens to Client 2?

---

## Part C · Reflection (5 min)

Write three sentences: one technique you would now trust **less** than before, one you would trust **more**,
and one question you still have.

---

## Teacher reference

Values measured with the default settings. Message counts are at the end of each round (⏭).

**A1.** (1) HE, threshold HE, SMPC and SecAgg fully; local DP partly. Single-key HE needs a trusted, separate key holder; SMPC needs servers that do not collude. (2) Colluding insiders: every protection that hides updates has a threshold, and enough colluders break it. A malicious server also has no single complete fix. (3) Encryption hides poisoned updates as well as honest ones, so nobody can inspect them.

**A2. Suggested stacks** (the cheapest conflict-free stack, giving priority to threats higher in the list):

| Scenario | Suggested stack | Coverage |
|---|---|---|
| Hospitals | SecAgg + Distributed DP | Curious server, eavesdropper, outside user protected; colluding insiders partly |
| Phones | SecAgg + Distributed DP + ZK norm proofs | Curious server, eavesdropper, outside user protected; colluders and poisoning partly |
| Banks | SecAgg + ZK norm proofs + Verifiable aggregation | Curious and malicious server, eavesdropper protected; colluders and poisoning partly |

The Phones stack matches what large keyboard deployments use in practice (secure aggregation with
distributed DP). Threshold HE or SMPC are reasonable alternatives for Hospitals and Banks (few,
reliable participants); the suggestion prefers SecAgg because it costs less.

**A3.** (1) It flags a conflict: robust aggregation needs to see each update but SecAgg hides them, so its ✓ is struck through. (2) ZK norm proofs: they reject updates that are too large, but a small, carefully aimed backdoor can still fit inside the bound. (3) With secure aggregation, the server still sees the noise-free sum before it adds the noise. Distributed DP adds the noise on the clients, so nobody ever sees the sum without it.

**B1.** The server reads all 6 of 6 messages, and each update picture shows the client's digit. Without TLS an eavesdropper reads 5 of 6 (everything on the wire); with TLS it reads only the public global model (1 of 6). TLS does not help against the server, which decrypts it.

**B2.** The server reads 2 of 7 (the public key and the decrypted sum) and no digit. Ciphertext pictures are noise. With the key holder colluding, all 7 are readable and every digit is exposed: single-key HE is only as safe as the key holder. A Paillier ciphertext is 512 bytes; a CKKS ciphertext with N = 8192 is about 386 KB, but it holds 4,096 values rather than 85.

**B3.** The server alone reads 5 of 25 (the party sums and the rebuilt result); it can rebuild the **sum** but no individual update. With 2 parties (t − 1) nothing more is exposed; with 3 parties (t = 3) all 25 messages become readable and every digit is exposed. An eavesdropper reads 24 of 25 messages without TLS (it captures all shares), and 0 with TLS. One party drops out, and the sum is still rebuilt from 3 of the remaining 4.

**B4.** The server receives a 32-byte commitment and a proof of about 14 KB. It learns only that the update is within the bound. Client 2's update is too large, so it cannot produce a proof at all.

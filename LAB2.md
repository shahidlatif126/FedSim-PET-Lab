# Lab 2 · Adding encrypted numbers

**Question:** Can a server sum client updates it cannot read — and what does that cost?

**Dashboards:** Encryption (HE) → *Encrypted training (Lab 2)*, Protocol Playground  
**Time:** about 60 minutes (Paillier runs take about a minute each)  
**Before you start:** Lab 1. FedSim Studio Lab 1 (FedAvg) helps.

---

## Background in one paragraph

In FedAvg the server needs only one thing each round: the **sum** of the clients' weighted updates.
Paillier and CKKS are *additively homomorphic*: multiplying (Paillier) or adding (CKKS) ciphertexts
gives an encryption of the sum. So clients encrypt their updates, the server combines the ciphertexts
without a key, and a separate **key holder** decrypts only the total. The model here is logistic
regression on 8 × 8 handwritten digits: 650 weights, small enough to encrypt every round.

---

## Part A · Does encryption change what the model learns? (20 min)

Open **Encryption (HE)** → **Encrypted training (Lab 2)**. Keep the defaults (all three protections,
10 clients, 10 rounds, uneven split α = 0.5, 2 local epochs, 2048-bit Paillier key) and press **Train**.

1. Look at **The clients' data**. Which client holds the most images? Which digits does client 1 hold most of?
2. Look at the accuracy chart. Why can you see only one line? Open **Show the accuracy as a table** to check.
3. Read the note under the chart. How large are the differences between the decrypted sums and the true sum
   for Paillier and for CKKS? Where does each error come from?
4. Paillier works only on whole numbers. How were real-valued updates turned into integers, and why is that error harmless here?

---

## Part B · What does it cost? (20 min)

Use the **What each protection costs** table from the same run.

1. Fill in, per round:

   | | Encrypt (per client) | Server adds | Decrypt | Round time | Upload per client | vs plain |
   |---|---|---|---|---|---|---|
   | No protection | — | | — | | | 1.0× |
   | Paillier | | | | | | |
   | CKKS | | | | | | |

2. Paillier is slower per round, but CKKS sends far more data. Explain both:
   *(hint: a Paillier ciphertext here holds 85 numbers; a CKKS ciphertext with N = 8192 has room for 4,096.)*
3. This model has 650 weights. Roughly how many CKKS ciphertexts would a model with 1 million weights need per client,
   and how much upload is that per round? Would Paillier be practical for it?
4. Rerun with a **1024-bit** Paillier key. How much faster is it? Why should you still not use it?

---

## Part C · What does the server see? (15 min)

Scroll to **What the server sees** (client 1's update in round 1).

1. Without protection: in the 8 × 8 pictures, which digits' weights changed the most? Compare the **bias change** row with
   **Images client 1 holds**. What can the server infer about client 1 from one update?
2. Rerun with **Very unevenly (α = 0.1)**, then **Evenly (IID)**. When is the leak clearest, and why?
3. With Paillier and CKKS: what does the server hold instead? Who could turn it back into the update?
4. In the **Protocol Playground**, run **Paillier** and view as **Server + Key holder**. Connect this to your answer to C3:
   what must be true about the key holder for HE to protect the clients?

---

## Part D · Reflection (5 min)

Encryption gave the same model at a higher cost. In two or three sentences: for a hospital consortium of 8 sites
training a model with 50,000 weights, would you choose Paillier, CKKS or no encryption — and what would you still be
trusting?

---

## Teacher reference

Measured with the default settings in Chrome on a 2-thread test machine. Times vary by computer; ratios and accuracies do not.

**A1.** Client 4 holds the most images (299). Client 1 holds 117 images, mostly 6s (38), 5s (20) and 8s (19).
**A2.** The three lines are identical, so the last one drawn covers the others. Accuracy by round (all three protections):
62.6, 78.5, 85.5, 89.9, 91.6, 91.9, 91.2, 91.9, 92.3, **92.9 %**.
**A3.** Paillier about 5 × 10⁻⁵, from rounding each value to a multiple of 2⁻¹⁶ (fixed-point encoding). CKKS about 2 × 10⁻⁸,
from CKKS's built-in approximation noise. Both are thousands of times smaller than the updates themselves (up to about 0.2).
**A4.** Each value is multiplied by 2¹⁶, rounded, shifted to be non-negative, and packed with others into one big integer.
The rounding changes each value by at most 2⁻¹⁷, far below what affects the model.

**B1.** (2-thread machine)

| | Encrypt (per client) | Server adds | Decrypt | Round time | Upload per client | vs plain |
|---|---|---|---|---|---|---|
| No protection | — | 0.5 ms | — | 2 ms | 2.5 KB | 1.0× |
| Paillier | 480 ms | 1 ms | 150 ms | 0.65 s | 4.0 KB | 1.6× |
| CKKS | 14 ms | 2 ms | 3 ms | 20 ms | 384 KB | 151× |

**B2.** Paillier encrypts 8 ciphertexts per client, each a 2048-bit modular exponentiation: slow arithmetic, but compact,
because packing puts 85 values in each 512-byte ciphertext. CKKS encrypts the whole update in one polynomial ciphertext using fast
number-theoretic transforms, but that ciphertext is about 384 KB and only 650 of its 4,096 slots are used.
**B3.** 1,000,000 / 4,096 ≈ 245 ciphertexts, about 92 MB per client per round, and every slot is used, so the expansion falls
to about 24×. Paillier would need about 11,800 ciphertexts per client (1,000,000 / 85). At about 60 ms each that is roughly
12 minutes of encryption per client per round: impractical without much better packing.
**B4.** Only about 2–3 times faster per client. Each 1024-bit ciphertext is much cheaper to make, but it holds 42 values instead
of 85, so twice as many are needed. A 1024-bit modulus gives only about 80-bit security, below current recommendations; 2048 bits is the minimum.

**C1.** The 6, 5 and 8 maps change most. The bias falls clearly for 2, 3 and 4 (digits client 1 barely holds) and rises for
5, 6, 8 and 9 (digits it holds plenty of). It is a strong hint rather than an exact count, but one plain update reveals a
client's label mix (a *property inference* leak) without reconstructing any image.
**C2.** Clearest with α = 0.1, where clients hold only a few digits. With an even split all clients look alike, so the leak is weak.
**C3.** A ciphertext that looks like random noise. Only the key holder, who has the secret key, could decrypt it.
**C4.** Server + Key holder can read all 7 messages and every digit. Single-key HE protects clients only if the key holder never
colludes with the server (Lab 1, Threat Model Builder: HE gives no protection against colluding insiders; threshold HE helps).

**D.** A good answer: CKKS (50,000 weights ≈ 13 ciphertexts ≈ 5 MB per site per round, acceptable for 8 sites) or SecAgg/threshold
HE, because single-key HE still trusts the key holder; encryption also does nothing about poisoning or about what the final model reveals.

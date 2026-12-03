# Lab 3 · Inside CKKS

**Question:** What do homomorphic encryption's parameters really control — and how do you pick secure ones that still fit the job?

**Dashboard:** Encryption (HE) → *HE Inspector (Lab 3)*  
**Time:** about 60 minutes  
**Before you start:** Lab 2 (you will reuse its 650-weight digit model).

---

## Background in one paragraph

A CKKS ciphertext is a pair of large polynomials. The **ring dimension N** sets their length: a ciphertext holds
**N / 2 numbers** ("slots"). The **modulus chain** is a list of primes; their total size in bits sets how much computation
fits, and, together with N, how **secure** the scheme is: for a given N, more modulus bits means less security. Numbers are
stored multiplied by a **scale** (e.g. 2⁴⁰): a bigger scale keeps more decimal digits. Every multiplication doubles the scale,
so it is followed by a **rescale**, which divides it back down and drops one prime from the chain: one **level** used.
BFV works on whole numbers instead: it has no scale, but every operation adds **noise**, and once the noise budget reaches
zero, decryption fails.

---

## Part A · Security first (10 min)

In **1 · Parameters**, keep CKKS and the preset *2 levels, 40-bit scale* (primes 60, 40, 40, 60).

1. Change **N** through 1,024 … 32,768 and record the largest modulus allowed at 128-bit security:

   | N | 1,024 | 2,048 | 4,096 | 8,192 | 16,384 | 32,768 |
   |---|---|---|---|---|---|---|
   | Max modulus (bits) | | | | | | |

2. Set N = 4,096 and press **Create keys**. What happens, and why?
3. Why does a *larger* modulus make the scheme *less* secure for the same N? (Hint: think of the noise relative to the modulus.)

---

## Part B · Levels: how much can you compute? (15 min)

Set N = 8,192 with *2 levels, 40-bit scale* and press **Create keys**.

1. Record the slots, levels, ciphertext size, public key size and relinearisation key size.
2. In **3 · Compute**, press **Encrypt a client update**, then **+ Add another client's update**, **× 0.1 (averaging)** and **Square (x²)**.
   After each step note the levels left and the ciphertext size. Which operations use a level? What happens to the size?
3. Press **Square** again. Read the message. Then press **+ Add**. Does addition still work? Why?
4. FedAvg needs one addition per client and one multiplication (by 1/n). How many levels does it need?
5. Choose *4 levels, 40-bit scale* at N = 8,192. What happens? Find the smallest N that accepts it, and compare its
   ciphertext size and key generation time with the 2-level setup.
6. Challenge: with N = 8,192, design a **3-level** chain that is still secure. (Hint: you may need a smaller scale.)

---

## Part C · Scale: how precise is it? (15 min)

Use N = 8,192 and the presets with a **40-bit**, **30-bit** and **20-bit** scale.
For each, encrypt an update and read the **correct decimal digits**.

| Scale | 2⁴⁰ | 2³⁰ | 2²⁰ |
|---|---|---|---|
| Correct digits after encryption | | | |

1. Roughly how many decimal digits do you lose for every 10 bits of scale you remove?
2. Lab 2's updates were around 0.01–0.2, and its model was not hurt by errors of 10⁻⁵. Which scales would be good enough
   for training? Which would not?
3. Why not always use a huge scale? (Look at the security bar when you raise the middle primes.)

---

## Part D · Packing: does the model fit? (10 min)

In **2 · Pack a model into ciphertexts**, try the three model sizes with N = 8,192 (CKKS, 2 levels).

| Model | Ciphertexts per client | Slots used | Upload per client per round | × plain |
|---|---|---|---|---|
| 650 (Lab 2) | | | | |
| 50,000 | | | | |
| 1,000,000 | | | | |

1. Why is the 650-weight model so wasteful, and the 1,000,000-weight one much less so?
2. Switch to N = 16,384. What happens to the upload for 1,000,000 weights, and why?

---

## Part E · BFV and the noise budget (10 min)

Switch to **BFV (integers)**, N = 8,192, 20-bit plaintext modulus, and press **Create keys**.

1. Encrypt an update, then press **+ Add** and **× 3** a few times. How much noise budget does each use?
2. Now press **Square** repeatedly until the budget reaches 0. Record the budget after each step. What happens to the
   decrypted values at 0?
3. The decrypted values look large or negative after a few squarings even while correct. Why? (Read the note under the table.)
4. When would you choose BFV over CKKS for federated learning? (Think: exact counts, votes, or quantised updates.)

---

## Teacher reference

Measured in Chrome with the default settings; key generation times vary by computer.

**A1.** 27, 54, 109, 218, 438 and 881 bits. These are the Homomorphic Encryption Standard's limits for 128-bit security.
**A2.** Refused: a 200-bit modulus with N = 4,096 exceeds the 109-bit limit, so SEAL will not create the keys.
**A3.** Security rests on the noise being large *relative to* the modulus. A bigger modulus makes the noise relatively smaller,
which makes the underlying lattice problem easier, unless N grows to compensate.

**B1.** 4,096 slots, 2 levels, fresh ciphertext 384.1 KB, public key 512.1 KB, relinearisation keys 1.50 MB.
**B2.** Encrypt: 2 levels, 384.1 KB. Add: still 2 levels, 384.1 KB. × 0.1: 1 level, 256.1 KB. Square: 0 levels, 128.1 KB.
Only multiplications use a level; each rescale removes one prime, so the ciphertext shrinks by a third of its starting size each time.
Correct digits stay around 8 throughout.
**B3.** Refused, because no primes are left to rescale with. Addition still works, because it does not change the scale or use a level.
**B4.** One level: additions are free, and averaging is a single multiplication by 1/n. (In practice the key holder can divide
after decryption, which needs no level at all.)
**B5.** Refused at N = 8,192: 280 bits > 218. N = 16,384 accepts it, with 8,192 slots, a 1.25 MB fresh ciphertext (3.3× larger),
7.50 MB of relinearisation keys and about 1 s of key generation. More depth means bigger, slower keys and ciphertexts.
**B6.** For example 50, 30, 30, 30, 50 (190 bits) or 60, 30, 30, 30, 60 (210 bits) with a 30-bit scale: 3 levels, about
5 correct digits. Each fresh ciphertext then grows to 512 KB, because the chain has five primes.

**C.** About 8.2, 5.1 and 2.2 digits. **C1.** About 3 digits per 10 bits (10 bits ≈ 2¹⁰ ≈ 10³).
**C2.** 2⁴⁰ and 2³⁰ (errors around 10⁻⁸ and 10⁻⁵) are fine. 2²⁰ gives errors near 10⁻², the same size as the updates: unusable.
**C3.** The middle primes must be about as large as the scale, so a bigger scale makes the chain longer in bits. That pushes the
total past the security limit, forcing a larger N and bigger, slower ciphertexts.

**D.**

| Model | Ciphertexts | Slots used | Upload | × plain |
|---|---|---|---|---|
| 650 | 1 | 16% | 384.1 KB | 151× |
| 50,000 | 13 | 94% | 4.88 MB | 26× |
| 1,000,000 | 245 | 100% | 91.9 MB | 24× |

**D1.** A ciphertext's size is fixed by N and the chain, not by how many slots you fill: 650 weights use only 16% of the slots.
For large models every slot is used, and the overhead settles at the cost of the encryption itself (about 24×).
**D2.** About 123 ciphertexts of 1.25 MB, or 154 MB: worse. Each ciphertext holds twice the slots but is 3.3× bigger,
because a larger N is only worth it when you need more depth.

**E1.** Almost nothing: 0–1 bit per addition and about 2 bits per multiplication by 3 (146 → 146 → 144 bits in one measured run).
**E2.** 146 → 114 → 81 → 48 → 16 → 0 bits. At 0, all 650 decrypted values are wrong. **E3.** BFV computes modulo the
plaintext modulus (1,032,193), so values wrap around like a clock. **E4.** When the data are integers and must be exact: counts,
votes, histograms, or updates that have already been quantised to integers. CKKS suits real-valued model updates, where tiny
errors do not matter.

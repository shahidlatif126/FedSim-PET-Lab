// update_norm — "the length (L2 norm) of my whole model update is at most B".
// Private input: the client's 650 weight changes, each sent as a 16-bit number q = round(Δ · 2^12) + 32768.
// Public input:  bound_sq = floor((B · 2^12)^2).
// Public output: a Pedersen hash commitment to the update (12 values packed per field element),
//                which binds the proof to one exact update without revealing it.
global N: u32 = 650;
global OFFSET: i64 = 32768;
global PACK: u32 = 12;
global WORDS: u32 = 55; // ceil(650 / 12)

fn main(q: [u32; N], bound_sq: pub u64) -> pub Field {
    let mut sum_sq: i64 = 0;
    let mut words: [Field; WORDS] = [0; WORDS];
    for i in 0..N {
        assert(q[i] < 65536, "value outside the 16-bit encoding");
        let d = (q[i] as i64) - OFFSET;
        sum_sq += d * d;
        let j = i / PACK;
        words[j] = words[j] * 65536 + q[i] as Field;
    }
    assert(sum_sq <= bound_sq as i64, "update norm above the bound");
    std::hash::pedersen_hash(words)
}

#[test]
fn honest_update_passes() {
    let q: [u32; N] = [32768 + 100; N]; // every weight changed by about 0.024
    let _ = main(q, 100_000_000); // B ≈ 2.4
}

#[test(should_fail_with = "update norm above the bound")]
fn boosted_update_fails() {
    let q: [u32; N] = [32768 + 4000; N]; // every weight changed by about 0.98
    let _ = main(q, 100_000_000);
}

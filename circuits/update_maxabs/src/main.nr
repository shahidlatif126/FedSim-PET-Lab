// update_maxabs — "no single weight in my update changed by more than c".
// Private input: the client's 650 weight changes, encoded as in update_norm.
// Public input:  c_q = floor(c · 2^12).
// Public output: the same Pedersen hash commitment to the update.
global N: u32 = 650;
global OFFSET: u32 = 32768;
global PACK: u32 = 12;
global WORDS: u32 = 55;

fn main(q: [u32; N], c_q: pub u32) -> pub Field {
    let mut words: [Field; WORDS] = [0; WORDS];
    for i in 0..N {
        assert(q[i] < 65536, "value outside the 16-bit encoding");
        assert(q[i] + c_q >= OFFSET, "a weight decreased by more than c");
        assert(q[i] <= OFFSET + c_q, "a weight increased by more than c");
        let j = i / PACK;
        words[j] = words[j] * 65536 + q[i] as Field;
    }
    std::hash::pedersen_hash(words)
}

#[test]
fn honest_update_passes() {
    let q: [u32; N] = [32768 - 300; N];
    let _ = main(q, 4096); // c = 1.0
}

#[test(should_fail_with = "a weight increased by more than c")]
fn spike_fails() {
    let mut q: [u32; N] = [32768; N];
    q[7] = 32768 + 5000; // one weight up by about 1.22
    let _ = main(q, 4096);
}

// Norm-bound proof for a federated learning update (FedSim Studio PET Lab).
//
// A client proves, without revealing its update, that:
//   1. the squared L2 norm of its (quantised) update is at most a public bound, and
//   2. the update it proved this about is the one it committed to (the returned hash).
// Values are quantised to 16-bit integers with an offset of 32768, so q = x + 32768.
global N: u32 = 64;
global OFFSET: i64 = 32768;

fn main(q: [u32; N], bound_sq: pub u64) -> pub Field {
    let mut sum_sq: i64 = 0;
    let mut fields: [Field; N] = [0; N];
    for i in 0..N {
        assert(q[i] < 65536); // each value fits in 16 bits
        let d = (q[i] as i64) - OFFSET;
        sum_sq += d * d;
        fields[i] = q[i] as Field;
    }
    assert(sum_sq <= bound_sq as i64); // the norm bound
    std::hash::pedersen_hash(fields) // public commitment to the update
}

#[test]
fn honest_update_passes() {
    let q = [32768 + 100; N];
    let _ = main(q, 64 * 100 * 100);
}

#[test(should_fail)]
fn oversized_update_fails() {
    let q = [32768 + 1000; N];
    let _ = main(q, 64 * 100 * 100);
}

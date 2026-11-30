//! cargo run --release > ../../vault-ts/test/vectors.json
use bunker_wots::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn bytes(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

fn main() {
    // AMN9DCn1kp7dPF27XExvhpvZocRGtMELgXVxdbgicrSS
    let program_id: [u8; 32] = [
        138, 240, 180, 15, 21, 110, 226, 208, 205, 62, 156, 143, 108, 7, 66, 35, 134, 174, 124,
        2, 244, 0, 135, 45, 55, 85, 216, 24, 202, 129, 189, 143,
    ];
    let mut cases = Vec::new();
    for (k, seed_start) in [0u8, 0x40, 0xa0].iter().enumerate() {
        let seed = bytes(*seed_start);
        let vault = bytes(0x10 + k as u8);
        let refund = bytes(0x80 + k as u8);
        let split = bytes(0xc0 + k as u8);
        let amount: u64 = 123_456_789 * (k as u64 + 1);
        let sk = secret_from_seed(&seed);
        let pkh = pubkey_hash(&seed);
        let cd = close_message_digest(&program_id, &vault, &refund);
        let cdig = digits(&cd);
        let csig = sign(&seed, &cdig);
        assert_eq!(recover_pubkey_hash(&csig, &cdig), pkh);
        let sd = split_message_digest(&program_id, &vault, amount, &split, &refund);
        let sdig = digits(&sd);
        let ssig = sign(&seed, &sdig);
        assert_eq!(recover_pubkey_hash(&ssig, &sdig), pkh);
        cases.push(format!(
            "{{\"seed\":\"{}\",\"secret0\":\"{}\",\"secret29\":\"{}\",\"pubkeyHash\":\"{}\",\"vault\":\"{}\",\"refund\":\"{}\",\"split\":\"{}\",\"amount\":\"{}\",\
\"close\":{{\"digest\":\"{}\",\"digits\":\"{}\",\"steps\":{},\"signature\":\"{}\"}},\
\"splitSig\":{{\"digest\":\"{}\",\"digits\":\"{}\",\"steps\":{},\"signature\":\"{}\"}}}}",
            hex(&seed), hex(&sk[0]), hex(&sk[29]), hex(&pkh), hex(&vault), hex(&refund), hex(&split), amount,
            hex(&cd), hex(&cdig), verify_steps(&cdig), hex(&csig),
            hex(&sd), hex(&sdig), verify_steps(&sdig), hex(&ssig),
        ));
    }
    println!(
        "{{\"scheme\":\"lastkey-wots-v1\",\"n\":{},\"chains\":{},\"sigLen\":{},\"programId\":\"{}\",\"cases\":[{}]}}",
        N, CHAINS, SIG_LEN, hex(&program_id), cases.join(",")
    );
}

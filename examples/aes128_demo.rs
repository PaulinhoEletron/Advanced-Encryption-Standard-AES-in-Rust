use aes_api::Aes128;

fn main() {
    // FIPS 197, Appendix C.1 (AES-128) test vector.
    let key = hex_to_array::<16>("000102030405060708090a0b0c0d0e0f");
    let pt = hex_to_array::<16>("00112233445566778899aabbccddeeff");

    let aes = Aes128::new(key);
    let ct = aes.encrypt_block(pt);
    let rt = aes.decrypt_block(ct);

    println!("AES-128 demo (FIPS 197 C.1)");
    println!("key: {}", to_hex(&key));
    println!("pt:  {}", to_hex(&pt));
    println!("ct:  {}", to_hex(&ct));
    println!("rt:  {}", to_hex(&rt));

    if rt != pt {
        eprintln!("round-trip mismatch");
        std::process::exit(1);
    }
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(cleaned.len() % 2 == 0, "hex string must have even length");

    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let chunk = std::str::from_utf8(&bytes[i..i + 2]).expect("valid UTF-8 hex");
        let value = u8::from_str_radix(chunk, 16).expect("valid hex");
        out.push(value);
    }
    out
}

fn hex_to_array<const N: usize>(hex: &str) -> [u8; N] {
    let bytes = hex_to_bytes(hex);
    assert_eq!(bytes.len(), N, "expected {N} bytes, got {}", bytes.len());
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        write!(&mut out, "{:02x}", b).expect("write hex");
    }
    out
}

pub fn hex_to_bytes(hex: &str) -> Vec<u8> {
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

pub fn hex_to_array<const N: usize>(hex: &str) -> [u8; N] {
    let bytes = hex_to_bytes(hex);
    assert_eq!(bytes.len(), N, "expected {N} bytes, got {}", bytes.len());
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

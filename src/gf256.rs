//! Finite field arithmetic for AES (GF(2^8)).

/// Add in GF(2^8). In AES this is XOR.
#[inline]
pub fn add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Multiply by x (i.e., {02}) in GF(2^8).
#[inline]
pub fn xtime(x: u8) -> u8 {
    let reduction = (x >> 7).wrapping_neg() & 0x1b;
    (x << 1) ^ reduction
}

/// Multiply two bytes in GF(2^8).
#[inline]
pub fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    for _ in 0..8 {
        let mask = (b & 1).wrapping_neg();
        result ^= a & mask;
        a = xtime(a);
        b >>= 1;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xtime_examples() {
        assert_eq!(xtime(0x57), 0xae);
        assert_eq!(xtime(0x83), 0x1d);
    }

    #[test]
    fn mul_example() {
        assert_eq!(mul(0x57, 0x13), 0xfe);
    }
}

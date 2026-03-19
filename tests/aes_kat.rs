//! Known-answer tests (KATs) from FIPS 197 (Appendix C).

mod common;

use aes_api::{Aes128, Aes192, Aes256};
use common::hex_to_array;

#[test]
fn aes128_fips197_kat() {
    let key = hex_to_array::<16>("000102030405060708090a0b0c0d0e0f");
    let pt = hex_to_array::<16>("00112233445566778899aabbccddeeff");
    let ct_expected = hex_to_array::<16>("69c4e0d86a7b0430d8cdb78070b4c55a");

    let aes = Aes128::new(key);
    let ct = aes.encrypt_block(pt);
    assert_eq!(ct, ct_expected);
    let rt = aes.decrypt_block(ct);
    assert_eq!(rt, pt);
}

#[test]
fn aes192_fips197_kat() {
    let key = hex_to_array::<24>("000102030405060708090a0b0c0d0e0f1011121314151617");
    let pt = hex_to_array::<16>("00112233445566778899aabbccddeeff");
    let ct_expected = hex_to_array::<16>("dda97ca4864cdfe06eaf70a0ec0d7191");

    let aes = Aes192::new(key);
    let ct = aes.encrypt_block(pt);
    assert_eq!(ct, ct_expected);
    let rt = aes.decrypt_block(ct);
    assert_eq!(rt, pt);
}

#[test]
fn aes256_fips197_kat() {
    let key =
        hex_to_array::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let pt = hex_to_array::<16>("00112233445566778899aabbccddeeff");
    let ct_expected = hex_to_array::<16>("8ea2b7ca516745bfeafc49904b496089");

    let aes = Aes256::new(key);
    let ct = aes.encrypt_block(pt);
    assert_eq!(ct, ct_expected);
    let rt = aes.decrypt_block(ct);
    assert_eq!(rt, pt);
}

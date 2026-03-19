//! Key expansion vectors from FIPS 197, Appendix A.

mod common;

use aes_api::{key_schedule, RoundKey};
use common::hex_to_array;

fn assert_round_key_eq(actual: &RoundKey, expected_hex: &str) {
    let expected = hex_to_array::<16>(expected_hex);
    assert_eq!(actual, &expected);
}

#[test]
fn aes128_key_schedule_fips197() {
    let key = hex_to_array::<16>("2b7e151628aed2a6abf7158809cf4f3c");
    let round_keys = key_schedule::expand_key_128(key);
    assert_eq!(round_keys.len(), 11);

    assert_round_key_eq(&round_keys[0], "2b7e1516 28aed2a6 abf71588 09cf4f3c");
    assert_round_key_eq(&round_keys[1], "a0fafe17 88542cb1 23a33939 2a6c7605");
    assert_round_key_eq(&round_keys[5], "d4d1c6f8 7c839d87 caf2b8bc 11f915bc");
    assert_round_key_eq(&round_keys[10], "d014f9a8 c9ee2589 e13f0cc8 b6630ca6");
}

#[test]
fn aes192_key_schedule_fips197() {
    let key = hex_to_array::<24>("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b");
    let round_keys = key_schedule::expand_key_192(key);
    assert_eq!(round_keys.len(), 13);

    assert_round_key_eq(&round_keys[0], "8e73b0f7 da0e6452 c810f32b 809079e5");
    assert_round_key_eq(&round_keys[1], "62f8ead2 522c6b7b fe0c91f7 2402f5a5");
    assert_round_key_eq(&round_keys[2], "ec12068e 6c827f6b 0e7a95b9 5c56fec2");
    assert_round_key_eq(&round_keys[12], "e98ba06f 448c773c 8ecc7204 01002202");
}

#[test]
fn aes256_key_schedule_fips197() {
    let key =
        hex_to_array::<32>("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    let round_keys = key_schedule::expand_key_256(key);
    assert_eq!(round_keys.len(), 15);

    assert_round_key_eq(&round_keys[0], "603deb10 15ca71be 2b73aef0 857d7781");
    assert_round_key_eq(&round_keys[1], "1f352c07 3b6108d7 2d9810a3 0914dff4");
    assert_round_key_eq(&round_keys[2], "9ba35411 8e6925af a51a8b5f 2067fcde");
    assert_round_key_eq(&round_keys[14], "fe4890d1 e6188d0b 046df344 706c631e");
}

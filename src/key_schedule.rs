//! AES key expansion (FIPS 197, Section 5.2).

use crate::gf256;
use crate::sbox::SBOX;
use crate::RoundKey;

const NB: usize = 4;

/// Expand a 128-bit key into round keys.
pub fn expand_key_128(key: [u8; 16]) -> Vec<RoundKey> {
    expand_key(&key, 4, 10)
}

/// Expand a 192-bit key into round keys.
pub fn expand_key_192(key: [u8; 24]) -> Vec<RoundKey> {
    expand_key(&key, 6, 12)
}

/// Expand a 256-bit key into round keys.
pub fn expand_key_256(key: [u8; 32]) -> Vec<RoundKey> {
    expand_key(&key, 8, 14)
}

fn expand_key(key: &[u8], nk: usize, nr: usize) -> Vec<RoundKey> {
    debug_assert_eq!(key.len(), nk * 4, "key length must match Nk");
    let total_words = NB * (nr + 1);
    let mut words: Vec<[u8; 4]> = Vec::with_capacity(total_words);

    for i in 0..nk {
        let offset = i * 4;
        words.push([
            key[offset],
            key[offset + 1],
            key[offset + 2],
            key[offset + 3],
        ]);
    }

    for i in nk..total_words {
        let mut temp = words[i - 1];
        if i % nk == 0 {
            temp = xor_words(sub_word(rot_word(temp)), rcon(i / nk));
        } else if nk > 6 && i % nk == 4 {
            temp = sub_word(temp);
        }
        let next = xor_words(words[i - nk], temp);
        words.push(next);
    }

    words_to_round_keys(&words)
}

// Helpers expected by the key schedule.
fn rot_word(word: [u8; 4]) -> [u8; 4] {
    [word[1], word[2], word[3], word[0]]
}

fn sub_word(word: [u8; 4]) -> [u8; 4] {
    [
        SBOX[word[0] as usize],
        SBOX[word[1] as usize],
        SBOX[word[2] as usize],
        SBOX[word[3] as usize],
    ]
}

fn rcon(i: usize) -> [u8; 4] {
    if i == 0 {
        return [0, 0, 0, 0];
    }
    let mut value = 0x01u8;
    for _ in 1..i {
        value = gf256::xtime(value);
    }
    [value, 0, 0, 0]
}

// Convenience to build round keys from key schedule words.
fn words_to_round_keys(words: &[[u8; 4]]) -> Vec<RoundKey> {
    assert!(words.len() % NB == 0, "word count must be a multiple of Nb");
    let mut round_keys = Vec::with_capacity(words.len() / NB);
    for chunk in words.chunks(NB) {
        let mut round_key = [0u8; 16];
        for (i, word) in chunk.iter().enumerate() {
            let start = i * 4;
            round_key[start..start + 4].copy_from_slice(word);
        }
        round_keys.push(round_key);
    }
    round_keys
}

fn xor_words(a: [u8; 4], b: [u8; 4]) -> [u8; 4] {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rot_word_example() {
        assert_eq!(rot_word([0x09, 0xcf, 0x4f, 0x3c]), [0xcf, 0x4f, 0x3c, 0x09]);
    }

    #[test]
    fn sub_word_example() {
        assert_eq!(sub_word([0xcf, 0x4f, 0x3c, 0x09]), [0x8a, 0x84, 0xeb, 0x01]);
    }

    #[test]
    fn rcon_examples() {
        assert_eq!(rcon(1), [0x01, 0x00, 0x00, 0x00]);
        assert_eq!(rcon(2), [0x02, 0x00, 0x00, 0x00]);
        assert_eq!(rcon(9), [0x1b, 0x00, 0x00, 0x00]);
        assert_eq!(rcon(10), [0x36, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn expand_key_128_round_keys() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let round_keys = expand_key_128(key);
        assert_eq!(round_keys.len(), 11);
        assert_eq!(
            round_keys[0],
            [
                0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
                0x4f, 0x3c,
            ]
        );
        assert_eq!(
            round_keys[1],
            [
                0xa0, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1, 0x23, 0xa3, 0x39, 0x39, 0x2a, 0x6c,
                0x76, 0x05,
            ]
        );
        assert_eq!(
            round_keys[4],
            [
                0xef, 0x44, 0xa5, 0x41, 0xa8, 0x52, 0x5b, 0x7f, 0xb6, 0x71, 0x25, 0x3b, 0xdb, 0x0b,
                0xad, 0x00,
            ]
        );
        assert_eq!(
            round_keys[7],
            [
                0x4e, 0x54, 0xf7, 0x0e, 0x5f, 0x5f, 0xc9, 0xf3, 0x84, 0xa6, 0x4f, 0xb2, 0x4e, 0xa6,
                0xdc, 0x4f,
            ]
        );
        assert_eq!(
            round_keys[9],
            [
                0xac, 0x77, 0x66, 0xf3, 0x19, 0xfa, 0xdc, 0x21, 0x28, 0xd1, 0x29, 0x41, 0x57, 0x5c,
                0x00, 0x6e,
            ]
        );
        assert_eq!(
            round_keys[10],
            [
                0xd0, 0x14, 0xf9, 0xa8, 0xc9, 0xee, 0x25, 0x89, 0xe1, 0x3f, 0x0c, 0xc8, 0xb6, 0x63,
                0x0c, 0xa6,
            ]
        );
    }

    #[test]
    fn expand_key_192_round_keys() {
        let key = [
            0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90,
            0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
        ];
        let round_keys = expand_key_192(key);
        assert_eq!(round_keys.len(), 13);
        assert_eq!(
            round_keys[0],
            [
                0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90,
                0x79, 0xe5,
            ]
        );
        assert_eq!(
            round_keys[1],
            [
                0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b, 0xfe, 0x0c, 0x91, 0xf7, 0x24, 0x02,
                0xf5, 0xa5,
            ]
        );
        assert_eq!(
            round_keys[3],
            [
                0x4d, 0xb7, 0xb4, 0xbd, 0x69, 0xb5, 0x41, 0x18, 0x85, 0xa7, 0x47, 0x96, 0xe9, 0x25,
                0x38, 0xfd,
            ]
        );
        assert_eq!(
            round_keys[9],
            [
                0x40, 0xbe, 0xeb, 0x28, 0x2f, 0x18, 0xa2, 0x59, 0x67, 0x47, 0xd2, 0x6b, 0x45, 0x8c,
                0x55, 0x3e,
            ]
        );
        assert_eq!(
            round_keys[12],
            [
                0xe9, 0x8b, 0xa0, 0x6f, 0x44, 0x8c, 0x77, 0x3c, 0x8e, 0xcc, 0x72, 0x04, 0x01, 0x00,
                0x22, 0x02,
            ]
        );
    }

    #[test]
    fn expand_key_256_round_keys() {
        let key = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let round_keys = expand_key_256(key);
        assert_eq!(round_keys.len(), 15);
        assert_eq!(
            round_keys[0],
            [
                0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
                0x77, 0x81,
            ]
        );
        assert_eq!(
            round_keys[2],
            [
                0x9b, 0xa3, 0x54, 0x11, 0x8e, 0x69, 0x25, 0xaf, 0xa5, 0x1a, 0x8b, 0x5f, 0x20, 0x67,
                0xfc, 0xde,
            ]
        );
        assert_eq!(
            round_keys[4],
            [
                0xd5, 0x9a, 0xec, 0xb8, 0x5b, 0xf3, 0xc9, 0x17, 0xfe, 0xe9, 0x42, 0x48, 0xde, 0x8e,
                0xbe, 0x96,
            ]
        );
        assert_eq!(
            round_keys[8],
            [
                0x68, 0x00, 0x7b, 0xac, 0xb2, 0xdf, 0x33, 0x16, 0x96, 0xe9, 0x39, 0xe4, 0x6c, 0x51,
                0x8d, 0x80,
            ]
        );
        assert_eq!(
            round_keys[12],
            [
                0x74, 0x9c, 0x47, 0xab, 0x18, 0x50, 0x1d, 0xda, 0xe2, 0x75, 0x7e, 0x4f, 0x74, 0x01,
                0x90, 0x5a,
            ]
        );
        assert_eq!(
            round_keys[14],
            [
                0xfe, 0x48, 0x90, 0xd1, 0xe6, 0x18, 0x8d, 0x0b, 0x04, 0x6d, 0xf3, 0x44, 0x70, 0x6c,
                0x63, 0x1e,
            ]
        );
    }
}

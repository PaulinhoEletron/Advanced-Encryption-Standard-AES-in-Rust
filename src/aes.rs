//! AES block cipher (FIPS 197).

use crate::state::State;
use crate::{key_schedule, Block, RoundKey};

#[derive(Clone, Debug)]
struct AesCore {
    round_keys: Vec<RoundKey>,
}

#[derive(Clone, Debug)]
pub struct Aes128 {
    core: AesCore,
}

#[derive(Clone, Debug)]
pub struct Aes192 {
    core: AesCore,
}

#[derive(Clone, Debug)]
pub struct Aes256 {
    core: AesCore,
}

impl AesCore {
    fn new(round_keys: Vec<RoundKey>) -> Self {
        Self { round_keys }
    }

    fn encrypt_block(&self, block: Block) -> Block {
        process_block(block, &self.round_keys, encrypt_rounds)
    }

    fn decrypt_block(&self, block: Block) -> Block {
        process_block(block, &self.round_keys, decrypt_rounds)
    }
}

impl Aes128 {
    pub fn new(key: [u8; 16]) -> Self {
        let round_keys = key_schedule::expand_key_128(key);
        Self {
            core: AesCore::new(round_keys),
        }
    }

    pub fn encrypt_block(&self, block: Block) -> Block {
        self.core.encrypt_block(block)
    }

    pub fn decrypt_block(&self, block: Block) -> Block {
        self.core.decrypt_block(block)
    }
}

impl Aes192 {
    pub fn new(key: [u8; 24]) -> Self {
        let round_keys = key_schedule::expand_key_192(key);
        Self {
            core: AesCore::new(round_keys),
        }
    }

    pub fn encrypt_block(&self, block: Block) -> Block {
        self.core.encrypt_block(block)
    }

    pub fn decrypt_block(&self, block: Block) -> Block {
        self.core.decrypt_block(block)
    }
}

impl Aes256 {
    pub fn new(key: [u8; 32]) -> Self {
        let round_keys = key_schedule::expand_key_256(key);
        Self {
            core: AesCore::new(round_keys),
        }
    }

    pub fn encrypt_block(&self, block: Block) -> Block {
        self.core.encrypt_block(block)
    }

    pub fn decrypt_block(&self, block: Block) -> Block {
        self.core.decrypt_block(block)
    }
}

fn process_block(
    block: Block,
    round_keys: &[RoundKey],
    round_fn: fn(&mut State, &[RoundKey]),
) -> Block {
    let mut state = State::from_block(block);
    round_fn(&mut state, round_keys);
    state.to_block()
}

// Optional helpers for the round loop (used by juniors if they want them).
#[allow(dead_code)]
fn encrypt_rounds(state: &mut State, round_keys: &[RoundKey]) {
    debug_assert!(!round_keys.is_empty(), "round keys must be populated");
    let nr = round_keys.len() - 1;
    state.add_round_key(&round_keys[0]);
    for round in 1..nr {
        state.sub_bytes();
        state.shift_rows();
        state.mix_columns();
        state.add_round_key(&round_keys[round]);
    }
    state.sub_bytes();
    state.shift_rows();
    state.add_round_key(&round_keys[nr]);
}

#[allow(dead_code)]
fn decrypt_rounds(state: &mut State, round_keys: &[RoundKey]) {
    debug_assert!(!round_keys.is_empty(), "round keys must be populated");
    let nr = round_keys.len() - 1;
    state.add_round_key(&round_keys[nr]);
    for round in (1..nr).rev() {
        state.inv_shift_rows();
        state.inv_sub_bytes();
        state.add_round_key(&round_keys[round]);
        state.inv_mix_columns();
    }
    state.inv_shift_rows();
    state.inv_sub_bytes();
    state.add_round_key(&round_keys[0]);
}

#[cfg(test)]
mod tests {
    use super::*;

    const INPUT: [&str; 4] = ["32 88 31 e0", "43 5a 31 37", "f6 30 98 07", "a8 8d a2 34"];

    const ROUND_STARTS: [[&str; 4]; 10] = [
        ["19 a0 9a e9", "3d f4 c6 f8", "e3 e2 8d 48", "be 2b 2a 08"],
        ["a4 68 6b 02", "9c 9f 5b 6a", "7f 35 ea 50", "f2 2b 43 49"],
        ["aa 61 82 68", "8f dd d2 32", "5f e3 4a 46", "03 ef d2 9a"],
        ["48 67 4d d6", "6c 1d e3 5f", "4e 9d b1 58", "ee 0d 38 e7"],
        ["e0 c8 d9 85", "92 63 b1 b8", "7f 63 35 be", "e8 c0 50 01"],
        ["f1 c1 7c 5d", "00 92 c8 b5", "6f 4c 8b d5", "55 ef 32 0c"],
        ["26 3d e8 fd", "0e 41 64 d2", "2e b7 72 8b", "17 7d a9 25"],
        ["5a 19 a3 7a", "41 49 e0 8c", "42 dc 19 04", "b1 1f 65 0c"],
        ["ea 04 65 85", "83 45 5d 96", "5c 33 98 b0", "f0 2d ad c5"],
        ["eb 59 8b 1b", "40 2e a1 c3", "f2 38 13 42", "1e 84 e7 d2"],
    ];

    const AFTER_SUB_BYTES: [[&str; 4]; 10] = [
        ["d4 e0 b8 1e", "27 bf b4 41", "11 98 5d 52", "ae f1 e5 30"],
        ["49 45 7f 77", "de db 39 02", "d2 96 87 53", "89 f1 1a 3b"],
        ["ac ef 13 45", "73 c1 b5 23", "cf 11 d6 5a", "7b df b5 b8"],
        ["52 85 e3 f6", "50 a4 11 cf", "2f 5e c8 6a", "28 d7 07 94"],
        ["e1 e8 35 97", "4f fb c8 6c", "d2 fb 96 ae", "9b ba 53 7c"],
        ["a1 78 10 4c", "63 4f e8 d5", "a8 29 3d 03", "fc df 23 fe"],
        ["f7 27 9b 54", "ab 83 43 b5", "31 a9 40 3d", "f0 ff d3 3f"],
        ["be d4 0a da", "83 3b e1 64", "2c 86 d4 f2", "c8 c0 4d fe"],
        ["87 f2 4d 97", "ec 6e 4c 90", "4a c3 46 e7", "8c d8 95 a6"],
        ["e9 cb 3d af", "09 31 32 2e", "89 07 7d 2c", "72 5f 94 b5"],
    ];

    const AFTER_SHIFT_ROWS: [[&str; 4]; 10] = [
        ["d4 e0 b8 1e", "bf b4 41 27", "5d 52 11 98", "30 ae f1 e5"],
        ["49 45 7f 77", "db 39 02 de", "87 53 d2 96", "3b 89 f1 1a"],
        ["ac ef 13 45", "c1 b5 23 73", "d6 5a cf 11", "b8 7b df b5"],
        ["52 85 e3 f6", "a4 11 cf 50", "c8 6a 2f 5e", "94 28 d7 07"],
        ["e1 e8 35 97", "fb c8 6c 4f", "96 ae d2 fb", "7c 9b ba 53"],
        ["a1 78 10 4c", "4f e8 d5 63", "3d 03 a8 29", "fe fc df 23"],
        ["f7 27 9b 54", "83 43 b5 ab", "40 3d 31 a9", "3f f0 ff d3"],
        ["be d4 0a da", "3b e1 64 83", "d4 f2 2c 86", "fe c8 c0 4d"],
        ["87 f2 4d 97", "6e 4c 90 ec", "46 e7 4a c3", "a6 8c d8 95"],
        ["e9 cb 3d af", "31 32 2e 09", "7d 2c 89 07", "b5 72 5f 94"],
    ];

    const AFTER_MIX_COLUMNS: [[&str; 4]; 9] = [
        ["04 e0 48 28", "66 cb f8 06", "81 19 d3 26", "e5 9a 7a 4c"],
        ["58 1b db 1b", "4d 4b e7 6b", "ca 5a ca b0", "f1 ac a8 e5"],
        ["75 20 53 bb", "ec 0b c0 25", "09 63 cf d0", "93 33 7c dc"],
        ["0f 60 6f 5e", "d6 31 c0 b3", "da 38 10 13", "a9 bf 6b 01"],
        ["25 bd b6 4c", "d1 11 3a 4c", "a9 d1 33 c0", "ad 68 8e b0"],
        ["4b 2c 33 37", "86 4a 9d d2", "8d 89 f4 18", "6d 80 e8 d8"],
        ["14 46 27 34", "15 16 46 2a", "b5 15 56 d8", "bf ec d7 43"],
        ["00 b1 54 fa", "51 c8 76 1b", "2f 89 6d 99", "d1 ff cd ea"],
        ["47 40 a3 4c", "37 d4 70 9f", "94 e4 3a 42", "ed a5 a6 bc"],
    ];

    const OUTPUT: [&str; 4] = ["39 02 dc 19", "25 dc 11 6a", "84 09 85 0b", "1d fb 97 32"];

    #[test]
    fn aes128_appendix_b_round_trace() {
        let key = hex_to_array::<16>("2b7e151628aed2a6abf7158809cf4f3c");
        let round_keys = key_schedule::expand_key_128(key);
        let mut state = State::from_block(matrix_to_block(INPUT));

        state.add_round_key(&round_keys[0]);

        for round in 0..9 {
            assert_state_eq(&state, ROUND_STARTS[round]);

            state.sub_bytes();
            assert_state_eq(&state, AFTER_SUB_BYTES[round]);

            state.shift_rows();
            assert_state_eq(&state, AFTER_SHIFT_ROWS[round]);

            state.mix_columns();
            assert_state_eq(&state, AFTER_MIX_COLUMNS[round]);

            state.add_round_key(&round_keys[round + 1]);
        }

        assert_state_eq(&state, ROUND_STARTS[9]);

        state.sub_bytes();
        assert_state_eq(&state, AFTER_SUB_BYTES[9]);

        state.shift_rows();
        assert_state_eq(&state, AFTER_SHIFT_ROWS[9]);

        state.add_round_key(&round_keys[10]);
        assert_state_eq(&state, OUTPUT);
    }

    fn assert_state_eq(state: &State, rows: [&str; 4]) {
        assert_eq!(state.to_block(), matrix_to_block(rows));
    }

    fn matrix_to_block(rows: [&str; 4]) -> Block {
        let mut matrix = [[0u8; 4]; 4];
        for (row_index, row) in rows.iter().enumerate() {
            let values: Vec<_> = row.split_whitespace().collect();
            assert_eq!(values.len(), 4, "expected four bytes per row");
            for (col_index, value) in values.iter().enumerate() {
                matrix[row_index][col_index] =
                    u8::from_str_radix(value, 16).expect("valid matrix byte");
            }
        }

        let mut block = [0u8; 16];
        for (row_index, row) in matrix.iter().enumerate() {
            for (col_index, value) in row.iter().enumerate() {
                block[4 * col_index + row_index] = *value;
            }
        }
        block
    }

    fn hex_to_array<const N: usize>(hex: &str) -> [u8; N] {
        let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(cleaned.len() % 2 == 0, "hex string must have even length");

        let mut out = [0u8; N];
        for (index, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
            assert!(index < N, "expected {N} bytes, got more");
            let piece = std::str::from_utf8(chunk).expect("valid UTF-8 hex");
            out[index] = u8::from_str_radix(piece, 16).expect("valid hex");
        }

        assert_eq!(cleaned.len() / 2, N, "expected {N} bytes");
        out
    }
}

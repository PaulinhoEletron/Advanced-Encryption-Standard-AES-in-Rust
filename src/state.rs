//! AES state representation and transformations.

use crate::gf256;
use crate::sbox::{INV_SBOX, SBOX};
use crate::Block;

/// AES state stored in column-major order.
/// Mapping: state[r][c] = block[4 * c + r].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    bytes: Block,
}

impl State {
    pub fn from_block(block: Block) -> Self {
        Self { bytes: block }
    }

    pub fn to_block(self) -> Block {
        self.bytes
    }

    pub fn sub_bytes(&mut self) {
        for byte in &mut self.bytes {
            *byte = SBOX[*byte as usize];
        }
    }

    pub fn inv_sub_bytes(&mut self) {
        for byte in &mut self.bytes {
            *byte = INV_SBOX[*byte as usize];
        }
    }

    pub fn shift_rows(&mut self) {
        let input = self.bytes;
        let mut output = input;
        for row in 0..4 {
            for col in 0..4 {
                let src_col = (col + row) % 4;
                output[row + 4 * col] = input[row + 4 * src_col];
            }
        }
        self.bytes = output;
    }

    pub fn inv_shift_rows(&mut self) {
        let input = self.bytes;
        let mut output = input;
        for row in 0..4 {
            for col in 0..4 {
                let src_col = (col + 4 - row) % 4;
                output[row + 4 * col] = input[row + 4 * src_col];
            }
        }
        self.bytes = output;
    }

    pub fn mix_columns(&mut self) {
        let input = self.bytes;
        let mut output = input;
        for col in 0..4 {
            let i = 4 * col;
            let a0 = input[i];
            let a1 = input[i + 1];
            let a2 = input[i + 2];
            let a3 = input[i + 3];
            output[i] = gf256::mul(0x02, a0) ^ gf256::mul(0x03, a1) ^ a2 ^ a3;
            output[i + 1] = a0 ^ gf256::mul(0x02, a1) ^ gf256::mul(0x03, a2) ^ a3;
            output[i + 2] = a0 ^ a1 ^ gf256::mul(0x02, a2) ^ gf256::mul(0x03, a3);
            output[i + 3] = gf256::mul(0x03, a0) ^ a1 ^ a2 ^ gf256::mul(0x02, a3);
        }
        self.bytes = output;
    }

    pub fn inv_mix_columns(&mut self) {
        let input = self.bytes;
        let mut output = input;
        for col in 0..4 {
            let i = 4 * col;
            let a0 = input[i];
            let a1 = input[i + 1];
            let a2 = input[i + 2];
            let a3 = input[i + 3];
            output[i] = gf256::mul(0x0e, a0)
                ^ gf256::mul(0x0b, a1)
                ^ gf256::mul(0x0d, a2)
                ^ gf256::mul(0x09, a3);
            output[i + 1] = gf256::mul(0x09, a0)
                ^ gf256::mul(0x0e, a1)
                ^ gf256::mul(0x0b, a2)
                ^ gf256::mul(0x0d, a3);
            output[i + 2] = gf256::mul(0x0d, a0)
                ^ gf256::mul(0x09, a1)
                ^ gf256::mul(0x0e, a2)
                ^ gf256::mul(0x0b, a3);
            output[i + 3] = gf256::mul(0x0b, a0)
                ^ gf256::mul(0x0d, a1)
                ^ gf256::mul(0x09, a2)
                ^ gf256::mul(0x0e, a3);
        }
        self.bytes = output;
    }

    pub fn add_round_key(&mut self, round_key: &Block) {
        for (byte, key) in self.bytes.iter_mut().zip(round_key.iter()) {
            *byte = gf256::add(*byte, *key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::State;
    use crate::Block;

    fn block_from_rows(rows: [[u8; 4]; 4]) -> Block {
        let mut block = [0u8; 16];
        for row in 0..4 {
            for col in 0..4 {
                block[row + 4 * col] = rows[row][col];
            }
        }
        block
    }

    #[test]
    fn shift_rows_matches_fips197_round1_example() {
        let mut state = State::from_block(block_from_rows([
            [0xd4, 0xe0, 0xb8, 0x1e],
            [0x27, 0xbf, 0xb4, 0x41],
            [0x11, 0x98, 0x5d, 0x52],
            [0xae, 0xf1, 0xe5, 0x30],
        ]));

        state.shift_rows();

        assert_eq!(
            state.to_block(),
            block_from_rows([
                [0xd4, 0xe0, 0xb8, 0x1e],
                [0xbf, 0xb4, 0x41, 0x27],
                [0x5d, 0x52, 0x11, 0x98],
                [0x30, 0xae, 0xf1, 0xe5],
            ])
        );
    }

    #[test]
    fn mix_columns_matches_fips197_round1_example() {
        let mut state = State::from_block(block_from_rows([
            [0xd4, 0xe0, 0xb8, 0x1e],
            [0xbf, 0xb4, 0x41, 0x27],
            [0x5d, 0x52, 0x11, 0x98],
            [0x30, 0xae, 0xf1, 0xe5],
        ]));

        state.mix_columns();

        assert_eq!(
            state.to_block(),
            block_from_rows([
                [0x04, 0xe0, 0x48, 0x28],
                [0x66, 0xcb, 0xf8, 0x06],
                [0x81, 0x19, 0xd3, 0x26],
                [0xe5, 0x9a, 0x7a, 0x4c],
            ])
        );
    }

    #[test]
    fn inv_mix_columns_reverses_fips197_round1_example() {
        let mut state = State::from_block(block_from_rows([
            [0x04, 0xe0, 0x48, 0x28],
            [0x66, 0xcb, 0xf8, 0x06],
            [0x81, 0x19, 0xd3, 0x26],
            [0xe5, 0x9a, 0x7a, 0x4c],
        ]));

        state.inv_mix_columns();

        assert_eq!(
            state.to_block(),
            block_from_rows([
                [0xd4, 0xe0, 0xb8, 0x1e],
                [0xbf, 0xb4, 0x41, 0x27],
                [0x5d, 0x52, 0x11, 0x98],
                [0x30, 0xae, 0xf1, 0xe5],
            ])
        );
    }
}

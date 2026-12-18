//! Keccak-f\[1600\] permutation, implemented without table indexing panics.

/// Number of lanes in the Keccak state.
pub const STATE_LANES: usize = 25;

/// Keccak-f\[1600\] state: 25 lanes of 64 bits.
pub type State = [u64; STATE_LANES];

const ROUNDS: usize = 24;

const ROUND_CONSTANTS: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offset for lane `x + 5*y`, in row-major coordinates.
const ROTATION: [u32; STATE_LANES] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

#[inline]
fn lane(state: &State, index: usize) -> u64 {
    state.get(index).copied().unwrap_or(0)
}

#[inline]
fn set_lane(state: &mut State, index: usize, value: u64) {
    if let Some(slot) = state.get_mut(index) {
        *slot = value;
    }
}

#[inline]
fn rotation(index: usize) -> u32 {
    ROTATION.get(index).copied().unwrap_or(0)
}

#[inline]
fn theta(state: &mut State) {
    let mut column_parity = [0_u64; 5];
    for (x, parity) in column_parity.iter_mut().enumerate() {
        *parity = lane(state, x)
            ^ lane(state, x + 5)
            ^ lane(state, x + 10)
            ^ lane(state, x + 15)
            ^ lane(state, x + 20);
    }

    let mut delta = [0_u64; 5];
    for (x, value) in delta.iter_mut().enumerate() {
        let previous = column_parity.get((x + 4) % 5).copied().unwrap_or(0);
        let next = column_parity
            .get((x + 1) % 5)
            .copied()
            .unwrap_or(0)
            .rotate_left(1);
        *value = previous ^ next;
    }

    for y in 0..5 {
        for x in 0..5 {
            let index = x + 5 * y;
            let d = delta.get(x).copied().unwrap_or(0);
            set_lane(state, index, lane(state, index) ^ d);
        }
    }
}

#[inline]
fn rho_and_pi(state: &mut State) {
    let mut permuted = [0_u64; STATE_LANES];
    for y in 0..5 {
        for x in 0..5 {
            let source = x + 5 * y;
            let destination_x = y;
            let destination_y = (2 * x + 3 * y) % 5;
            let destination = destination_x + 5 * destination_y;
            let value = lane(state, source).rotate_left(rotation(source));
            set_lane(&mut permuted, destination, value);
        }
    }
    for (destination, source) in state.iter_mut().zip(permuted.iter()) {
        *destination = *source;
    }
}

#[inline]
fn chi(state: &mut State) {
    let mut result = [0_u64; STATE_LANES];
    for y in 0..5 {
        for x in 0..5 {
            let index = x + 5 * y;
            let next = ((x + 1) % 5) + 5 * y;
            let next_next = ((x + 2) % 5) + 5 * y;
            let value = lane(state, index) ^ ((!lane(state, next)) & lane(state, next_next));
            set_lane(&mut result, index, value);
        }
    }
    for (destination, source) in state.iter_mut().zip(result.iter()) {
        *destination = *source;
    }
}

#[inline]
fn iota(state: &mut State, round: usize) {
    if let Some(constant) = ROUND_CONSTANTS.get(round)
        && let Some(first) = state.first_mut()
    {
        *first ^= *constant;
    }
}

#[inline]
pub(crate) fn keccak_round(state: &mut State, round: usize) {
    theta(state);
    rho_and_pi(state);
    chi(state);
    iota(state, round);
}

/// Applies all 24 Keccak-f\[1600\] rounds in place.
pub fn keccak_f1600(state: &mut State) {
    for round in 0..ROUNDS {
        keccak_round(state, round);
    }
}

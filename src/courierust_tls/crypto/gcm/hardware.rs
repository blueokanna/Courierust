//! Carry-less field multiplication; NIST SP 800-38D section 6.3.
//!
//! No secret-indexed lookup tables or data-dependent reduction branches.
//! The portable multiplier remains the reference and runtime fallback.
#![allow(unsafe_code)]

use core::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_clmulepi64_si128, _mm_loadu_si128, _mm_set1_epi8, _mm_set_epi64x,
    _mm_setr_epi8, _mm_shuffle_epi8, _mm_slli_epi16, _mm_srli_epi16, _mm_storeu_si128,
    _mm_xor_si128,
};

pub(super) fn available() -> bool {
    std::is_x86_feature_detected!("pclmulqdq")
}

pub(super) fn hash(h: u128, aad: &[u8], ct: &[u8]) -> Option<u128> {
    if !available() {
        return None;
    }
    // SAFETY: each path is guarded by the features its intrinsics require.
    if ct.len() >= 128 && std::is_x86_feature_detected!("ssse3") {
        Some(unsafe { hash_four(h, aad, ct) })
    } else {
        Some(unsafe { hash_pclmul(h, aad, ct) })
    }
}

#[inline]
unsafe fn vector(value: u128) -> __m128i {
    _mm_set_epi64x((value >> 64) as i64, value as i64)
}

#[target_feature(enable = "pclmulqdq")]
unsafe fn hash_pclmul(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let h = h.reverse_bits();
    let key = vector(h);
    let mut hash = 0;
    super::hash_blocks(aad, ct, |block| {
        hash = product(hash ^ block.reverse_bits(), key)
    });
    hash.reverse_bits()
}

/// Fold four ciphertext blocks into one reduction. In the reflected
/// representation the group contributes (Y xor C1)H⁴ + C2 H³ + C3 H² + C4 H.
/// AAD and the ciphertext tail still have independent zero padding.
#[target_feature(enable = "pclmulqdq,ssse3")]
unsafe fn hash_four(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let h = h.reverse_bits();
    let key = vector(h);
    let h2 = product(h, key);
    let h3 = product(h2, key);
    let powers = [vector(product(h3, key)), vector(h3), vector(h2), key];
    let mut hash = 0;
    super::padded_blocks(aad, |block| {
        hash = product(hash ^ block.reverse_bits(), key)
    });

    // A little-endian load already reverses the byte order relative to
    // from_be_bytes. Reverse bits within each byte using register shuffles.
    let reversed = _mm_setr_epi8(0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15);
    let mask = _mm_set1_epi8(15);
    let mut groups = ct.chunks_exact(64);
    for group in &mut groups {
        let mut blocks: [__m128i; 4] = core::array::from_fn(|i| {
            // SAFETY: the four unaligned 16-byte loads fit exactly in group.
            let data = _mm_loadu_si128(group.as_ptr().add(16 * i).cast());
            let lo = _mm_shuffle_epi8(reversed, _mm_and_si128(data, mask));
            let hi = _mm_shuffle_epi8(reversed, _mm_and_si128(_mm_srli_epi16::<4>(data), mask));
            _mm_xor_si128(_mm_slli_epi16::<4>(lo), hi)
        });
        blocks[0] = _mm_xor_si128(blocks[0], vector(hash));
        let mut sum = wide(blocks[0], powers[0]);
        for i in 1..4 {
            let next = wide(blocks[i], powers[i]);
            for (acc, term) in sum.iter_mut().zip(next) {
                *acc = _mm_xor_si128(*acc, term);
            }
        }
        hash = reduce(sum);
    }
    super::padded_blocks(groups.remainder(), |block| {
        hash = product(hash ^ block.reverse_bits(), key)
    });
    product(hash ^ super::length_block(aad, ct).reverse_bits(), key).reverse_bits()
}

#[cfg(test)]
pub(super) fn multiply(a: u128, b: u128) -> u128 {
    assert!(available());
    let b = b.reverse_bits();
    unsafe {
        let key = _mm_set_epi64x((b >> 64) as i64, b as i64);
        product(a.reverse_bits(), key).reverse_bits()
    }
}

// Inputs and output use the least-significant bit for the constant term.
#[inline]
unsafe fn product(a: u128, key: __m128i) -> u128 {
    reduce(wide(vector(a), key))
}

#[inline]
unsafe fn wide(av: __m128i, key: __m128i) -> [__m128i; 3] {
    let low = _mm_clmulepi64_si128::<0x00>(av, key);
    let high = _mm_clmulepi64_si128::<0x11>(av, key);
    let cross = _mm_xor_si128(
        _mm_clmulepi64_si128::<0x01>(av, key),
        _mm_clmulepi64_si128::<0x10>(av, key),
    );
    [low, cross, high]
}

#[inline]
unsafe fn reduce([low, cross, high]: [__m128i; 3]) -> u128 {
    let mut lo = [0u64; 2];
    let mut hi = [0u64; 2];
    let mut middle = [0u64; 2];
    _mm_storeu_si128(lo.as_mut_ptr().cast::<__m128i>(), low);
    _mm_storeu_si128(hi.as_mut_ptr().cast::<__m128i>(), high);
    _mm_storeu_si128(middle.as_mut_ptr().cast::<__m128i>(), cross);
    let low = u128::from(lo[0]) | (u128::from(lo[1] ^ middle[0]) << 64);
    let high = u128::from(hi[0] ^ middle[1]) | (u128::from(hi[1]) << 64);
    let overflow = (high >> 127) ^ (high >> 126) ^ (high >> 121);
    low ^ high
        ^ (high << 1)
        ^ (high << 2)
        ^ (high << 7)
        ^ overflow
        ^ (overflow << 1)
        ^ (overflow << 2)
        ^ (overflow << 7)
}

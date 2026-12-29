//! Carry-less field multiplication; NIST SP 800-38D section 6.3.
//!
//! No secret-indexed lookup tables or data-dependent reduction branches.
//! The portable multiplier remains the reference and runtime fallback.
#![allow(unsafe_code)]

use core::arch::x86_64::{
    __m128i, _mm_clmulepi64_si128, _mm_set_epi64x, _mm_storeu_si128, _mm_xor_si128,
};

pub(super) fn available() -> bool {
    std::is_x86_feature_detected!("pclmulqdq")
}

pub(super) fn hash(h: u128, aad: &[u8], ct: &[u8]) -> Option<u128> {
    if !available() {
        return None;
    }
    Some(unsafe { hash_pclmul(h, aad, ct) })
}

#[target_feature(enable = "pclmulqdq")]
unsafe fn hash_pclmul(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let h = h.reverse_bits();
    let key = _mm_set_epi64x((h >> 64) as i64, h as i64);
    let mut hash = 0;
    super::hash_blocks(aad, ct, |block| {
        hash = product(hash ^ block.reverse_bits(), key)
    });
    hash.reverse_bits()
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
    let av = _mm_set_epi64x((a >> 64) as i64, a as i64);
    let low = _mm_clmulepi64_si128::<0x00>(av, key);
    let high = _mm_clmulepi64_si128::<0x11>(av, key);
    let cross = _mm_xor_si128(
        _mm_clmulepi64_si128::<0x01>(av, key),
        _mm_clmulepi64_si128::<0x10>(av, key),
    );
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

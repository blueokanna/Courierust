//! TLS 1.3 record layer (RFC 8446 §5).
//!
//! Handles the protected records: the inner plaintext is
//! `content || real_content_type || zero_padding`, the outer
//! type is always `application_data`, and each AEAD invocation uses
//! `nonce = iv XOR sequence_number`. Sequence numbers are 64-bit and
//! must never overflow; record sizes are bounded to the TLS 1.3 limit.

use super::key_schedule::{CipherSuite, TrafficKeys};
use super::TlsError;
use alloc::vec::Vec;

/// Content type: change_cipher_spec.
pub(crate) const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
/// Content type: alert.
pub(crate) const CONTENT_ALERT: u8 = 21;
/// Content type: handshake.
pub(crate) const CONTENT_HANDSHAKE: u8 = 22;
/// Content type: application_data.
pub(crate) const CONTENT_APPLICATION_DATA: u8 = 23;

/// Maximum content length before adding an inner type or encryption.
pub(crate) const MAX_PLAINTEXT: usize = 16_384;

/// Outer header, inner content type and authentication tag, without padding.
pub(super) const WIRE_OVERHEAD: usize = 5 + 1 + 16;

/// Maximum TLS 1.3 ciphertext length, including the authentication tag.
pub(crate) const MAX_RECORD_PAYLOAD: usize = 16_384 + 256;

#[derive(Clone, Copy)]
pub(super) enum RecordCipher {
    Gcm,
    ChaCha20Poly1305,
}

impl RecordCipher {
    pub(super) fn seal(
        self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        wire: &mut Vec<u8>,
        start: usize,
    ) -> Option<()> {
        use super::crypto::{chacha20poly1305, gcm};
        match self {
            Self::Gcm => {
                let tag = gcm::seal_in_place(key, nonce, aad, &mut wire[start..])?;
                wire.extend_from_slice(&tag);
            }
            Self::ChaCha20Poly1305 => {
                let sealed =
                    chacha20poly1305::seal(key.try_into().ok()?, nonce, aad, &wire[start..]);
                wire.truncate(start);
                wire.extend_from_slice(&sealed);
            }
        }
        Some(())
    }

    pub(super) fn open(
        self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        mut wire: Vec<u8>,
        start: usize,
    ) -> Option<Vec<u8>> {
        use super::crypto::{chacha20poly1305, gcm};
        match self {
            Self::Gcm => {
                let len = gcm::open_in_place(key, nonce, aad, &mut wire[start..])?;
                if start != 0 {
                    wire.copy_within(start..start + len, 0);
                }
                wire.truncate(len);
                Some(wire)
            }
            Self::ChaCha20Poly1305 => {
                chacha20poly1305::open(key.try_into().ok()?, nonce, aad, &wire[start..])
            }
        }
    }
}

fn cipher(suite: CipherSuite) -> RecordCipher {
    match suite {
        CipherSuite::TlsAes128GcmSha256 | CipherSuite::TlsAes256GcmSha384 => RecordCipher::Gcm,
        CipherSuite::TlsChaCha20Poly1305Sha256 => RecordCipher::ChaCha20Poly1305,
    }
}

/// Tracks the 64-bit sequence number for one read or write direction.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Sequence {
    value: u64,
}

impl Sequence {
    pub(crate) fn next(&mut self) -> Result<u64, TlsError> {
        let v = self.value;
        // RFC 8446 §5.3: the sequence number MUST NOT wrap.
        if self.value == u64::MAX {
            return Err(TlsError::Protocol(
                "record sequence number exhausted".into(),
            ));
        }
        self.value += 1;
        Ok(v)
    }
}

/// `iv XOR (0^4 || seq_be8)` for RFC 8446 §5.3 and RFC 7905 §2.
pub(super) fn build_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

/// Encrypt one record. `content_type` is the real inner content type;
/// the outer wire type is always `application_data` for protected
/// records.
pub(super) fn append_record(
    out: &mut Vec<u8>,
    suite: CipherSuite,
    keys: &TrafficKeys,
    seq: u64,
    content_type: u8,
    plaintext: &[u8],
) -> Result<(), TlsError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(TlsError::Protocol("record too large".into()));
    }

    let nonce = build_nonce(&keys.iv, seq);
    let tag_len = 16usize;
    let ct_len = plaintext.len() + 1 + tag_len;
    if ct_len > u16::MAX as usize {
        return Err(TlsError::Protocol("record too large".into()));
    }
    let header = [
        CONTENT_APPLICATION_DATA,
        0x03,
        0x03,
        (ct_len >> 8) as u8,
        ct_len as u8,
    ];
    out.extend_from_slice(&header);
    let start = out.len();
    out.extend_from_slice(plaintext);
    out.push(content_type);
    cipher(suite)
        .seal(&keys.key[..suite.key_len()], &nonce, &header, out, start)
        .ok_or_else(|| TlsError::Internal("AEAD seal failed".into()))
}

#[cfg(test)]
fn seal_record(
    suite: CipherSuite,
    keys: &TrafficKeys,
    seq: u64,
    content_type: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, TlsError> {
    let mut out = Vec::new();
    append_record(&mut out, suite, keys, seq, content_type, plaintext)?;
    Ok(out)
}

/// Decrypt one record. `header` is the 5-byte record header as received
/// (used verbatim as the AAD). Returns the real inner content type and
/// the plaintext (padding already stripped).
pub(crate) fn open_record(
    suite: CipherSuite,
    keys: &TrafficKeys,
    seq: u64,
    header: &[u8; 5],
    encrypted: Vec<u8>,
) -> Result<(u8, Vec<u8>), TlsError> {
    if header[0] != CONTENT_APPLICATION_DATA {
        return Err(TlsError::Protocol("unexpected record type".into()));
    }
    if encrypted.len() > MAX_RECORD_PAYLOAD {
        return Err(TlsError::Alert {
            level: 2,
            description: 22,
        });
    }
    if encrypted.len() < 16 {
        return Err(TlsError::Protocol("bad record length".into()));
    }
    let nonce = build_nonce(&keys.iv, seq);
    let mut inner = cipher(suite)
        .open(&keys.key[..suite.key_len()], &nonce, header, encrypted, 0)
        .ok_or(TlsError::Alert {
            level: 2,        // fatal
            description: 20, // bad_record_mac
        })?;
    if inner.len() > MAX_PLAINTEXT + 1 {
        return Err(TlsError::Alert {
            level: 2,
            description: 22,
        });
    }
    if inner.is_empty() {
        return Err(TlsError::Protocol("record too short".into()));
    }

    let mut n = inner.len();
    let content_type;
    loop {
        if n == 0 {
            return Err(TlsError::Alert {
                level: 2,
                description: 10,
            });
        }
        n -= 1;
        if inner[n] != 0 {
            content_type = inner[n];
            break;
        }
    }
    if !matches!(
        content_type,
        CONTENT_ALERT | CONTENT_HANDSHAKE | CONTENT_APPLICATION_DATA
    ) {
        return Err(TlsError::Alert {
            level: 2,
            description: 10,
        });
    }
    inner.truncate(n);
    Ok((content_type, inner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::courierust_tls::key_schedule::CipherSuite;

    #[test]
    fn authenticated_plaintext_and_padding_obey_the_record_limit() {
        let suite = CipherSuite::TlsAes128GcmSha256;
        let keys = TrafficKeys {
            key: [0x42; 32],
            iv: [0x24; 12],
        };
        assert!(seal_record(
            suite,
            &keys,
            0,
            CONTENT_APPLICATION_DATA,
            &vec![1; MAX_PLAINTEXT]
        )
        .is_ok());
        assert!(seal_record(
            suite,
            &keys,
            0,
            CONTENT_APPLICATION_DATA,
            &vec![1; MAX_PLAINTEXT + 1]
        )
        .is_err());
        for (content, padding, accepted) in [
            (16_384, 0, true),
            (16_383, 1, true),
            (16_384, 1, false),
            (16_385, 0, false),
        ] {
            let mut inner = vec![1; content];
            inner.push(CONTENT_APPLICATION_DATA);
            inner.resize(inner.len() + padding, 0);
            let length = inner.len() + 16;
            let header = [
                CONTENT_APPLICATION_DATA,
                3,
                3,
                (length >> 8) as u8,
                length as u8,
            ];
            let ciphertext = suite
                .seal(
                    &keys.key[..suite.key_len()],
                    &build_nonce(&keys.iv, 0),
                    &header,
                    &inner,
                )
                .unwrap();
            let result = open_record(suite, &keys, 0, &header, ciphertext);
            if accepted {
                assert_eq!(result.unwrap().1, vec![1; content]);
            } else {
                assert!(matches!(
                    result,
                    Err(TlsError::Alert {
                        description: 22,
                        ..
                    })
                ));
            }
        }
    }

    #[test]
    fn record_roundtrip_all_suites() {
        for suite in [
            CipherSuite::TlsAes128GcmSha256,
            CipherSuite::TlsAes256GcmSha384,
            CipherSuite::TlsChaCha20Poly1305Sha256,
        ] {
            let keys = TrafficKeys {
                key: [0x42; 32],
                iv: [0x24; 12],
            };
            let plaintext = b"hello TLS 1.3 record layer";
            for seq in 0..3u64 {
                let rec =
                    seal_record(suite, &keys, seq, CONTENT_HANDSHAKE, plaintext).expect("seal");
                let mut header = [0u8; 5];
                header.copy_from_slice(&rec[..5]);
                let encrypted = rec[5..].to_vec();
                let (ct, out) = open_record(suite, &keys, seq, &header, encrypted).expect("open");
                assert_eq!(ct, CONTENT_HANDSHAKE);
                assert_eq!(out, plaintext);
            }
        }
    }

    #[test]
    fn record_wrong_sequence_fails() {
        let suite = CipherSuite::TlsChaCha20Poly1305Sha256;
        let keys = TrafficKeys {
            key: [0x42; 32],
            iv: [0x24; 12],
        };
        let rec = seal_record(suite, &keys, 0, CONTENT_APPLICATION_DATA, b"x").unwrap();
        let mut header = [0u8; 5];
        header.copy_from_slice(&rec[..5]);
        // Tampered ciphertext must fail authentication.
        let mut bad = rec[5..].to_vec();
        bad[0] ^= 1;
        assert!(open_record(suite, &keys, 0, &header, bad).is_err());
        // Wrong sequence number must fail.
        assert!(open_record(suite, &keys, 1, &header, rec[5..].to_vec()).is_err());
    }

    #[test]
    fn record_tampered_aad_fails() {
        let suite = CipherSuite::TlsAes128GcmSha256;
        let keys = TrafficKeys {
            key: [0x42; 32],
            iv: [0x24; 12],
        };
        let rec = seal_record(suite, &keys, 0, CONTENT_APPLICATION_DATA, b"payload").unwrap();
        // A different declared length must fail the AEAD check.
        let mut header = [0u8; 5];
        header.copy_from_slice(&rec[..5]);
        header[4] ^= 1;
        assert!(open_record(suite, &keys, 0, &header, rec[5..].to_vec()).is_err());
    }

    #[test]
    fn record_bad_inner_type_fails() {
        let suite = CipherSuite::TlsAes256GcmSha384;
        let keys = TrafficKeys {
            key: [0x42; 32],
            iv: [0x24; 12],
        };
        // Craft an inner plaintext with an invalid content type byte.
        let nonce = [0u8; 12];
        let mut iv = keys.iv;
        for i in 0..8 {
            iv[4 + i] ^= 0;
        }
        let _ = nonce;
        let inner: Vec<u8> = vec![0x01, 0x02, 0x03, 0x00, 0x99]; // type 0x99 invalid
        let ct_len = inner.len() + 16;
        let header = [
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            ct_len as u8,
        ];
        let enc = suite
            .seal(&keys.key[..suite.key_len()], &iv, &header, &inner)
            .unwrap();
        assert!(open_record(suite, &keys, 0, &header, enc).is_err());
    }
}

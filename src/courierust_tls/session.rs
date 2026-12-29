//! TLS 1.3 ticket issuance, storage and 1-RTT resumption (RFC 8446 §§4.2.11, 4.6.1).

use super::handshake::{self, constant_time_eq, fill_entropy, HS_NEW_SESSION_TICKET};
use super::key_schedule::{self, CipherSuite, KeySchedule, Transcript};
use super::{record, TlsError, TlsResult};
use alloc::string::String;
use alloc::vec::Vec;
use std::time::Instant;

pub(super) const EXT_PRE_SHARED_KEY: u16 = 0x0029;
pub(super) const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const SESSION_LIFETIME_SECS: u32 = 7 * 24 * 3600;

/// Ticket ages use the monotonic clock. The certificate verification time
/// supplied by a connector can stay fixed for the connector's entire life.
pub(super) struct ClientSession {
    pub(super) hostname: String,
    pub(super) ticket: Vec<u8>,
    psk: Vec<u8>,
    suite: CipherSuite,
    received: Instant,
    lifetime: u32,
    age_add: u32,
}

impl ClientSession {
    pub(super) fn capture(
        hostname: &str,
        suite: CipherSuite,
        master: &[u8],
        body: &[u8],
    ) -> TlsResult<Option<Self>> {
        let mut fields = Fields(body);
        let lifetime = fields.u32()?.min(SESSION_LIFETIME_SECS);
        let age_add = fields.u32()?;
        let nonce = fields.short()?;
        let ticket = fields.long()?;
        let mut extensions = Fields(fields.long()?);
        if ticket.is_empty() || !fields.done() {
            return Err(TlsError::Protocol("invalid session ticket".into()));
        }
        while !extensions.done() {
            extensions.take(2)?; // ExtensionType
            extensions.long()?; // no early data
        }
        if lifetime == 0 || ticket.len() >= record::MAX_PLAINTEXT {
            return Ok(None);
        }
        let hash = suite.hash();
        Ok(Some(Self {
            hostname: hostname.into(),
            ticket: ticket.to_vec(),
            psk: key_schedule::expand_secret(hash, master, b"resumption", nonce, hash.hash_len()),
            suite,
            received: Instant::now(),
            lifetime,
            age_add,
        }))
    }

    /// Append the final extension to the normal ClientHello. Keep the
    /// original offer intact if the ticket expired or would require a
    /// fragmented plaintext handshake record.
    pub(super) fn offer(self, hello: &mut Vec<u8>, now: Instant) -> Option<(Vec<u8>, CipherSuite)> {
        let age = now.checked_duration_since(self.received)?;
        let hash_len = self.suite.hash().hash_len();
        let identity_len = 2 + self.ticket.len() + 4;
        let binders_len = 1 + hash_len;
        let content_len = 2 + identity_len + 2 + binders_len;
        let added = 4 + content_len;
        if age.as_secs() >= u64::from(self.lifetime) || hello.len() + added > record::MAX_PLAINTEXT
        {
            return None;
        }
        let extensions = handshake::client_hello_fields(hello.get(4..)?)
            .ok()?
            .extensions;
        let offset = hello.len() - extensions.len();
        let ext_len = extensions.len().checked_sub(2)? + added;
        let body_len = (hello.len() + added - 4) as u32;
        let obfuscated_age = self.age_add.wrapping_add(age.as_millis() as u32);

        // Truncate(ClientHello) includes the final lengths in all enclosing
        // vectors and stops immediately before the binders vector.
        hello.reserve(added);
        hello[1..4].copy_from_slice(&body_len.to_be_bytes()[1..]);
        hello[offset..offset + 2].copy_from_slice(&(ext_len as u16).to_be_bytes());
        hello.extend_from_slice(&EXT_PRE_SHARED_KEY.to_be_bytes());
        hello.extend_from_slice(&(content_len as u16).to_be_bytes());
        hello.extend_from_slice(&(identity_len as u16).to_be_bytes());
        hello.extend_from_slice(&(self.ticket.len() as u16).to_be_bytes());
        hello.extend_from_slice(&self.ticket);
        hello.extend_from_slice(&obfuscated_age.to_be_bytes());
        let mut transcript = Transcript::new(self.suite.hash());
        transcript.update(hello);
        let binder = resumption_binder(self.suite, &self.psk, &transcript);
        hello.extend_from_slice(&(binders_len as u16).to_be_bytes());
        hello.push(hash_len as u8);
        hello.extend_from_slice(&binder);
        Some((self.psk, self.suite))
    }
}

/// RFC 8446 §4.2.11.2 uses the Finished construction with the resumption
/// binder key as the base key. The same transcript is used by the handshake.
fn resumption_binder(suite: CipherSuite, psk: &[u8], transcript: &Transcript) -> Vec<u8> {
    let key = key_schedule::binder_key(suite, psk);
    handshake::verify_data(suite, &key, &transcript.current_hash())
}

/// The server considers identity zero. Check every entry and require a
/// matching number of binders even when the other identities are ignored.
pub(super) struct PskOffer<'a> {
    ticket: &'a [u8],
    binder: &'a [u8],
    binders_size: usize,
}

impl<'a> PskOffer<'a> {
    pub(super) fn parse(content: &'a [u8]) -> TlsResult<Self> {
        let mut fields = Fields(content);
        let mut identities = Fields(fields.long()?);
        let mut binders = Fields(fields.long()?);
        let binders_size = 2 + binders.0.len();
        let mut first = None;
        while !identities.done() {
            let ticket = identities.long()?;
            identities.take(4)?; // obfuscated_ticket_age, no 0-RTT
            let binder = binders.short()?;
            if ticket.is_empty() || binder.len() < 32 {
                return Err(TlsError::Protocol("invalid PSK identity or binder".into()));
            }
            first.get_or_insert(Self {
                ticket,
                binder,
                binders_size,
            });
        }
        if !fields.done() || !binders.done() {
            return Err(TlsError::Protocol("extra PSK data or binders".into()));
        }
        first.ok_or_else(|| TlsError::Protocol("empty PSK offer".into()))
    }

    /// The transcript already includes message_hash and HelloRetryRequest
    /// when this is the second ClientHello. Feed each byte exactly once.
    pub(super) fn resume(
        &self,
        key: &[u8; 32],
        now: i64,
        suite: CipherSuite,
        hello: &[u8],
        transcript: &mut Transcript,
    ) -> TlsResult<Option<Vec<u8>>> {
        let Some((ticket_suite, psk)) =
            decrypt_ticket(key, self.ticket, now).filter(|(s, _)| s.hash() == suite.hash())
        else {
            transcript.update(hello);
            return Ok(None);
        };
        let end = hello
            .len()
            .checked_sub(self.binders_size)
            .ok_or_else(|| TlsError::Protocol("truncated PSK offer".into()))?;
        transcript.update(&hello[..end]);
        let expected = resumption_binder(ticket_suite, &psk, transcript);
        if !constant_time_eq(&expected, self.binder) {
            return Err(TlsError::Alert {
                level: 2,
                description: 51,
            }); // decrypt_error
        }
        transcript.update(&hello[end..]);
        Ok(Some(psk))
    }
}

/// A ticket carries the suite, Unix issue time and PSK under a server key.
/// Generate independent bytes for the ticket nonce, age mask and AEAD nonce.
pub(super) fn issue_ticket(
    key: &[u8; 32],
    ks: &KeySchedule,
    transcript: &Transcript,
    now: i64,
) -> TlsResult<Vec<u8>> {
    let mut random = [0u8; 24];
    fill_entropy(&mut random)?;
    let (nonce, rest) = random.split_at(8);
    let (age_add, iv) = rest.split_at(4);
    let psk = ks.resumption_psk(&transcript.current_hash(), nonce);
    let ticket = encrypt_ticket(
        key,
        iv.try_into().expect("12-byte IV"),
        ks.suite(),
        &psk,
        now,
    )?;
    let mut body = Vec::with_capacity(13 + nonce.len() + ticket.len());
    body.extend_from_slice(&SESSION_LIFETIME_SECS.to_be_bytes());
    body.extend_from_slice(age_add);
    body.push(nonce.len() as u8);
    body.extend_from_slice(nonce);
    body.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    body.extend_from_slice(&ticket);
    body.extend_from_slice(&[0, 0]); // mandatory empty extensions vector
    Ok(handshake::encode_hs(HS_NEW_SESSION_TICKET, &body))
}

fn encrypt_ticket(
    key: &[u8; 32],
    iv: &[u8; 12],
    suite: CipherSuite,
    psk: &[u8],
    now: i64,
) -> TlsResult<Vec<u8>> {
    let mut plaintext = Vec::with_capacity(10 + psk.len());
    plaintext.extend_from_slice(&suite.wire().to_be_bytes());
    plaintext.extend_from_slice(&now.to_be_bytes());
    plaintext.extend_from_slice(psk);
    let sealed = CipherSuite::TlsAes256GcmSha384
        .seal(key, iv, &[], &plaintext)
        .ok_or_else(|| TlsError::Internal("ticket encryption failed".into()))?;
    let mut ticket = Vec::with_capacity(12 + sealed.len());
    ticket.extend_from_slice(iv);
    ticket.extend_from_slice(&sealed);
    Ok(ticket)
}

fn decrypt_ticket(key: &[u8; 32], ticket: &[u8], now: i64) -> Option<(CipherSuite, Vec<u8>)> {
    let iv = ticket.get(..12)?.try_into().ok()?;
    let plaintext = CipherSuite::TlsAes256GcmSha384.open(key, iv, &[], &ticket[12..])?;
    let suite = CipherSuite::from_wire(u16::from_be_bytes(plaintext.get(..2)?.try_into().ok()?))?;
    let issued = i64::from_be_bytes(plaintext.get(2..10)?.try_into().ok()?);
    if now < issued
        || now.saturating_sub(issued) >= i64::from(SESSION_LIFETIME_SECS)
        || plaintext.len() != 10 + suite.hash().hash_len()
    {
        return None;
    }
    Some((suite, plaintext[10..].to_vec()))
}

/// Length-prefixed fields shared by NewSessionTicket and pre_shared_key.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn done(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self, len: usize) -> TlsResult<&'a [u8]> {
        let value = self
            .0
            .get(..len)
            .ok_or_else(|| TlsError::Protocol("truncated TLS session field".into()))?;
        self.0 = &self.0[len..];
        Ok(value)
    }

    fn u32(&mut self) -> TlsResult<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("four bytes"),
        ))
    }

    fn short(&mut self) -> TlsResult<&'a [u8]> {
        let len = self.take(1)?[0];
        self.take(usize::from(len))
    }

    fn long(&mut self) -> TlsResult<&'a [u8]> {
        let len = self.take(2)?;
        self.take(usize::from(u16::from_be_bytes([len[0], len[1]])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const SUITE: CipherSuite = CipherSuite::TlsAes128GcmSha256;
    const KEY: [u8; 32] = [7; 32];
    const NOW: i64 = 1_800_000_000;

    fn hello() -> Vec<u8> {
        handshake::build_client_hello_negotiated(
            &[1; 32],
            Some(&[2; 32]),
            &[b"h2".to_vec()],
            Some("localhost"),
            None,
            true,
            true,
            None,
        )
    }

    fn session() -> ClientSession {
        let psk = vec![0x42; 32];
        ClientSession {
            hostname: "localhost".into(),
            ticket: encrypt_ticket(&KEY, &[3; 12], SUITE, &psk, NOW).unwrap(),
            psk,
            suite: SUITE,
            received: Instant::now(),
            lifetime: 30,
            age_add: u32::MAX - 2,
        }
    }

    #[test]
    fn ticket_roundtrip() {
        let ticket = session().ticket;
        assert_eq!(
            decrypt_ticket(&KEY, &ticket, NOW),
            Some((SUITE, vec![0x42; 32]))
        );
        assert!(decrypt_ticket(&KEY, &ticket, NOW - 1).is_none());
        assert!(decrypt_ticket(&KEY, &ticket, NOW + i64::from(SESSION_LIFETIME_SECS)).is_none());
        assert!(decrypt_ticket(&[8; 32], &ticket, NOW).is_none());
        let mut bad = ticket;
        bad[13] ^= 1;
        assert!(decrypt_ticket(&KEY, &bad, NOW).is_none());
    }

    #[test]
    fn new_session_ticket_roundtrip() {
        let mut ks = KeySchedule::handshake(SUITE, &[4; 32], &[5; 32]);
        ks.application(&[6; 32]).unwrap();
        let transcript = Transcript::new(SUITE.hash());
        let master = ks.resumption_master(&transcript.current_hash());
        let msg = issue_ticket(&KEY, &ks, &transcript, NOW).unwrap();
        let parsed = handshake::parse_hs(&msg).unwrap();
        assert_eq!(parsed.msg_type, HS_NEW_SESSION_TICKET);
        let body = parsed.body;
        assert_eq!(&body[..4], &SESSION_LIFETIME_SECS.to_be_bytes());
        assert_eq!(body[8], 8);
        let len = u16::from_be_bytes([body[17], body[18]]) as usize;
        assert_eq!(&body[19 + len..], &[0, 0]);
        let cached = ClientSession::capture("localhost", SUITE, &master, body)
            .unwrap()
            .unwrap();
        assert_eq!(&cached.age_add.to_be_bytes(), &body[4..8]);
        assert_eq!(
            decrypt_ticket(&KEY, &cached.ticket, NOW),
            Some((SUITE, cached.psk))
        );
    }

    #[test]
    fn ticket_lifetime_and_extensions_are_checked_before_caching() {
        let mut body = vec![0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 1, 42, 0, 0];
        let capture = |bytes: &[u8]| ClientSession::capture("localhost", SUITE, &[9; 32], bytes);
        assert!(capture(&body).unwrap().is_none());
        body[..4].fill(0xff);
        assert_eq!(
            capture(&body).unwrap().unwrap().lifetime,
            SESSION_LIFETIME_SECS
        );
        for n in 0..body.len() {
            assert!(capture(&body[..n]).is_err());
        }
        body.push(0);
        assert!(capture(&body).is_err());
        body[13] = 1;
        assert!(capture(&body).is_err());
    }

    #[test]
    fn expired_or_oversized_tickets_leave_the_full_hello_unchanged() {
        let original = hello();
        let mut ch = original.clone();
        let expired = session();
        let now = expired.received + Duration::from_secs(30);
        assert!(expired.offer(&mut ch, now).is_none());
        let mut large = session();
        large.ticket.resize(record::MAX_PLAINTEXT - 1, 0);
        assert!(large.offer(&mut ch, Instant::now()).is_none());
        assert_eq!(ch, original);
    }

    #[test]
    fn client_hello_with_psk_parses_and_binder_verifies() {
        let mut ch = hello();
        let start = ch.len();
        let cached = session();
        let now = cached.received + Duration::from_millis(17);
        let (psk, suite) = cached.offer(&mut ch, now).unwrap();
        assert_eq!(handshake::parse_hs(&ch).unwrap().body.len(), ch.len() - 4);
        assert_eq!(&ch[start..start + 2], &[0, 41]);
        assert_eq!(&ch[ch.len() - 39..ch.len() - 35], &14u32.to_be_bytes());
        let parse = |hello: &[u8]| handshake::parse_client_hello(&hello[4..], None).is_ok();
        assert!(parse(&ch));
        let offer = PskOffer::parse(&ch[start + 4..]).unwrap();
        let mut transcript = Transcript::new(suite.hash());
        assert_eq!(
            offer
                .resume(&KEY, NOW, suite, &ch, &mut transcript)
                .unwrap(),
            Some(psk)
        );
        let mut full = Transcript::new(suite.hash());
        full.update(&ch);
        assert_eq!(transcript.current_hash(), full.current_hash());
        let mut bad = ch.clone();
        *bad.last_mut().unwrap() ^= 1;
        let offer = PskOffer::parse(&bad[start + 4..]).unwrap();
        assert!(offer
            .resume(&KEY, NOW, suite, &bad, &mut Transcript::new(suite.hash()))
            .is_err());
        let mode = ch
            .windows(6)
            .position(|v| v == [0, 45, 0, 2, 1, 1])
            .unwrap();
        ch[mode + 4] = 2;
        assert!(!parse(&ch));
        ch[mode + 4] = 1;
        ch[mode + 1] = 99;
        assert!(!parse(&ch));
        ch[mode + 1] = 45;
        ch[mode..].rotate_left(start - mode);
        assert!(!parse(&ch));
    }
}

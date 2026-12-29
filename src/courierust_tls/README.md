# courierust_tls

`courierust_tls` implements TLS 1.2 and 1.3 over the crate's `Read` and `Write` traits. The HTTP/3 runtime uses a separate TLS 1.3 handshake over QUIC. Both paths require `std` and use the cryptographic implementations in `crypto/`.

## Protocols and negotiation

| Transport | Key exchange | Record or packet protection | Application protocols |
|---|---|---|---|
| TCP with TLS 1.2 | ECDHE on P-256, also X25519 as a client, with RSA or ECDSA authentication | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | HTTP/1.1, HTTP/2 |
| TCP with TLS 1.3 | X25519 | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | HTTP/1.1, HTTP/2 |
| QUIC v1 with TLS 1.3 | X25519 | QUIC packet protection per RFC 9001 | HTTP/3 |

HTTP/2 over TLS requires ALPN `h2`. For HTTP/1.1 clients, set `http2 = false` and offer `http/1.1`. HTTP/3 requires `h3` and UDP. When a QUIC client advertises X25519 without sending its key share, the server can send one HelloRetryRequest. The second ClientHello must supply the requested share and preserve the negotiated parameters.

The TCP version range defaults to TLS 1.2 through 1.3. To require TLS 1.3, set both `min_version` and `max_version` to `TlsVersion::Tls13`. The TCP stack checks the downgrade markers in RFC 8446 §4.1.3. The default TCP handshake I/O timeout is 10 seconds. The decrypted handshake buffer is limited to 16 MiB.

The initial ClientHello uses record version `0x0301`. The server sends `0x0303` for ServerHello and HelloRetryRequest. A TLS 1.2 client that offers the empty `renegotiation_info` extension or `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` receives the empty extension in the initial ServerHello. The server does not support renegotiation. Both versions reject ChangeCipherSpec after the handshake.

## Record processing and implementation limits

TCP application data is split at 16,384 plaintext bytes. The reusable write buffer holds four full records including headers, nonces and tags. AES-GCM encrypts directly in this buffer and verifies each incoming tag before decrypting in place. Partial transport writes can require more than one call. A failed encrypted application write closes the stream.

After `Read` delivers the last byte of a record, the next record can reuse its storage. The reader checks the ciphertext length before reserving space. A timeout preserves partial ciphertext separately from readable plaintext. `read_record()` transfers ownership of its result to the caller.

TLS 1.2 AES-GCM sends the write sequence as the eight-byte explicit nonce and accepts the peer’s explicit nonce on read ([RFC 5288 §3](https://www.rfc-editor.org/rfc/rfc5288#section-3)). TLS 1.2 ChaCha20-Poly1305 combines a 12-byte IV with the sequence number and sends no explicit nonce ([RFC 7905 §2](https://www.rfc-editor.org/rfc/rfc7905#section-2)).

On x86-64, AES-NI processes four counter blocks together. GHASH uses PCLMULQDQ when available and combines four blocks per reduction for ciphertexts of at least 128 bytes when SSSE3 is also available. Other CPUs use portable implementations. ECDSA verification uses simultaneous multiplication of public inputs. Signing and P-256 ECDHE retain a fixed-length ladder.

The software AES rounds and AES key expansion use S-box tables. Hardware acceleration and successful interoperability tests do not establish constant-time execution across the stack. Deployments with side-channel requirements need an independent review.

## Trust anchors and verification

`RootStore::new()` starts empty. Use `load_system()`, `add_der`, `add_pem` or `add_pem_file` to configure trust. An empty store requires no heap allocation. A clone shares the certificate data. Adding an anchor to a shared store copies its contents before modifying them, preserving the trust policy of every other copy.

`Identity` validates the certificate chain format and checks that the private key matches the leaf certificate at construction. Its clones share the immutable DER buffers and the key type across TCP and QUIC handshakes. The buffers remain allocated until the last clone is dropped. `Debug` omits their contents.

With `verify` enabled, the client checks the chain against its trust anchors, validity dates, signatures, usage constraints and the requested DNS name or IP address. A server certificate with an extended key usage extension must permit `serverAuth`. Disabling verification allows server impersonation. The HTTP client's `TlsSettings::default()` captures the system time at construction. The low-level `courierust_tls::ClientConfig` requires an explicit Unix timestamp in `now` for certificate validation.

## Session resumption and key updates

TLS 1.3 over TCP supports ticket-based 1-RTT resumption with `psk_dhe_ke`. Each `TlsConnector` keeps the latest usable ticket for up to eight hostnames. It removes a ticket before offering it on a new connection, so concurrent attempts cannot reuse the same ticket. Ticket age is measured with a monotonic clock. The client caps the advertised lifetime at seven days and discards tickets with a zero lifetime.

The HTTP client caches connectors by host and port and consults the cache when opening a TCP connection. Reusing an established connection skips that lookup. A configured ClientHello profile disables resumption. Early data is disabled. Servers requiring client certificates perform a full handshake on each new connection.

`TlsStream::request_key_update()` initiates a TLS 1.3 key update. The stream also handles peer requests and updates write keys before reaching the per-key record limit. QUIC uses the key phase bit defined in RFC 9001 §6.

## Mutual TLS (TLS 1.3)

For TLS 1.3 over TCP, configure `courierust_server::TlsSettings::client_auth` with `ClientAuth::required(roots)` or `ClientAuth::optional(roots)`. Configure `courierust_client::TlsSettings::identity` to present a client certificate. A client without an identity sends an empty certificate list. The server verifies a supplied chain against its client trust anchors, checks validity and the `clientAuth` usage, and verifies proof of key possession.

Missing required credentials produce `certificate_required` (116), an invalid chain produces `bad_certificate` (42), and an unsolicited certificate produces `unexpected_message` (10).

The server rejects client authentication during a TLS 1.2 handshake and at HTTP/3 startup. Post-handshake authentication is unsupported.

## Usage

```rust,no_run
use courierust::courierust_tls::{Identity, RootStore};

# fn main() -> courierust::courierust_tls::TlsResult<()> {
let mut roots = RootStore::new();
roots.add_pem_file("ca.pem")?;

let identity = Identity::from_pem_file("cert.pem", "key.pem")?;
# let _ = (roots, identity);
# Ok(())
# }
```

`Identity::from_pem_file`, `from_pem` and `from_der` require a leaf-first certificate chain and check that the private key matches the leaf. Supported key containers are unencrypted PKCS#8, PKCS#1 and SEC1. `Identity` redacts key bytes in `Debug` output.

See `examples/https.rs` and `examples/h3.rs` for client and server configuration.

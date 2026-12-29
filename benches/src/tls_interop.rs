//! TLS version window: `COURIERUST_TLS_MIN_VERSION` /
//! `COURIERUST_TLS_MAX_VERSION` (e.g. `TLSv1.2`) pin the ClientHello. A
//! TLS 1.2-only peer (OpenSSL `s_server -tls1_2`) accepts a dual-version
//! ClientHello when supported_versions advertises both 0x0304 and 0x0303.
//! Pin both bounds for version-specific tests. The rustls peer also runs
//! with the default version window.
//! The mirror direction (a Courierust TLS server validated by curl /
//! openssl s_client) reuses the `network` server mode.

use courierust::courierust_client::{Client, ClientConfig, TlsSettings};
use courierust::courierust_http::method::Method;
use courierust::courierust_http::request::Request;
use courierust::courierust_tls::TlsVersion;

fn version_from_env(name: &str, fallback: TlsVersion) -> TlsVersion {
    match std::env::var(name).as_deref() {
        Err(std::env::VarError::NotPresent) => fallback,
        Ok("TLSv1.2" | "TLSv1_2" | "1.2") => TlsVersion::Tls12,
        Ok("TLSv1.3" | "TLSv1_3" | "1.3") => TlsVersion::Tls13,
        _ => panic!("{name} must specify TLS 1.2 or TLS 1.3"),
    }
}

fn main() {
    let url = std::env::var("COURIERUST_TLS_URL").expect("COURIERUST_TLS_URL required");
    let root_path = std::env::var("COURIERUST_TLS_ROOT").expect("COURIERUST_TLS_ROOT required");
    let proto = std::env::var("COURIERUST_TLS_PROTO").unwrap_or_else(|_| "h1".to_string());
    let http2 = proto == "h2";
    let min_version = version_from_env("COURIERUST_TLS_MIN_VERSION", TlsVersion::Tls12);
    let max_version = version_from_env("COURIERUST_TLS_MAX_VERSION", TlsVersion::Tls13);

    let mut roots = courierust::courierust_tls::RootStore::new();
    roots.add_der(
        std::fs::read(&root_path)
            .unwrap_or_else(|e| panic!("read root certificate {root_path}: {e}")),
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let client = Client::with_config(ClientConfig {
        http2,
        max_connections_per_host: 1,
        tls: Some(TlsSettings {
            roots,
            verify: true,
            alpn: if http2 {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            },
            now,
            min_version,
            max_version,
            identity: None,
            profile: None,
        }),
        ..Default::default()
    });

    let req = Request::new(Method::GET, "/");
    let resp = match client.execute(&url, req) {
        Ok(r) => r,
        Err(e) => {
            println!(
                "TLSINTEROP|role=client|peer=external|protocol={proto}|status=failed|error={}",
                e.to_string().replace('|', "/")
            );
            std::process::exit(1);
        }
    };
    let code = resp.status.as_u16();
    if http2 {
        assert_eq!(resp.version, courierust::courierust_http::Version::HTTP_2);
    } else {
        assert!(matches!(
            resp.version,
            courierust::courierust_http::Version::HTTP_10
                | courierust::courierust_http::Version::HTTP_11
        ));
    }
    let body = resp
        .body
        .collect()
        .expect("TLS response body was incomplete");
    let body_len = body.len();
    if let Ok(expected) = std::env::var("COURIERUST_TLS_EXPECT_BODY") {
        assert_eq!(&body[..], expected.as_bytes(), "unexpected TLS response");
    } else {
        assert!(body_len > 0, "empty TLS response");
    }
    if code != 200 {
        println!("TLSINTEROP|role=client|peer=external|protocol={proto}|status=failed|http={code}");
        std::process::exit(1);
    }
    println!(
        "TLSINTEROP|role=client|peer=external|protocol={proto}|status=ok|http=200|body_bytes={body_len}"
    );
}

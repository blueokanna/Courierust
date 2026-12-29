#!/usr/bin/env bash
# External TLS-stack interop for Courierust (TLS 1.2 + 1.3 matrix).
#
# Self-interop only proves Courierust agrees with itself. Here the TLS layer
# is checked against mainstream independent stacks, both directions:
#   A. Courierust client   -> OpenSSL s_server       (TLS 1.3 / 1.2, h1)
#   B. Courierust server   <- curl / s_client        (TLS 1.3 / 1.2, h1+h2, ALPN)
#   C. Courierust h2 client -> nginx                 (TLS 1.3 / 1.2, when present)
#   D. rustls + hyper peer  -> Courierust server     (h1; `tls_peer` bench)
#   E. Courierust client    -> rustls + hyper server (h1; `tls_peer` bench)
# Throwaway CA + leaf generated locally; no network, no long-lived servers.
#
# Usage: scripts/tls_interop.sh [bench-target-dir] [logfile]
set -euo pipefail

BENCH_DIR="${1:-benches/target/release}"
LOGFILE="${2:-tls_interop.log}"
# Resolve BOTH to absolute paths before we cd into the temp dir below —
# otherwise the relative `$BENCH_DIR/deps/<name>` paths that `find_bin`
# returns would resolve against the temp dir and every spawned binary
# would fail with "No such file or directory".
case "$BENCH_DIR" in
  /*) : ;;
  *) BENCH_DIR="$PWD/$BENCH_DIR" ;;
esac
case "$LOGFILE" in
  /*) : ;;
  *) LOGFILE="$PWD/$LOGFILE" ;;
esac
OPENSSL_BIN="${OPENSSL:-openssl}"
CURL_BIN="${CURL:-curl}"
NGINX_BIN="${NGINX:-nginx}"
# nginx reserves NGINX for the inherited listening socket list.
unset NGINX
# Some environments (e.g. Windows machines with a stale OPENSSL_CONF
# pointing at a missing file) ship a broken openssl.cnf. Fall back to the
# compiled-in default so certificate generation cannot fail for that
# reason.
if [[ -n "${OPENSSL_CONF:-}" && ! -f "$OPENSSL_CONF" ]]; then
  unset OPENSSL_CONF
fi
: > "$LOGFILE"

# Bench artifacts carry a hash under `deps/`; the shared locator handles
# both layouts (see scripts/find_bench_bin.sh).
source "$(dirname "${BASH_SOURCE[0]}")/find_bench_bin.sh"
TLS_INTEROP_BIN="$(find_bench_bin "$BENCH_DIR" tls_interop || true)"
NETWORK_BIN="$(find_bench_bin "$BENCH_DIR" network || true)"
TLS_PEER_BIN="$(find_bench_bin "$BENCH_DIR" tls_peer || true)"
if [[ -z "$TLS_INTEROP_BIN" || -z "$NETWORK_BIN" || -z "$TLS_PEER_BIN" ]]; then
  echo "error: built tls_interop/network/tls_peer bench binaries not found under $BENCH_DIR" >&2
  echo "searched: $BENCH_DIR/<name> and $BENCH_DIR/deps/<name>-*" >&2
  echo "deps dir listing:" >&2
  ls -la "$BENCH_DIR/deps/" 2>/dev/null | grep -E 'tls_interop|network|tls_peer' || true
  exit 1
fi
# Re-verify at use time and log the pick, so a stale/pruned artifact is
# visible in CI instead of a bare "No such file or directory".
require_bin() {
  local path="$1" role="$2"
  if [[ ! -f "$path" || ! -x "$path" ]]; then
    echo "error: $role binary not usable: $path" >&2
    exit 1
  fi
  echo "TLSINTEROP|binary|$role|$path"
}
require_bin "$TLS_INTEROP_BIN" "tls_interop"
require_bin "$NETWORK_BIN" "network"
require_bin "$TLS_PEER_BIN" "tls_peer"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

record() {
  printf '%s\n' "$1" >> "$LOGFILE"
  printf '%s\n' "$1"
}

fail=0
mark_fail() {
  fail=1
}

wait_port() {
  local port="$1" tries="${2:-100}"
  for _ in $(seq 1 "$tries"); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

# --- 0. Throwaway CA -> leaf chain (P-256, leaf SAN localhost+127.0.0.1,
# EKU serverAuth, CA:FALSE, signed by the CA). A single self-signed
# certificate would be simpler, but strict verifiers reject a CA
# certificate used as an end entity (rustls/webpki answers
# CaUsedAsEndEntity) — and the rustls + hyper peer of sections D/E is
# exactly such a verifier, so every row below runs over a real chain of
# two certificates (the same shape `scripts/gen_h3_certs.ps1` generates
# for the quinn/h3 interop benches).
cat > leaf_ext.cnf <<EOF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF
"$OPENSSL_BIN" ecparam -name prime256v1 -genkey -noout -out ca.key
"$OPENSSL_BIN" req -new -x509 -key ca.key -out ca.pem -days 2 -sha256 \
  -subj "/CN=Courierust interop CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
"$OPENSSL_BIN" ecparam -name prime256v1 -genkey -noout -out server.key
"$OPENSSL_BIN" req -new -key server.key -out server.csr -subj "/CN=localhost"
"$OPENSSL_BIN" x509 -req -in server.csr -CA ca.pem -CAkey ca.key \
  -CAcreateserial -days 2 -sha256 -out server.pem -extfile leaf_ext.cnf
"$OPENSSL_BIN" x509 -in ca.pem -outform DER -out ca.der
"$OPENSSL_BIN" x509 -in server.pem -outform DER -out server_cert.der
"$OPENSSL_BIN" pkcs8 -topk8 -nocrypt -in server.key -outform DER -out server_key.der

# --- A. Courierust client -> OpenSSL s_server, one run per TLS version ---
client_vs_s_server() {
  local version="$1" flag="$2"
  local port=$((30000 + RANDOM % 20000))
  local cipher="${3:-default}" options=()
  if [[ "$cipher" != default ]]; then options+=(-cipher "$cipher"); fi
  local -x COURIERUST_TLS_MIN_VERSION="$version" COURIERUST_TLS_MAX_VERSION="$version"
  "$OPENSSL_BIN" s_server -accept "127.0.0.1:$port" -cert server.pem -key server.key \
    "$flag" "${options[@]}" -www -quiet > s_server.log 2>&1 &
  local pid=$!
  if wait_port "$port"; then
    if COURIERUST_TLS_URL="https://localhost:$port/" \
       COURIERUST_TLS_ROOT="$WORK/ca.der" \
       COURIERUST_TLS_PROTO="h1" \
       "$TLS_INTEROP_BIN" > tls_s_server.log 2>&1; then
      cat tls_s_server.log
      record "TLSINTEROP|role=client|peer=openssl_s_server|tls=$version|protocol=h1|cipher=$cipher|status=ok"
    else
      echo "--- s_server client log ---"
      cat tls_s_server.log 2>/dev/null || true
      record "TLSINTEROP|role=client|peer=openssl_s_server|tls=$version|protocol=h1|cipher=$cipher|status=failed"
      mark_fail
    fi
  else
    echo "--- s_server did not listen; log ---"
    cat s_server.log 2>/dev/null || true
    record "TLSINTEROP|role=client|peer=openssl_s_server|tls=$version|protocol=h1|cipher=$cipher|status=no_listen"
    mark_fail
  fi
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}
client_vs_s_server "TLSv1.3" -tls1_3
client_vs_s_server "TLSv1.2" -tls1_2
client_vs_s_server "TLSv1.2" -tls1_2 ECDHE-ECDSA-CHACHA20-POLY1305

# --- B. Courierust TLS server <- curl / s_client, one run per TLS version ---
curl_vs_server() {
  local version="$1" flag="$2" http2="$3"
  local proto=h1 http_flag=--http1.1 expected=1.1 http actual
  local cipher="${4:-default}" options=()
  if [[ "$cipher" != default ]]; then options+=(--ciphers "$cipher"); fi
  if [[ "$http2" == 1 ]]; then proto=h2; http_flag=--http2; expected=2; fi
  # A minimum version alone permits TLS 1.3 in a TLS 1.2 case. Check the
  # negotiated HTTP version too, since --http2 permits fallback to h1.
  if http=$("$CURL_BIN" -qsSv --noproxy '*' --cacert ca.pem --max-time 15 "$http_flag" "$flag" \
      --tls-max "${version#TLSv}" "${options[@]}" -w '%{http_code} %{http_version}' -o curl_body.txt \
      "https://127.0.0.1:$PORT_B/bench" 2>curl_err.txt) &&
      [[ "$http" == "200 $expected" ]] && cmp -s curl_body.txt expected_body.txt; then
    actual=$(sed -nE 's/.*SSL connection using (TLSv1\.[23]).*/\1/p' curl_err.txt | tail -1)
    if [[ "$actual" != "$version" ]]; then
      cat curl_err.txt
      record "TLSINTEROP|role=server|peer=curl|tls=$version|negotiated=${actual:-unknown}|protocol=$proto|cipher=$cipher|status=failed"
      mark_fail
      return
    fi
    record "TLSINTEROP|role=server|peer=curl|tls=$version|negotiated=$actual|protocol=$proto|cipher=$cipher|status=ok|http=200"
  else
    echo "--- curl $proto error ---"
    cat curl_err.txt 2>/dev/null || true
    record "TLSINTEROP|role=server|peer=curl|tls=$version|protocol=$proto|cipher=$cipher|status=failed|http=${http:-none}"
    mark_fail
  fi
}

s_client_alpn() {
  local version="$1" flag="$2"
  local output alpn protocol result=0
  # One handshake, two facts: the ALPN we advertise must be picked, and the
  # protocol line must match the TLS version the caller asked for — proving
  # the server negotiated the exact requested version.
  output=$("$OPENSSL_BIN" s_client -connect "127.0.0.1:$PORT_B" -CAfile ca.pem \
    -verify_return_error -verify_hostname localhost "$flag" -alpn h2 -servername localhost </dev/null 2>&1) || result=$?
  alpn=$(printf '%s\n' "$output" | awk '/^ALPN protocol:/ {print $3}' | tr -d '\r' | tail -1)
  protocol=$(printf '%s\n' "$output" | sed -nE 's/^(New, |[[:space:]]*Protocol[[:space:]]*:[[:space:]]*)(TLSv1\.[23]).*/\2/p' | tail -1)
  if [[ "$result" == 0 && "$alpn" == h2 && "$protocol" == "$version" && "$output" == *"Verify return code: 0 (ok)"* ]]; then
    record "TLSINTEROP|role=server|peer=openssl_s_client|tls=$version|protocol=alpn|status=ok|negotiated=h2|saw=$protocol"
  else
    printf '%s\n' "$output" >&2
    record "TLSINTEROP|role=server|peer=openssl_s_client|tls=$version|protocol=alpn|status=failed|negotiated=${alpn:-none}|saw=${protocol:-unknown}|exit=$result"
    mark_fail
  fi
}

PORT_B=$((30000 + RANDOM % 20000))
printf '%064d' 0 | tr 0 x > expected_body.txt
COURIERUST_NETWORK_ROLE=server \
COURIERUST_NETWORK_BIND="127.0.0.1:$PORT_B" \
COURIERUST_NETWORK_TLS=1 \
COURIERUST_NETWORK_HTTP2=1 \
COURIERUST_NETWORK_CERT_DER="$WORK/server_cert.der" \
COURIERUST_NETWORK_KEY_DER="$WORK/server_key.der" \
COURIERUST_NETWORK_PAYLOAD=64 \
  "$NETWORK_BIN" > tls_server.log 2>&1 &
SRV_PID=$!

if wait_port "$PORT_B"; then
  curl_vs_server "TLSv1.3" --tlsv1.3 0
  curl_vs_server "TLSv1.2" --tlsv1.2 0
  curl_vs_server "TLSv1.3" --tlsv1.3 1
  curl_vs_server "TLSv1.2" --tlsv1.2 1
  curl_vs_server "TLSv1.2" --tlsv1.2 0 ECDHE-ECDSA-CHACHA20-POLY1305
  s_client_alpn "TLSv1.3" -tls1_3
  s_client_alpn "TLSv1.2" -tls1_2
else
  echo "--- courierust network server did not listen; log ---"
  cat tls_server.log 2>/dev/null || true
  record "TLSINTEROP|role=server|peer=curl|protocol=h1|status=no_listen"
  record "TLSINTEROP|role=server|peer=openssl_s_client|protocol=alpn|status=no_listen"
  mark_fail
fi
kill "$SRV_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true

# --- C. Courierust h2 client -> nginx (ALPN h2), one run per TLS version ---
if command -v "$NGINX_BIN" >/dev/null 2>&1; then
  # Windows nginx creates temp/client_body_temp beneath its prefix.
  mkdir -p logs temp
  client_vs_nginx() {
    local version="$1"
    local port=$((30000 + RANDOM % 20000))
    local -x COURIERUST_TLS_MIN_VERSION="$version" COURIERUST_TLS_MAX_VERSION="$version"
    cat > nginx.conf <<EOF
worker_processes 1;
pid nginx.pid;
error_log nginx_error.log;
events { worker_connections 64; }
http {
  access_log off;
  server {
    listen 127.0.0.1:$port ssl http2;
    server_name localhost;
    ssl_certificate server.pem;
    ssl_certificate_key server.key;
    ssl_protocols $version;
    location / { return 200 'ok'; add_header Content-Type text/plain; }
  }
}
EOF
    if ! "$NGINX_BIN" -p "$WORK" -c "$WORK/nginx.conf" -t > nginx_start.log 2>&1; then
      cat nginx_start.log
      record "TLSINTEROP|role=client|peer=nginx|tls=$version|protocol=h2|status=config_failed"
      mark_fail
      return
    fi
    "$NGINX_BIN" -p "$WORK" -c "$WORK/nginx.conf" >> nginx_start.log 2>&1 &
    local pid=$!
    if wait_port "$port"; then
      if COURIERUST_TLS_URL="https://localhost:$port/" \
         COURIERUST_TLS_ROOT="$WORK/ca.der" \
         COURIERUST_TLS_PROTO="h2" \
         COURIERUST_TLS_EXPECT_BODY="ok" \
         "$TLS_INTEROP_BIN" > tls_nginx.log 2>&1; then
        cat tls_nginx.log
        record "TLSINTEROP|role=client|peer=nginx|tls=$version|protocol=h2|status=ok"
      else
        echo "--- courierust client vs nginx log ---"
        cat tls_nginx.log 2>/dev/null || true
        record "TLSINTEROP|role=client|peer=nginx|tls=$version|protocol=h2|status=failed"
        mark_fail
      fi
    else
      echo "--- nginx did not listen; log ---"
      cat nginx_start.log nginx_error.log 2>/dev/null || true
      record "TLSINTEROP|role=client|peer=nginx|tls=$version|protocol=h2|status=no_listen"
      mark_fail
    fi
    "$NGINX_BIN" -p "$WORK" -c "$WORK/nginx.conf" -s stop >/dev/null 2>&1 || \
      kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  }
  client_vs_nginx "TLSv1.3"
  client_vs_nginx "TLSv1.2"
else
  record "TLSINTEROP|role=client|peer=nginx|protocol=h2|status=skipped(nginx_not_found)"
fi

# `key=value` field from a peer's `TLSINTEROP|` evidence line, or `unknown`
# when the peer never printed it. Rows below are built from the peer's own
# output, so a negotiated TLS version / ALPN can never be claimed unless the
# independent stack actually reported it.
peer_field() {
  local log="$1" key="$2" value
  value=$(grep -o "$key=[^|]*" "$log" 2>/dev/null | tail -1 | cut -d= -f2- || true)
  printf '%s' "${value:-unknown}"
}

# --- D. rustls + hyper client -> Courierust TLS server ---
rustls_peer_vs_server() {
  local port=$((30000 + RANDOM % 20000))
  COURIERUST_NETWORK_ROLE=server \
  COURIERUST_NETWORK_BIND="127.0.0.1:$port" \
  COURIERUST_NETWORK_TLS=1 \
  COURIERUST_NETWORK_CERT_DER="$WORK/server_cert.der" \
  COURIERUST_NETWORK_KEY_DER="$WORK/server_key.der" \
  COURIERUST_NETWORK_PAYLOAD=64 \
    "$NETWORK_BIN" > rustls_peer_server.log 2>&1 &
  local pid=$!
  if wait_port "$port"; then
    if TLS_PEER_ROLE=rustls_client \
       TLS_PEER_URL="https://localhost:$port/peer_probe" \
       TLS_PEER_ROOT="$WORK/ca.der" \
       "$TLS_PEER_BIN" > tls_rustls_peer.log 2>&1 &&
       [[ $(peer_field tls_rustls_peer.log negotiated_alpn) == http/1.1 &&
          $(peer_field tls_rustls_peer.log tls) =~ ^TLSv1\.[23]$ ]]; then
      cat tls_rustls_peer.log
      record "TLSINTEROP|role=server|peer=rustls_hyper|tls=$(peer_field tls_rustls_peer.log tls)|negotiated=$(peer_field tls_rustls_peer.log negotiated_alpn)|protocol=h1|status=ok"
    else
      echo "--- rustls peer client log ---"
      cat tls_rustls_peer.log 2>/dev/null || true
      record "TLSINTEROP|role=server|peer=rustls_hyper|tls=$(peer_field tls_rustls_peer.log tls)|protocol=h1|status=failed"
      mark_fail
    fi
  else
    echo "--- courierust TLS server did not listen; log ---"
    cat rustls_peer_server.log 2>/dev/null || true
    record "TLSINTEROP|role=server|peer=rustls_hyper|protocol=h1|status=no_listen"
    mark_fail
  fi
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}
rustls_peer_vs_server

# --- E. Courierust TLS client -> hyper + rustls server (the mirror
# direction, so the peer's server side is exercised as well) ---
courierust_vs_hyper_peer() {
  local port=$((30000 + RANDOM % 20000))
  TLS_PEER_ROLE=hyper_https_server \
  TLS_PEER_BIND="127.0.0.1:$port" \
  TLS_PEER_CERT="$WORK/server_cert.der" \
  TLS_PEER_KEY="$WORK/server_key.der" \
    "$TLS_PEER_BIN" > tls_hyper_peer.log 2>&1 &
  local pid=$!
  if wait_port "$port"; then
    if COURIERUST_TLS_URL="https://localhost:$port/" \
       COURIERUST_TLS_ROOT="$WORK/ca.der" \
       COURIERUST_TLS_PROTO="h1" \
       COURIERUST_TLS_EXPECT_BODY="ok" \
       "$TLS_INTEROP_BIN" > tls_hyper_client.log 2>&1 &&
       [[ $(peer_field tls_hyper_peer.log negotiated_alpn) == http/1.1 &&
          $(peer_field tls_hyper_peer.log tls) =~ ^TLSv1\.[23]$ ]]; then
      cat tls_hyper_client.log
      record "TLSINTEROP|role=client|peer=rustls_hyper|tls=$(peer_field tls_hyper_peer.log tls)|negotiated=$(peer_field tls_hyper_peer.log negotiated_alpn)|protocol=h1|status=ok"
    else
      echo "--- courierust client vs hyper + rustls log ---"
      cat tls_hyper_client.log 2>/dev/null || true
      record "TLSINTEROP|role=client|peer=rustls_hyper|tls=$(peer_field tls_hyper_peer.log tls)|protocol=h1|status=failed"
      mark_fail
    fi
  else
    echo "--- hyper + rustls server did not listen; log ---"
    cat tls_hyper_peer.log 2>/dev/null || true
    record "TLSINTEROP|role=client|peer=rustls_hyper|protocol=h1|status=no_listen"
    mark_fail
  fi
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}
courierust_vs_hyper_peer

record "TLSINTEROP|suite=complete|fail=$fail"
exit "$fail"

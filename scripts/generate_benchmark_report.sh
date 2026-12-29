#!/usr/bin/env bash
set -euo pipefail

if [[ $# -eq 4 ]]; then
    throughput_log=$1
    compare_log=$2
    interop_log=$3
    output=$4
    concurrency_log=''
    network_log=''
    fuzz_log=''
    h3_log=''
    tls_interop_log=''
    complexity_log=''
elif [[ $# -eq 7 ]]; then
    throughput_log=$1
    compare_log=$2
    concurrency_log=$3
    interop_log=$4
    network_log=$5
    fuzz_log=$6
    output=$7
    h3_log=''
    tls_interop_log=''
    complexity_log=''
elif [[ $# -eq 8 ]]; then
    throughput_log=$1
    compare_log=$2
    concurrency_log=$3
    interop_log=$4
    network_log=$5
    fuzz_log=$6
    h3_log=$7
    output=$8
    tls_interop_log=''
    complexity_log=''
elif [[ $# -eq 9 ]]; then
    throughput_log=$1
    compare_log=$2
    concurrency_log=$3
    interop_log=$4
    network_log=$5
    fuzz_log=$6
    h3_log=$7
    tls_interop_log=$8
    output=$9
    complexity_log=''
elif [[ $# -eq 10 ]]; then
    throughput_log=$1
    compare_log=$2
    concurrency_log=$3
    interop_log=$4
    network_log=$5
    fuzz_log=$6
    h3_log=$7
    tls_interop_log=$8
    complexity_log=$9
    output=${10}
else
    printf 'usage: %s THROUGHPUT_LOG COMPARE_LOG [CONCURRENCY_LOG] INTEROP_LOG [NETWORK_LOG] [FUZZ_LOG] [H3_LOG] [TLS_INTEROP_LOG] [COMPLEXITY_LOG] OUTPUT\n' "$0" >&2
    exit 2
fi

extract_lines() {
    local pattern=$1
    local file=$2

    if [[ -n "$file" && -s "$file" ]]; then
        grep -E "$pattern" "$file" || true
    fi
}

result_field() {
    local line=$1
    local wanted=$2
    local field
    local -a fields

    IFS='|' read -r -a fields <<< "$line"
    for field in "${fields[@]}"; do
        if [[ "$field" == "$wanted="* ]]; then
            printf '%s' "${field#*=}"
            return
        fi
    done
    printf '%s' '-'
}

write_throughput_table() {
    local lines=$1
    local line

    if [[ -z "$lines" ]]; then
        printf '| _No benchmark result captured_ | | | | | | | | | | | | | | | | | | | | |\n'
        return
    fi

    printf '| Case | Protocol | Mode | Payload | Workers | Server threads | Requests | RPS | Resp MB/s | P50 us | P75 us | P90 us | P95 us | P99 us | Min us | Mean us | Max us | Stddev us | P99.9 us | Tail | Samples |\n'
    printf '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" case)" \
            "$(result_field "$line" protocol)" \
            "$(result_field "$line" mode)" \
            "$(result_field "$line" payload)" \
            "$(result_field "$line" workers)" \
            "$(result_field "$line" server_threads)" \
            "$(result_field "$line" requests)" \
            "$(result_field "$line" rps)" \
            "$(result_field "$line" response_mbps)" \
            "$(result_field "$line" p50_us)" \
            "$(result_field "$line" p75_us)" \
            "$(result_field "$line" p90_us)" \
            "$(result_field "$line" p95_us)" \
            "$(result_field "$line" p99_us)" \
            "$(result_field "$line" min_us)" \
            "$(result_field "$line" mean_us)" \
            "$(result_field "$line" max_us)" \
            "$(result_field "$line" stddev_us)" \
            "$(result_field "$line" p999_us)" \
            "$(result_field "$line" tail_ratio)" \
            "$(result_field "$line" samples)"
    done <<< "$lines"
}

write_compare_table() {
    local lines=$1
    local line

    if [[ -z "$lines" ]]; then
        printf '| _No benchmark result captured_ | | | | | | | | | | | | | | | | | | | | | | | | | | | |\n'
        return
    fi

    printf '| Case | Layer | Protocol | Client | Server | Payload | Workers | Server threads | Pool policy | Pool value | Reps | Status | Reason | Requests | RPS | Resp MB/s | P50 us | P75 us | P90 us | P95 us | P99 us | Min us | Mean us | Max us | Stddev us | P99.9 us | Tail | Samples |\n'
    printf '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" case)" \
            "$(result_field "$line" layer)" \
            "$(result_field "$line" protocol)" \
            "$(result_field "$line" client)" \
            "$(result_field "$line" server)" \
            "$(result_field "$line" payload)" \
            "$(result_field "$line" workers)" \
            "$(result_field "$line" server_threads)" \
            "$(result_field "$line" pool_policy)" \
            "$(result_field "$line" pool_value)" \
            "$(result_field "$line" repetitions)" \
            "$(result_field "$line" status)" \
            "$(result_field "$line" reason)" \
            "$(result_field "$line" requests)" \
            "$(result_field "$line" rps)" \
            "$(result_field "$line" response_mbps)" \
            "$(result_field "$line" p50_us)" \
            "$(result_field "$line" p75_us)" \
            "$(result_field "$line" p90_us)" \
            "$(result_field "$line" p95_us)" \
            "$(result_field "$line" p99_us)" \
            "$(result_field "$line" min_us)" \
            "$(result_field "$line" mean_us)" \
            "$(result_field "$line" max_us)" \
            "$(result_field "$line" stddev_us)" \
            "$(result_field "$line" p999_us)" \
            "$(result_field "$line" tail_ratio)" \
            "$(result_field "$line" samples)"
    done <<< "$lines"
}

write_concurrency_table() {
    local lines=$1
    local line

    if [[ -z "$lines" ]]; then
        printf '| _No concurrency result captured_ | | | | | | | | | | | | |\n'
        return
    fi

    printf '| Case | Model | Platform | Status | Event enabled | Connections | Worker threads | Probe us | Probe status | Byte delay us | Completed | Wall ms |\n'
    printf '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        [[ "$line" == *'suite=complete'* ]] && continue
        local connections
        connections=$(result_field "$line" connections)
        if [[ "$connections" == "-" ]]; then
            local idle_connections
            local slow_connections
            idle_connections=$(result_field "$line" idle_connections)
            slow_connections=$(result_field "$line" slow_connections)
            if [[ "$idle_connections" != "-" ]]; then
                connections="idle=$idle_connections"
            elif [[ "$slow_connections" != "-" ]]; then
                connections="slow=$slow_connections"
            fi
        fi
        printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" case)" \
            "$(result_field "$line" model)" \
            "$(result_field "$line" platform)" \
            "$(result_field "$line" status)" \
            "$(result_field "$line" event_enabled)" \
            "$connections" \
            "$(result_field "$line" worker_threads)" \
            "$(result_field "$line" probe_us)" \
            "$(result_field "$line" probe_status)" \
            "$(result_field "$line" byte_delay_us)" \
            "$(result_field "$line" completed)" \
            "$(result_field "$line" wall_ms)"
    done <<< "$lines"
}

write_tlsverify_table() {
    local lines=$1
    local line

    if [[ -z "$lines" ]]; then
        printf '| _No TLS verification evidence captured_ | | | | | | |\n'
        return
    fi

    printf '| Protocol | Cert verified | Hostname verified | Negotiated ALPN | Session resumption | Cipher suite | Error |\n'
    printf '| --- | --- | --- | --- | --- | --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" protocol)" \
            "$(result_field "$line" cert_verified)" \
            "$(result_field "$line" hostname_verified)" \
            "$(result_field "$line" negotiated_alpn)" \
            "$(result_field "$line" session_resumption)" \
            "$(result_field "$line" cipher_suite)" \
            "$(result_field "$line" error)"
    done <<< "$lines"
}

write_network_table() {
    local lines=$1
    local line

    if [[ -z "$lines" ]]; then
        printf '| _No cross-machine result captured_ | | | | | | | | | | | | | | | | | | | | |\n'
        return
    fi

    printf '| Role | Status | Scope | Protocol | Workers | Max connections | Requests | Bytes | RPS | Resp MB/s | P50 us | P95 us | P99 us | Min us | Mean us | Max us | Stddev us | P99.9 us | Tail | Samples | Reason |\n'
    printf '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" role)" \
            "$(result_field "$line" status)" \
            "$(result_field "$line" target_scope)" \
            "$(result_field "$line" protocol)" \
            "$(result_field "$line" workers)" \
            "$(result_field "$line" max_connections)" \
            "$(result_field "$line" requests)" \
            "$(result_field "$line" bytes)" \
            "$(result_field "$line" rps)" \
            "$(result_field "$line" response_mbps)" \
            "$(result_field "$line" p50_us)" \
            "$(result_field "$line" p95_us)" \
            "$(result_field "$line" p99_us)" \
            "$(result_field "$line" min_us)" \
            "$(result_field "$line" mean_us)" \
            "$(result_field "$line" max_us)" \
            "$(result_field "$line" stddev_us)" \
            "$(result_field "$line" p999_us)" \
            "$(result_field "$line" tail_ratio)" \
            "$(result_field "$line" samples)" \
            "$(result_field "$line" reason)"
    done <<< "$lines"
}

write_fuzz_table() {
    local lines=$1
    local line

    if [[ -z "$lines" ]]; then
        printf '| _No fuzz result captured_ | | | | | |\n'
        return
    fi

    printf '| Target | Status | Runs | Duration s | Corpus | Reason |\n'
    printf '| --- | --- | --- | --- | --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" target)" \
            "$(result_field "$line" status)" \
            "$(result_field "$line" runs)" \
            "$(result_field "$line" duration_s)" \
            "$(result_field "$line" corpus)" \
            "$(result_field "$line" reason)"
    done <<< "$lines"
}

write_h3_table() {
    local lines=$1
    local line

    if [[ -z "$lines" ]]; then
        printf '| _No HTTP/3 result captured_ | | | | | | | | | | | | | | | | | |\n'
        return
    fi

    printf '| Case | Mode | Workers | Requests | Elapsed ms | Connect ms | RPS | P50 us | P75 us | P90 us | P99 us | Min us | Mean us | Max us | Stddev us | P99.9 us | Tail | Samples |\n'
    printf '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" case)" \
            "$(result_field "$line" mode)" \
            "$(result_field "$line" workers)" \
            "$(result_field "$line" requests)" \
            "$(result_field "$line" elapsed_ms)" \
            "$(result_field "$line" connect_ms)" \
            "$(result_field "$line" rps)" \
            "$(result_field "$line" p50_us)" \
            "$(result_field "$line" p75_us)" \
            "$(result_field "$line" p90_us)" \
            "$(result_field "$line" p99_us)" \
            "$(result_field "$line" min_us)" \
            "$(result_field "$line" mean_us)" \
            "$(result_field "$line" max_us)" \
            "$(result_field "$line" stddev_us)" \
            "$(result_field "$line" p999_us)" \
            "$(result_field "$line" tail_ratio)" \
            "$(result_field "$line" samples)"
    done <<< "$lines"
}

write_stats_table() {
    local lines=$1
    local line

    if [[ -z "$lines" ]]; then
        printf '%s' '| _No reactor evidence captured_'
        for ((i = 1; i < 28; i++)); do printf ' |'; done
        printf '\n'
        return
    fi

    printf '| Protocol | Case | Payload | Workers | Accepted conns | Active conns | Poll syscalls | Wakeups | Queue peak | H1 conns | H1 read | H1 write | H2 conns | H2 active | H2 streams | H2 stream peak | H2 stream/conn peak | H2 read | H2 write | H3 conns | H3 active | H3 streams | H3 active streams | H3 stream peak | H3 stream/conn peak | H3 queue peak | H3 UDP recv | H3 UDP send |\n'
    printf '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" protocol)" \
            "$(result_field "$line" case)" \
            "$(result_field "$line" payload)" \
            "$(result_field "$line" workers)" \
            "$(result_field "$line" connections_accepted)" \
            "$(result_field "$line" connections_active)" \
            "$(result_field "$line" event_poll_syscalls)" \
            "$(result_field "$line" event_wakeups)" \
            "$(result_field "$line" event_queue_depth_peak)" \
            "$(result_field "$line" h1_connections)" \
            "$(result_field "$line" h1_read_syscalls)" \
            "$(result_field "$line" h1_write_syscalls)" \
            "$(result_field "$line" h2_connections)" \
            "$(result_field "$line" h2_connections_active)" \
            "$(result_field "$line" h2_streams_total)" \
            "$(result_field "$line" h2_streams_active_peak)" \
            "$(result_field "$line" h2_streams_per_connection_peak)" \
            "$(result_field "$line" h2_read_syscalls)" \
            "$(result_field "$line" h2_write_syscalls)" \
            "$(result_field "$line" h3_connections)" \
            "$(result_field "$line" h3_connections_active)" \
            "$(result_field "$line" h3_streams_total)" \
            "$(result_field "$line" h3_streams_active)" \
            "$(result_field "$line" h3_streams_active_peak)" \
            "$(result_field "$line" h3_streams_per_connection_peak)" \
            "$(result_field "$line" h3_queue_depth_peak)" \
            "$(result_field "$line" h3_udp_recv_syscalls)" \
            "$(result_field "$line" h3_udp_send_syscalls)"
    done <<< "$lines"
}

write_interop_table() {
    local lines=$1
    local line
    local case_name
    local status

    if [[ -z "$lines" ]]; then
        printf '| _No interop result captured_ | |\n'
        return
    fi

    printf '| Case | Result |\n'
    printf '| --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        case_name=$(result_field "$line" case)
        status=${line##*|}
        if [[ "$case_name" == "-" ]]; then
            case_name=suite
        fi
        printf '| %s | %s |\n' "$case_name" "${status//|/\\|}"
    done <<< "$lines"
}

write_tlsinterop_table() {
    local lines=$1
    local line
    local role peer tls proto status detail

    if [[ -z "$lines" ]]; then
        printf 'No TLS interop evidence captured.\n'
        return
    fi

    printf '| Courierust role | Peer | TLS | Protocol | Cipher constraint | Status | Detail |\n'
    printf '| --- | --- | --- | --- | --- | --- | --- |\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        # Only run rows carry a status; binary/suite markers are skipped.
        [[ "$line" != *'status='* ]] && continue
        role=$(result_field "$line" role)
        peer=$(result_field "$line" peer)
        tls=$(result_field "$line" tls)
        proto=$(result_field "$line" protocol)
        status=$(result_field "$line" status)
        detail=$(result_field "$line" http)
        if [[ "$detail" != "-" ]]; then
            detail="http=$detail"
        else
            detail=$(result_field "$line" negotiated)
            if [[ "$detail" != "-" ]]; then
                detail="negotiated=$detail"
            else
                detail=$(result_field "$line" saw)
                if [[ "$detail" != "-" ]]; then
                    detail=${detail//|/\\|}
                else
                    detail="-"
                fi
            fi
        fi
        printf '| %s | %s | %s | %s | %s | %s | %s |\n' "$role" "$peer" "$tls" "$proto" "$(result_field "$line" cipher)" "$status" "$detail"
    done <<< "$lines"
}

write_raw_block() {
    local file=$1
    local pattern=$2

    if [[ -n "$file" && -s "$file" ]]; then
        grep -E "$pattern" "$file" || true
    else
        printf 'No output was captured for this benchmark.\n'
    fi
}

write_complexity_fit_table() {
    local lines=$1

    if [[ -z "$lines" ]]; then
        printf '| _No complexity fit captured_ | | | | | | | |\n'
        return
    fi

    printf '| family | implementation | operation | metric | fitted class | median k | max k | slope b | fixed a | R² | points |\n'
    printf '|---|---|---|---|---|---:|---:|---:|---:|---:|---:|\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" family)" \
            "$(result_field "$line" impl)" \
            "$(result_field "$line" op)" \
            "$(result_field "$line" metric)" \
            "$(result_field "$line" class)" \
            "$(result_field "$line" median_k)" \
            "$(result_field "$line" max_k)" \
            "$(result_field "$line" slope_b)" \
            "$(result_field "$line" fixed_a)" \
            "$(result_field "$line" r2)" \
            "$(result_field "$line" points)"
    done <<< "$lines"
}

write_complexity_ratio_table() {
    local lines=$1

    if [[ -z "$lines" ]]; then
        printf '| _No paired comparison captured_ | | | | | | |\n'
        return
    fi

    printf '| family | operation | metric | n | courierust | reference | ratio (ours/reference) |\n'
    printf '|---|---|---|---:|---:|---:|---:|\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" family)" \
            "$(result_field "$line" op)" \
            "$(result_field "$line" metric)" \
            "$(result_field "$line" n)" \
            "$(result_field "$line" a)" \
            "$(result_field "$line" b)" \
            "$(result_field "$line" ratio)"
    done <<< "$lines"
}

write_complexity_memory_table() {
    local lines=$1

    if [[ -z "$lines" ]]; then
        printf '| _No per-connection memory captured_ | | | |\n'
        return
    fi

    printf '| implementation | connections | live KiB/conn | RSS KiB/conn |\n'
    printf '|---|---:|---:|---:|\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s |\n' \
            "$(result_field "$line" impl)" \
            "$(result_field "$line" connections)" \
            "$(result_field "$line" live_kib_per_conn)" \
            "$(result_field "$line" rss_kib_per_conn)"
    done <<< "$lines"
}

write_complexity_scale_table() {
    local lines=$1
    local selected

    # Only the headline operations of the time dimension: the complete
    # point set (every size, every metric) stays in complexity.log, which
    # the workflow uploads next to this report.
    selected=$(printf '%s\n' "$lines" | grep -E '^SCALE\|family=(codec|http)\|.*\|metric=time_ns\|' | grep -E 'op=encode_unmasked|op=encode_masked|op=get_roundtrip' || true)

    if [[ -z "$selected" ]]; then
        printf '| _No scale points captured_ | | | |\n'
        return
    fi

    printf '| family | implementation | operation | n (bytes) | ns/op |\n'
    printf '|---|---|---|---:|---:|\n'
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '| %s | %s | %s | %s | %s |\n' \
            "$(result_field "$line" family)" \
            "$(result_field "$line" impl)" \
            "$(result_field "$line" op)" \
            "$(result_field "$line" n)" \
            "$(result_field "$line" value)"
    done <<< "$selected"
}

write_protocol_comparison() {
    local file=$1
    if [[ ! -s "$file" ]]; then
        printf 'No validated comparison rows captured. This is not a passing result.\n'
        return
    fi
    awk -F '\\|' '
        /^COMPARISON\|/ {
            if (!rows++) {
                print "| Protocol | Case | Client | Server | Mode | Bytes/message | Workers | Repeat | Warmup | Completed | RPS | P50 us | P95 us | P99 us | Samples | Tail evidence | Status |"
                print "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
            }
            delete fields
            for (i = 2; i <= NF; i++) {
                separator = index($i, "=")
                if (separator) fields[substr($i, 1, separator - 1)] = substr($i, separator + 1)
            }
            tail = fields["samples"] + 0 >= 1000 ? "sampled" : "exploratory"
            printf "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", fields["protocol"], fields["case"], fields["client"], fields["server"], fields["mode"], fields["bytes"], fields["workers"], fields["repetition"], fields["warmup"], fields["requests"], fields["rps"], fields["p50_us"], fields["p95_us"], fields["p99_us"], fields["samples"], tail, fields["status"]
        }
        END { if (!rows) print "No validated comparison rows captured. This is not a passing result." }
    ' "$file"
}

write_unary_phases() {
    local file=$1
    if [[ ! -s "$file" ]]; then
        printf 'No unary phase samples were captured.\n'
        return
    fi
    awk -F '\\|' '
        /^GRPC_UNARY_PHASE\|/ {
            if (!rows++) {
                print "| Client | Server | Payload (B) | Repeat | Phase | Calls | Warmup | P50 (µs) | P99 (µs) | Mean (µs) | Status |"
                print "| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |"
            }
            delete fields
            for (i = 2; i <= NF; i++) {
                split($i, kv, "=")
                fields[kv[1]] = kv[2]
            }
            printf "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", fields["client"], fields["server"], fields["bytes"], fields["repetition"], fields["phase"], fields["requests"], fields["warmup"], fields["p50_us"], fields["p99_us"], fields["mean_us"], fields["status"]
        }
        END { if (!rows) print "No unary phase samples were captured." }
    ' "$file"
}

write_unary_trace() {
    local file=$1
    if [[ ! -s "$file" || ${BENCHMARK_GRPC_UNARY_TIMINGS_EXIT:-0} != 0 || ${BENCHMARK_GRPC_UNARY_TRACE_EXIT:-0} != 0 ]]; then
        printf 'The unary trace is missing or a check failed. See the raw logs.\n'
        return
    fi
    awk -F '\\|' '
        function observe(size, name, value, key) {
            key = size SUBSEP name
            if (!(key in low) || value < low[key]) low[key] = value
            if (!(key in high) || value > high[key]) high[key] = value
        }
        function span(size, name, key) {
            key = size SUBSEP name
            return low[key] == high[key] ? low[key] : low[key] "–" high[key]
        }
        /^GRPC_UNARY_TIMING\|/ {
            delete fields
            for (i = 2; i <= NF; i++) {
                split($i, kv, "=")
                fields[kv[1]] = kv[2] + 0
            }
            size = fields["bytes"]
            if (!calls[size]++) order[++sizes] = size
            for (name in fields) observe(size, name, fields[name])
            if (fields["updates_between_writes"]) updates[size]++
        }
        END {
            if (!sizes) { print "No unary trace rows were captured."; exit }
            print "| Payload (B) | Framed (B) | Calls | Request DATA | Response DATA | Write batches | Calls with updates between writes | Allocations | Requested (B) |"
            print "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
            for (i = 1; i <= sizes; i++) {
                s = order[i]
                printf "| %d | %s | %d | %s | %s | %s | %d | %s | %s |\n", s, span(s,"framed"), calls[s], span(s,"request_frames"), span(s,"response_frames"), span(s,"write_batches"), updates[s]+0, span(s,"body_alloc_calls"), span(s,"body_requested_bytes")
            }
        }
    ' "$file"
}

grpc_log=${BENCHMARK_GRPC_LOG:-grpc.log}
grpc_unary_log=${BENCHMARK_GRPC_UNARY_LOG:-grpc-unary.log}
grpc_unary_phases_log=${BENCHMARK_GRPC_UNARY_PHASES_LOG:-grpc-unary-phases.log}
grpc_unary_timings_log=${BENCHMARK_GRPC_UNARY_TIMINGS_LOG:-grpc-unary-timings.log}
tls_compare_log=${BENCHMARK_TLS_COMPARE_LOG:-tls.log}
ws_log=${BENCHMARK_WS_LOG:-ws.log}
environment_log=${BENCHMARK_ENVIRONMENT_LOG:-benchmark-environment.log}
sha=${GITHUB_SHA:-local}
run_id=${GITHUB_RUN_ID:-local}
ref=${GITHUB_REF_NAME:-local}
runner=${RUNNER_OS:-$(uname -s)}
throughput_status=${BENCHMARK_THROUGHPUT_EXIT:-not-recorded}
compare_status=${BENCHMARK_COMPARE_EXIT:-not-recorded}
concurrency_status=${BENCHMARK_CONCURRENCY_EXIT:-not-recorded}
interop_status=${BENCHMARK_INTEROP_EXIT:-not-recorded}
network_status=${BENCHMARK_NETWORK_EXIT:-not-recorded}
fuzz_status=${BENCHMARK_FUZZ_EXIT:-not-recorded}
h3_status=${BENCHMARK_H3_EXIT:-not-recorded}
complexity_status=${BENCHMARK_COMPLEXITY_EXIT:-not-recorded}

throughput_results=$(extract_lines '^RESULT\|suite=throughput' "$throughput_log")
tlsverify_results=$(
    extract_lines '^TLSVERIFY\|' "$throughput_log"
    extract_lines '^TLSVERIFY\|' "$interop_log"
)
compare_results=$(extract_lines '^RESULT\|suite=compare' "$compare_log")
concurrency_results=$(extract_lines '^CONCURRENCY\|' "$concurrency_log")
interop_results=$(
    extract_lines '^INTEROP\|' "$interop_log"
    extract_lines '^INTEROP\|' "$grpc_log"
)
network_results=$(extract_lines '^NETWORK\|' "$network_log")
fuzz_results=$(extract_lines '^FUZZ\|' "$fuzz_log")
h3_results=$(extract_lines '^RESULT\|suite=h3' "$h3_log")
stats_results=$(extract_lines '^STATS\|' "$throughput_log")
tlsinterop_results=$(extract_lines '^TLSINTEROP\|' "$tls_interop_log")
complexity_fits=$(extract_lines '^COMPLEXITY\|' "$complexity_log")
complexity_scales=$(extract_lines '^SCALE\|' "$complexity_log")
complexity_ratios=$(extract_lines '^RATIO\|' "$complexity_log")
complexity_memory=$(extract_lines '^MEMORY\|' "$complexity_log")

{
    printf '# Protocol Benchmark Evidence\n\n'
    printf 'Generated from the supplied benchmark logs; see suite status and environment provenance.\n\n'
    printf '%s\n\n' '## Run'
    printf -- '- Commit: %s\n' "$sha"
    printf -- '- Ref: %s\n' "$ref"
    printf -- '- Runner: %s\n' "$runner"
    printf -- '- Throughput exit code: %s\n' "$throughput_status"
    printf -- '- Comparison exit code: %s\n' "$compare_status"
    printf -- '- Concurrency exit code: %s\n' "$concurrency_status"
    printf -- '- Interop exit code: %s\n' "$interop_status"
    printf -- '- HTTP/3 exit code: %s\n' "$h3_status"
    printf -- '- Complexity exit code: %s\n' "$complexity_status"
    printf -- '- Cross-machine exit code: %s\n' "$network_status"
    printf -- '- Fuzz exit code: %s\n' "$fuzz_status"
    printf -- '- gRPC comparison exit code: %s\n' "${BENCHMARK_GRPC_EXIT:-not-recorded}"
    printf -- '- TLS comparison exit code: %s\n' "${BENCHMARK_TLS_COMPARE_EXIT:-not-recorded}"
    printf -- '- WebSocket comparison exit code: %s\n' "${BENCHMARK_WS_EXIT:-not-recorded}"
    printf -- '- TLS record diagnostics (`tls-records.log`) exit status `%s`.\n' "${BENCHMARK_TLS_RECORDS_EXIT:-not-recorded}"
    printf -- '- HTTP/1.1 request trace (`h1-trace.log`) exit status `%s`.\n' "${BENCHMARK_H1_TRACE_EXIT:-not-recorded}"
    printf -- '- HTTP/2 capacity sweep (`h2-capacity.log`) exit status `%s`.\n' "${BENCHMARK_H2_CAPACITY_EXIT:-not-recorded}"
    printf -- '- gRPC trace (`grpc-trace.log`) exit status `%s`.\n' "${BENCHMARK_GRPC_TRACE_EXIT:-not-recorded}"
    printf -- '- gRPC message timings (`grpc-timings.log`) exit status `%s`.\n' "${BENCHMARK_GRPC_TIMINGS_EXIT:-not-recorded}"
    printf -- '- gRPC unary boundary scan (`grpc-unary.log`) exit status `%s`.\n' "${BENCHMARK_GRPC_UNARY_EXIT:-not-recorded}"
    printf -- '- gRPC unary handler timestamps (`grpc-unary-phases.log`) exit status `%s`.\n' "${BENCHMARK_GRPC_UNARY_PHASES_EXIT:-not-recorded}"
    printf -- '- gRPC unary trace (`grpc-unary-trace.log`) exit status `%s`.\n' "${BENCHMARK_GRPC_UNARY_TRACE_EXIT:-not-recorded}"
    printf -- '- gRPC unary frame and timing checks (`grpc-unary-timings.log`) exit status `%s`.\n' "${BENCHMARK_GRPC_UNARY_TIMINGS_EXIT:-not-recorded}"
    printf -- '- HTTP/3 loopback smoke test (`h3-network.log`) exit status `%s`.\n' "${BENCHMARK_H3_NETWORK_SMOKE_EXIT:-not-recorded}"
    if [[ -n "${GITHUB_SERVER_URL:-}" && -n "${GITHUB_REPOSITORY:-}" && -n "${GITHUB_RUN_ID:-}" ]]; then
        printf -- '- Workflow run: [%s](%s/%s/actions/runs/%s)\n' "$run_id" "$GITHUB_SERVER_URL" "$GITHUB_REPOSITORY" "$GITHUB_RUN_ID"
    else
        printf -- '- Workflow run: %s\n' "$run_id"
    fi

    printf '\n%s\n\n' '## Evidence Rules'
    printf '%s\n' '- gRPC, TLS and WebSocket tables retain every repetition. Compare rows only with the same protocol, workload, security settings and one unchanged peer. No aggregate winner is computed.'
    printf '%s\n' '- Latencies use the nearest-rank estimator. Fewer than 1000 samples makes P99 exploratory; even a larger sample is not an SLA or a confidence interval. Closed-loop traffic does not measure overload or correct coordinated omission.'
    printf '%s\n' '- gRPC uses the same generated protobuf codec on both sides, four messages per streaming RPC, one connection, identity compression and verified final status. This finite-stream workload does not prove interactive full-duplex behavior or bounded memory under backpressure.'
    printf '%s\n' '- TLS comparison rows pin AES-128-GCM, certificate verification, ALPN and key exchange (P-256 for TLS 1.2, X25519 for TLS 1.3). Full-handshake rows include TCP connection setup and disable resumption; record rows use a pre-established connection.'
    printf '%s\n' '- WebSocket comparison rows use one persistent connection, binary echo, TCP_NODELAY, no compression and full payload checks. Async-client rows include the synchronous caller runtime-entry cost. Codec and raw-TCP diagnostic rows are not WebSocket end-to-end baselines.'
    printf '%s\n' '- Rows marked `invalid`, `diagnostic` or `not_available` are retained for auditability and excluded from speed ratios.'
    printf '%s\n' '- The `*_h2c_large_body_to_hyper` rows diagnose a 1 MiB POST against the same hyper h2 server. Flow-control window updates affect both clients. Consult the current timings; no fixed latency is assumed. These diagnostic rows are excluded from speed ratios.'
    printf '%s\n' '- The current `quinn_h3_client_to_courierust` row determines interop status: `valid` means handshake and full response validation succeeded; `not_available` preserves the actual failure reason. No historical failure is assumed to persist.'
    printf '%s\n' '- Loopback is not cross-machine evidence. The cross-machine table is evidence only when `target_scope=remote` and `status=ok`.'
    printf '%s\n' '- TLS rows measure the built-in TLS 1.2/1.3 path; certificate, hostname, and ALPN checks must pass for the case to be valid. `negotiated_alpn` is reported; `session_resumption=n/a` because each TLSVERIFY row is a single handshake that does not measure resumption (the stack does implement TLS 1.3 session tickets).'
    printf '%s\n' '- Fuzz status is evidence only for the recorded target, run count, and duration; an unconfigured target is not a pass.'
    printf '%s\n' '- `STATS` belongs to the attached client/server instance and includes its lifetime before the snapshot, including warmup. H1/H2 read/write fields count transport API calls, not necessarily OS syscalls when TLS is present. Event poll/wake counters cover the server event loop, not the dedicated H2 driver threads; H3 UDP counters cover their own transport. Relaxed counter snapshots are not atomic across fields.'
    printf '%s\n' '- Complexity classes are empirical fits over the measured sizes, not proofs of asymptotic complexity. The paired ratio is only meaningful within one run; missing complexity logs mean this run has no complexity evidence.'

    printf '\n%s\n\n' '## Reading the numbers (correct interpretation)'
    printf '%s\n' '- Change one implementation at a time: compare clients against the same server, or servers with the same client. Keep protocol, payload, concurrency and security policy fixed. Do not compute ratios across protocols.'
    printf '%s\n' '- Pool limits have different meanings: reqwest pool_max_idle_per_host caps idle connections; Courierust max_connections_per_host caps active connections. Equal numeric limits do not make concurrent connection policies equivalent. Runtime and pool costs are included; this report does not attribute them without profiling.'
    printf '%s\n' '- Large H3 tail ratios warrant repeat measurements and profiling. Reactor scheduling, packet queues, congestion control and runner load are possible causes; a single run cannot identify the cause or establish a general H3-versus-H2 ranking.'
    printf '%s\n' '- For HTTP/1.1 server latency, pair `layer=server` rows with reqwest fixed. For client latency, pair `layer=client` rows with Hyper fixed. Check idle heap, slow senders and header timeouts separately.'
    printf '%s\n' '- H3 connection reuse plus cross-implementation interop (quinn+h3 → Courierust server) is stronger evidence than Courierust-to-Courierust.'

    printf '\n%s\n\n' '## Throughput'
    write_throughput_table "$throughput_results"
    printf '\n%s\n\n' '## TLS Verification Evidence'
    write_tlsverify_table "$tlsverify_results"
    printf '\n%s\n\n' '## Cross-Library Comparison'
    write_compare_table "$compare_results"
    printf '\n%s\n\n' '## gRPC: Courierust / tonic'
    write_protocol_comparison "$grpc_log"
    if [[ -n ${BENCHMARK_GRPC_UNARY_EXIT:-} || -s "$grpc_unary_log" ]]; then
        printf '\n%s\n\n' '### Unary payload boundaries against tonic'
        printf '%s\n\n' 'These timings exclude tracing. A 65,536-byte payload occupies 65,545 DATA bytes after framing. The separate `grpc-unary-timings.log` artifact counts completed write batches, inbound window updates and caller allocations during message assembly.'
        if [[ ${BENCHMARK_GRPC_UNARY_EXIT:-0} == 0 ]]; then
            write_protocol_comparison "$grpc_unary_log"
        else
            printf 'The unary scan failed. See the raw logs for partial results.\n'
        fi
    fi
    if [[ -n ${BENCHMARK_GRPC_UNARY_PHASES_EXIT:-} || -s "$grpc_unary_phases_log" ]]; then
        printf '\n%s\n\n' '### Unary calls split at the tonic handler'
        printf '%s\n\n' 'This separate run timestamps each call after tonic decodes the request. `to_handler` includes client preparation and request delivery. `from_handler` includes the reply, client decoding and validation. Both phases include scheduling. Read the measured `total` percentile directly because phase percentiles cannot be added.'
        if [[ ${BENCHMARK_GRPC_UNARY_PHASES_EXIT:-0} == 0 ]]; then
            write_unary_phases "$grpc_unary_phases_log"
        else
            printf 'The handler timing run failed. See the raw logs for partial results.\n'
        fi
    fi
    if [[ -n ${BENCHMARK_GRPC_UNARY_TIMINGS_EXIT:-} || -s "$grpc_unary_timings_log" ]]; then
        printf '\n%s\n\n' '### Courierust unary frames and response assembly'
        printf '%s\n\n' 'Ranges show the minimum and maximum per call in a separate trace. Allocation counts cover the caller thread while assembling the first response message. They exclude protobuf decoding and the HTTP/2 driver. A window update between completed writes alone does not establish a stall.'
        write_unary_trace "$grpc_unary_timings_log"
    fi
    printf '\n%s\n\n' '## TLS: Courierust / rustls (aws-lc-rs)'
    write_protocol_comparison "$tls_compare_log"
    printf '\n%s\n\n' '## WebSocket: Courierust / tungstenite / tokio-tungstenite'
    write_protocol_comparison "$ws_log"
    printf '\n%s\n\n' '## Build and machine provenance'
    printf '%s\n' '~~~text'
    if [[ -f "$environment_log" ]]; then cat "$environment_log"; else printf 'Not captured.\n'; fi
    printf '%s\n' '~~~'
    printf '\n%s\n\n' '## Concurrency and Slow Connections'
    printf '%s\n' '- These rows measure production usability and resource isolation: an event-driven scheduler must keep idle/partial/slow (Slowloris-style) connections off the worker pool while a fast probe still completes. The `pool` row is the diagnostic counter-model.'
    # Blank line between the list and the table: a GFM table directly
    # after a list item (no blank line) is parsed as lazy continuation of
    # the list paragraph and rendered as folded text instead of a table.
    printf '\n'
    write_concurrency_table "$concurrency_results"
    printf '\n%s\n\n' '## HTTP/3 (QUIC)'
    printf '%s\n' '- `h3_connect` is a cold request: QUIC handshake + TLS 1.3 + server Retry address validation on a fresh connection.'
    printf '%s\n' '- `h3_sequential` and `h3_parallel` reuse the pooled per-authority QUIC connection (`mode=reuse`), so they measure the warm per-request cost of connection reuse.'
    # Blank line between the list and the table (see above).
    printf '\n'
    write_h3_table "$h3_results"
    printf '\n%s\n\n' '## Complexity (time and space)'
    printf '%s\n' '- Complexity diagnostics retain their existing minimum-of-three estimator at several input sizes. This lower-envelope measurement is not a typical-latency or tail estimate; scheduling and frequency changes can affect the fitted curve.'
    printf '%s\n' '- `class` is named by `median k`, the median of the adjacent-pair exponents, so the label describes the *typical* growth factor per 16× inside the measured range; `max k` is the worst pair, so one noisy pair cannot pass as a trend. `slope b` is the per-unit cost and `fixed a` the per-operation cost that does not scale with the input; R² is the fit quality (1.0 = exact).'
    printf '%s\n' '- A range whose fixed term dwarfs its per-unit term is labelled `fixed-cost dominated` instead of quoting a sublinear-looking exponent that is really the constant; for those families read `slope b` (for example nanoseconds per extra header).'
    printf '%s\n' '- Space is attributed per operation by a counting allocator compiled into the bench binary (allocation bytes and allocation calls), and per connection by a live-bytes/RSS delta between 1 and 65 idle keep-alive connections — the fixed process/runtime cost cancels out of a delta.'
    printf '%s\n' '- `ratio` is Courierust divided by the reference at the same size: below 1 means Courierust is cheaper. Rows are comparable only within one run.'
    printf '\n'
    write_complexity_fit_table "$complexity_fits"
    printf '\n%s\n\n' '### Constant factors (paired at the same size)'
    write_complexity_ratio_table "$complexity_ratios"
    printf '\n%s\n\n' '### Space: cost of one idle connection'
    write_complexity_memory_table "$complexity_memory"
    printf '\n%s\n\n' '### Time: selected scaling points'
    write_complexity_scale_table "$complexity_scales"
    printf '\n%s\n\n' '## Reactor / Connection / Stream Evidence'
    write_stats_table "$stats_results"
    printf '\n%s\n\n' '## Cross-Machine'
    write_network_table "$network_results"
    printf '\n%s\n\n' '## Fuzz'
    write_fuzz_table "$fuzz_results"
    printf '\n%s\n\n' '## Interop Validation'
    write_interop_table "$interop_results"
    printf '\n%s\n\n' '## TLS Interop Matrix'
    write_tlsinterop_table "$tlsinterop_results"

    printf '\n%s\n\n' '## Captured Benchmark Output'
    for comparison_log in "$grpc_log" "$tls_compare_log" "$ws_log"; do
        printf '\n### %s\n~~~text\n' "$(basename "$comparison_log")"
        write_raw_block "$comparison_log" '^(META\||COMPARISON\||INTEROP\|)'
        printf '%s\n' '~~~'
    done
    printf '%s\n' '### Throughput'
    printf '%s\n' '~~~text'
    write_raw_block "$throughput_log" '^(courierust throughput suite|META\|suite=throughput|RESULT\|suite=throughput|STATS\||TLSVERIFY\||total:)'
    printf '%s\n\n' '~~~'
    printf '%s\n' '### Cross-Library Comparison'
    printf '%s\n' '~~~text'
    write_raw_block "$compare_log" '^(courierust comparison suite|META\|suite=compare|RESULT\|suite=compare|total:)'
    printf '%s\n\n' '~~~'
    printf '%s\n' '### Concurrency'
    printf '%s\n' '~~~text'
    write_raw_block "$concurrency_log" '^(CONCURRENCY\|)'
    printf '%s\n\n' '~~~'
    printf '%s\n' '### HTTP/3 (QUIC)'
    printf '%s\n' '~~~text'
    write_raw_block "$h3_log" '^(RESULT\|suite=h3)'
    printf '%s\n\n' '~~~'
    printf '%s\n' '### Reactor / Connection / Stream Evidence'
    printf '%s\n' '~~~text'
    write_raw_block "$throughput_log" '^(STATS\|)'
    printf '%s\n\n' '~~~'
    printf '%s\n' '### Cross-Machine'
    printf '%s\n' '~~~text'
    write_raw_block "$network_log" '^(NETWORK\|)'
    printf '%s\n\n' '~~~'
    printf '%s\n' '### Fuzz'
    printf '%s\n' '~~~text'
    write_raw_block "$fuzz_log" '^(FUZZ\|)'
    printf '%s\n\n' '~~~'
    printf '%s\n' '### Interop Validation'
    printf '%s\n' '~~~text'
    write_raw_block "$interop_log" '^(courierust vs mainstream|INTEROP\|)'
    printf '%s\n' '~~~'
    printf '%s\n' '### TLS Interop'
    printf '%s\n' '~~~text'
    write_raw_block "$tls_interop_log" '^(TLSINTEROP\|)'
    printf '%s\n' '~~~'
} > "$output"

printf 'Wrote %s\n' "$output"

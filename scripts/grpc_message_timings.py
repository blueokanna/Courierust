#!/usr/bin/env python3
"""Join a single client's gRPC messages to completed HTTP/2 DATA writes."""

import argparse
from bisect import bisect_left
from collections import Counter
from pathlib import Path


def events(path, tags):
    # PowerShell can redirect native output to UTF-16. Stream long scans
    # without retaining a second, decoded copy of the entire log.
    with path.open("rb") as source:
        encoding = "utf-16" if source.read(2) in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    with path.open(encoding=encoding, errors="replace") as source:
        for line in source:
            tag, _, fields = line.rstrip("\n").partition("|")
            if tag in tags:
                row = {}
                for field in fields.split("|"):
                    key, value = field.split("=", 1)
                    if key in row:
                        raise ValueError(f"duplicate {key} in {tag}")
                    row[key] = value
                yield tag, row


def parse_trace(path):
    call = None
    completed = 0
    for tag, row in events(path, {"GRPC_CALL", "GRPC_MESSAGE", "H2DATA"}):
        if tag == "GRPC_CALL" and row["event"] == "start":
            if call is not None:
                raise ValueError("overlapping calls in a sequential trace")
            call = (row, [], [], [])
        elif call is not None:
            begin, enqueue, reads, frames = call
            if tag == "GRPC_CALL":
                if row["event"] != "final_status" or row["status"] != "ok":
                    raise ValueError("the call did not finish successfully")
                report(begin, row, enqueue, reads, frames)
                call = None
                completed += 1
            elif tag == "GRPC_MESSAGE" and row["event"] == "enqueue":
                enqueue.append(row)
            elif tag == "GRPC_MESSAGE" and row["event"] == "peer_read":
                reads.append(row)
            elif tag == "H2DATA" and row["side"] == "client":
                frames.append(row)
    if call is not None or completed == 0:
        raise ValueError("missing completed gRPC trace")


def report(begin, end, enqueue, reads, frames):
    if (begin["case"], begin["round"]) != (end["case"], end["round"]):
        raise ValueError("final status belongs to a different call")
    key = f"case={begin['case']}|round={begin['round']}"
    expected = list(range(int(begin["messages"])))
    for events in (enqueue, reads):
        if [int(row["sequence"]) for row in events] != expected:
            raise ValueError(f"missing or out-of-order message in {key}")
    if len({(frame["connection"], frame["stream"]) for frame in frames}) != 1:
        raise ValueError(f"expected one HTTP/2 request stream in {key}")
    if [frame["end_stream"] for frame in frames].count("true") != 1 or frames[-1]["end_stream"] != "true":
        raise ValueError(f"missing request END_STREAM in {key}")

    offsets = []
    total = 0
    for frame in frames:
        total += int(frame["wire_payload_bytes"])
        offsets.append(total)
    if total != sum(int(row["bytes"]) for row in enqueue):
        raise ValueError(f"DATA byte counts differ from the enqueued gRPC messages in {key}")

    offset = 0
    for sent, received in zip(enqueue, reads):
        offset += int(sent["bytes"])
        frame = frames[bisect_left(offsets, offset)]
        print(f"GRPC_TIMING|{key}|stream={frame['stream']}|sequence={sent['sequence']}|"
              f"enqueue_ns={sent['ns']}|transport_accepted_ns={frame['transport_accepted_ns']}|"
              f"peer_read_ns={received['ns']}|request_end_ns={frames[-1]['transport_accepted_ns']}|"
              f"final_status_ns={end['ns']}|data_frames={len(frames)}")


def unary_trace(path, rounds):
    """Join one sequential tonic echo at a time, excluding each size's warmup."""
    pending = []
    sizes = set()
    completed = Counter()
    connection = None
    previous_stream = previous_end = 0
    for tag, row in events(path, {"META", "H2DATA", "H2RECV", "GRPC_MESSAGE", "GRPC_UNARY"}):
        if tag == "META":
            if row.get("cases") == "Unary" and row.get("servers") == "tonic":
                if sizes:
                    raise ValueError("multiple unary scans in one trace")
                sizes = set(row["bytes"].split(","))
            continue
        if tag != "GRPC_UNARY":
            stamp = "transport_accepted_ns" if tag == "H2DATA" else "ns"
            pending.append((tag, row, int(row[stamp])))
            continue
        size = row["bytes"]
        completed[size] += 1
        key = f"bytes={size}|round={row['round']}"
        if size not in sizes or int(row["round"]) != completed[size]:
            raise ValueError(f"unexpected case or round in {key}")
        times = [int(row[f"{phase}_ns"]) for phase in ("start", "encoded", "head", "received", "status", "decoded")]
        if times != sorted(times) or times[0] < previous_end:
            raise ValueError(f"non-monotonic caller timestamps in {key}")
        previous_end = times[-1]
        if any(int(row[k]) < 0 for k in ("body_alloc_calls", "body_requested_bytes")):
            raise ValueError(f"invalid allocation counter in {key}")
        active = [(t, r) for t, r, ns in pending if times[0] <= ns <= times[-1]]
        pending.clear()
        sent = [r for t, r in active if t == "H2DATA" and r["side"] == "client"]
        inbound = [r for t, r in active if t == "H2RECV" and r["side"] == "client"]
        received = [r for r in inbound if r["kind"] != "credit"]
        peer = [r for t, r in active if t == "GRPC_MESSAGE" and r["event"] == "unary_received"]
        if len(peer) != 1 or peer[0]["bytes"] != size or peer[0]["sequence"] != "0":
            raise ValueError(f"missing tonic echo in {key}")
        if not sent or len({(r["connection"], r["stream"]) for r in sent + received}) != 1:
            raise ValueError(f"expected one HTTP/2 stream in {key}")
        if connection is None:
            connection = sent[0]["connection"]
        stream = int(sent[0]["stream"])
        if sent[0]["connection"] != connection or stream <= previous_stream or stream % 2 == 0:
            raise ValueError(f"expected a new client stream on the same connection in {key}")
        previous_stream = stream
        if [r["end_stream"] for r in sent] != ["false"] * (len(sent) - 1) + ["true"]:
            raise ValueError(f"missing or early request END_STREAM in {key}")
        data = [r for r in received if r["kind"] == "data"]
        if [r["kind"] for r in received] != ["headers", *(["data"] * len(data)), "headers"]:
            raise ValueError(f"missing response head or trailers in {key}")
        framed = int(row["framed"])
        # The echo contains a single nonempty bytes field and sequence zero.
        if framed != int(size) + 6 + (int(size).bit_length() + 6) // 7:
            raise ValueError(f"unexpected protobuf or gRPC message length in {key}")
        outbound_sizes = [int(r["wire_payload_bytes"]) for r in sent]
        inbound_sizes = [int(r["bytes"]) for r in data]
        if (any(n < 0 for n in outbound_sizes + inbound_sizes)
                or sum(outbound_sizes) != framed or sum(inbound_sizes) != framed):
            raise ValueError(f"request and response DATA must match the framed message in {key}")
        accepted = [int(r["transport_accepted_ns"]) for r in sent]
        credit = [r for r in inbound if r["kind"] == "credit" and r["connection"] == sent[0]["connection"]
                  and r["stream"] in ("0", sent[0]["stream"])]
        during = sum(accepted[0] <= int(r["ns"]) < accepted[-1] for r in credit)
        start, encoded, head, message, status, decoded = times
        # Both endpoints share the process-local monotonic clock.
        # A peer can run before the writer is scheduled to timestamp its
        # return. Only order events whose causal relationship is known.
        arrival = [int(r["ns"]) for r in received]
        if (accepted != sorted(accepted) or accepted[0] < encoded
                or arrival != sorted(arrival) or not encoded <= int(peer[0]["ns"]) <= arrival[0] <= head
                or arrival[-2] > message or arrival[-1] > status):
            raise ValueError(f"invalid transport timestamps in {key}")
        print(f"GRPC_UNARY_TIMING|{key}|stream={sent[0]['stream']}|framed={framed}|"
              f"request_frames={len(sent)}|response_frames={len(data)}|write_batches={len(set(accepted))}|"
              f"window_updates={len(credit)}|updates_between_writes={during}|"
              f"encode_ns={encoded-start}|to_last_write_ns={accepted[-1]-encoded}|"
              f"write_span_ns={accepted[-1]-accepted[0]}|peer_from_start_ns={int(peer[0]['ns'])-start}|"
              f"response_head_ns={int(received[0]['ns'])-start}|last_data_ns={int(data[-1]['ns'])-start}|"
              f"trailers_ns={int(received[-1]['ns'])-start}|"
              f"head_from_start_ns={head-start}|body_ns={message-head}|status_ns={status-message}|decode_ns={decoded-status}|"
              f"body_alloc_calls={row['body_alloc_calls']}|body_requested_bytes={row['body_requested_bytes']}")
    if not sizes or any(completed[size] != rounds for size in sizes):
        raise ValueError(f"expected {rounds} completed unary calls per size, got {dict(completed)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--unary-rounds", type=int, help="validate a unary scan with this many rounds per size")
    args = parser.parse_args()
    if args.unary_rounds is None:
        parse_trace(args.path)
    elif args.unary_rounds > 0:
        unary_trace(args.path, args.unary_rounds)
    else:
        parser.error("--unary-rounds must be positive")

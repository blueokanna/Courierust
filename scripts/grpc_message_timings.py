#!/usr/bin/env python3
"""Join a single client's gRPC messages to completed HTTP/2 DATA writes."""

from bisect import bisect_left
from pathlib import Path
import sys


def parse_trace(path):
    trace = path.read_bytes()
    encoding = "utf-16" if trace.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
    call = None
    completed = 0
    for line in trace.decode(encoding, errors="replace").splitlines():
        tag, _, fields = line.partition("|")
        if tag not in {"GRPC_CALL", "GRPC_MESSAGE", "H2DATA"}:
            continue
        row = dict(field.split("=", 1) for field in fields.split("|"))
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


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} GRPC_TRACE_LOG")
    parse_trace(Path(sys.argv[1]))

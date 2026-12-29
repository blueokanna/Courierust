#!/usr/bin/env python3
"""Synthetic trace parser fixtures. No measurements from a real connection."""

import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from grpc_message_timings import unary_trace


META = "META|cases=Unary|bytes=16377|servers=tonic|reverse_order=false\n"


def call(stream=3, repeat=1, offset=0):
    side = f"connection=0|side=client|stream={stream}"
    return f"""H2DATA|{side}|wire_payload_bytes=16384|end_stream=false|transport_accepted_ns={offset+3}
H2RECV|connection=0|side=client|stream=0|kind=credit|bytes=65535|ns={offset+4}
H2DATA|{side}|wire_payload_bytes=1|end_stream=true|transport_accepted_ns={offset+5}
GRPC_MESSAGE|event=unary_received|sequence=0|bytes=16377|ns={offset+6}
H2RECV|{side}|kind=headers|bytes=12|ns={offset+7}
H2RECV|{side}|kind=data|bytes=16384|ns={offset+8}
H2RECV|{side}|kind=data|bytes=1|ns={offset+9}
H2RECV|{side}|kind=headers|bytes=4|ns={offset+10}
GRPC_UNARY|bytes=16377|framed=16385|round={repeat}|start_ns={offset+1}|encoded_ns={offset+2}|head_ns={offset+8}|received_ns={offset+9}|status_ns={offset+11}|decoded_ns={offset+12}|body_alloc_calls=2|body_requested_bytes=16420
"""


class UnaryTraceTests(unittest.TestCase):
    def parse(self, trace, rounds=1, encoding="utf-8"):
        with TemporaryDirectory() as folder, redirect_stdout(io.StringIO()) as output:
            path = Path(folder) / "trace.log"
            path.write_text(trace, encoding=encoding)
            unary_trace(path, rounds)
            return output.getvalue()

    def test_separate_warmup_and_measured_frames(self):
        warmup = call(1).split("GRPC_UNARY|")[0]
        trace = META + warmup + call(offset=20) + call(5, 2, 40)
        for encoding in ("utf-8", "utf-8-sig", "utf-16"):
            with self.subTest(encoding=encoding):
                out = self.parse(trace, 2, encoding)
                self.assertEqual(out.count("request_frames=2|response_frames=2"), 2)
                self.assertEqual(out.count("write_batches=2|window_updates=1|updates_between_writes=1"), 2)
                self.assertNotIn("|stream=1|", out)

    def test_peer_may_record_receipt_before_write_returns(self):
        out = self.parse(META + call().replace("transport_accepted_ns=5", "transport_accepted_ns=7"))
        self.assertIn("peer_from_start_ns=5", out)

    def test_reject_corrupt_call(self):
        for field, replacement in [
            ("stream=3", "stream=5"), ("end_stream=false", "end_stream=true"),
            ("end_stream=true", "end_stream=false"), ("wire_payload_bytes=16384", "wire_payload_bytes=16383"),
            ("kind=data|bytes=1|", "kind=data|bytes=2|"), ("framed=16385", "framed=16384"),
            ("kind=headers|bytes=4", "kind=data|bytes=0"), ("round=1", "round=2"),
            ("round=1", "round=1|round=1"), ("start_ns=1", "start_ns=3"),
            ("received_ns=9", "received_ns=8"), ("body_alloc_calls=2", "body_alloc_calls=-1"),
        ]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.parse(META + call().replace(field, replacement, 1))

    def test_reject_missing_replayed_and_mixed_calls(self):
        second = call(5, 2, 20)
        for tail in ["", call(3, 2, 20), call(5, 2), second.replace("connection=0", "connection=1"), META + second]:
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                self.parse(META + call() + tail, 2)


if __name__ == "__main__":
    unittest.main()

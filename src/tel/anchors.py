"""Anchor sinks. LocalSink simulates anchorvm in a directory; SshSink sends
to the real anchor host (forced command + append-only file, see S2+ card)."""
import os
import subprocess

from .common import dumps, iso_now
import json


class LocalSink:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "a", encoding="utf-8")

    def send(self, rec: dict) -> None:
        self.f.write(dumps({**rec, "ts_recv": iso_now()}) + "\n")
        self.f.flush()
        os.fsync(self.f.fileno())

    def close(self):
        self.f.close()


class SshSink:
    """NOT exercised by the sandbox tests (needs two VMs). One long-lived ssh
    process; the forced command on anchorvm timestamps and appends each line."""

    def __init__(self, host: str, key_path: str):
        self.p = subprocess.Popen(
            ["ssh", "-i", key_path, "-o", "BatchMode=yes",
             "-o", "ServerAliveInterval=15", host],
            stdin=subprocess.PIPE, text=True)

    def send(self, rec: dict) -> None:
        self.p.stdin.write(dumps(rec) + "\n")
        self.p.stdin.flush()

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=10)


def read_anchors(path, run_id, scheme) -> list:
    """Anchor file lines are JSON, optionally prefixed by the receiver's
    timestamp ('<ts> {json}'). Returns records for one run and scheme."""
    out = []
    if not path or not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            if "{" not in line:
                continue
            rec = json.loads(line[line.index("{"):])
            if rec.get("run_id") == run_id and rec.get("scheme") == scheme:
                out.append(rec)
    return out

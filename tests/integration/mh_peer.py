"""Lab 06 native split horizon, exercised between steady-state verifies."""

import json
import time
from collections import Counter
from pathlib import Path

from scripts import convergence_capture as capture
from scripts.multihoming import LEAVES, PES, REMOTE, Segment
from scripts.runtime import Run
from scripts.verify_capture import VXLAN_PORT

SOURCE = "02:00:00:00:de:ed"

_SEND = """import json, socket, sys
src, port, packets = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((src, 0))
    for dst, packet in json.loads(packets):
        sock.sendto(bytes.fromhex(packet), (dst, int(port)))
"""


def probes(s: Segment):
    destinations = {
        "broadcast": "ffffffffffff",
        "unknown": "02000000abcd",
        "multicast": "01005e7f0004",
        "known": s.nodes["hosta"]["mac"].replace(":", ""),
    }
    for src in LEAVES:
        for pe in PES:
            if src == pe:
                continue
            for kind, mac in destinations.items():
                header = bytes.fromhex(mac + SOURCE.replace(":", "") + "88b5")
                frame = header + f"MH-LAB {src} {pe} {kind}".encode()
                yield src, pe, kind, frame.ljust(60, b"\0")


def expected(s: Segment) -> dict[tuple[str, str], Counter]:
    want = {}
    for src, pe, kind, frame in probes(s):
        ingress = pe, s.evpn["vxlan"]
        member = "hosta", s.ports[pe]["member"]
        want.setdefault(ingress, Counter())[frame] += 1
        if kind == "known" or (src == REMOTE and pe == s.df):
            want.setdefault(member, Counter())[frame] += 1
    return want


def replay(s: Segment, directory: Path) -> None:
    want = expected(s)
    for name, row in capture.status(directory, tuple(want)).items():
        assert row["complete"], (name, row["error"])
    for (node, dev), frames in want.items():
        path = directory / f"{node}-{dev}.pcap"
        seen = Counter(frame for _, frame in capture.records(path))
        assert seen == frames, (path, "missing", frames - seen, "extra", seen - frames)


def exercise(run: Run) -> None:
    s = Segment(run.manifest)
    directory = run.path / "mh-peer"
    want = expected(s)
    cap = capture.Capture(run, directory, tuple(want))
    cap.bpf = f"ether src {SOURCE}"
    vxlan = b"\x08\0\0\0" + s.evpn["vni"].to_bytes(3, "big") + b"\0"
    with cap:
        for node in LEAVES:
            packets = [(s.nodes[pe]["vtep"], (vxlan + frame).hex())
                       for src, pe, _, frame in probes(s) if src == node]
            run.exec(node, "python3", "-c", _SEND, s.nodes[node]["vtep"], str(VXLAN_PORT), json.dumps(packets))

        deadline = time.monotonic() + 5
        for (node, dev), frames in want.items():
            path = directory / f"{node}-{dev}.pcap"
            while time.monotonic() < deadline:
                if path.stat().st_size >= 24 and frames <= Counter(f for _, f in capture.records(path, live=True)):
                    break
                time.sleep(0.02)
    replay(s, directory)

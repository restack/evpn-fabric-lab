import json
import struct
import tarfile

import pytest

from scripts.multihoming import Segment
from tests.integration import lab06, mh_peer
from tests.unit.mh_samples import FIXTURES, manifest


def test_peer_probes_between_two_recorded_verifications(tmp_path):
    with tarfile.open(FIXTURES / "zebra-peer.tar.xz") as archive:
        archive.extractall(tmp_path, filter="data")
    fabric = json.loads((tmp_path / "manifest.json").read_bytes())
    [metadata] = (tmp_path / "collect").glob("*/metadata.json")
    lab06.check_images(tmp_path, fabric, json.loads(metadata.read_bytes()))
    lab06.check_updates(metadata.parent)
    lab06.check_queues(metadata.parent, fabric)
    before, after = json.loads((tmp_path / "results.json").read_bytes())["events"]
    lab06.check_verify(tmp_path, fabric, before)
    mh_peer.replay(Segment(fabric), tmp_path / "mh-peer")
    lab06.check_verify(tmp_path, fabric, after)


@pytest.fixture
def evidence(tmp_path):
    s = Segment(manifest(tmp_path))
    frames = {}
    destinations = {
        "known": "020000001011", "broadcast": "ffffffffffff",
        "multicast": "01005e7f0004", "unknown": "02000000abcd",
    }
    taps = {"leaf1-vx0": [], "leaf2-vx0": [], "hosta-eth1": [], "hosta-eth2": []}
    for pe, peer, member in (("leaf1", "leaf2", "eth1"), ("leaf2", "leaf1", "eth2")):
        for src in (peer, "leaf3"):
            for kind in ("known", "broadcast", "unknown", "multicast"):
                header = bytes.fromhex(destinations[kind] + "02000000deed88b5")
                frame = (header + f"MH-LAB {src} {pe} {kind}".encode()).ljust(60, b"\0")
                frames[src, pe, kind] = frame
                taps[f"{pe}-vx0"].append(frame)
                if kind == "known" or (src, pe) == ("leaf3", "leaf1"):
                    taps[f"hosta-{member}"].append(frame)
    return s, frames, taps


def save(directory, taps, dropped=0):
    for name, frames in taps.items():
        iface = name.split("-")[1]
        with (directory / f"{name}.pcap").open("wb") as out:
            out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for frame in frames:
                out.write(struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)
        (directory / f"{name}.log").write_text(
            f"tcpdump: listening on {iface}, link-type EN10MB\n"
            f"{len(frames)} packets captured\n{len(frames)} packets received by filter\n"
            f"{dropped} packets dropped by kernel\n"
        )


def test_replay_requires_lossless_capture(tmp_path, evidence):
    s, _, taps = evidence
    save(tmp_path, taps)
    mh_peer.replay(s, tmp_path)
    save(tmp_path, taps, dropped=1)
    with pytest.raises(AssertionError):
        mh_peer.replay(s, tmp_path)


@pytest.mark.parametrize("kind", ["broadcast", "unknown", "multicast"])
@pytest.mark.parametrize("source,target,member", [("leaf2", "leaf1", "eth1"), ("leaf3", "leaf2", "eth2")])
def test_forbidden_delivery(tmp_path, evidence, kind, source, target, member):
    s, frames, taps = evidence
    taps[f"hosta-{member}"].append(frames[source, target, kind])
    save(tmp_path, taps)
    with pytest.raises(AssertionError):
        mh_peer.replay(s, tmp_path)


@pytest.mark.parametrize("tap,src,kind", [
    ("leaf2-vx0", "leaf1", "unknown"),
    ("hosta-eth2", "leaf1", "known"),
    ("hosta-eth1", "leaf3", "multicast"),
])
def test_missing_probe(tmp_path, evidence, tap, src, kind):
    s, frames, taps = evidence
    taps[tap].remove(frames[src, "leaf1" if src == "leaf3" else "leaf2", kind])
    save(tmp_path, taps)
    with pytest.raises(AssertionError):
        mh_peer.replay(s, tmp_path)

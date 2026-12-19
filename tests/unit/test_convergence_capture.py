import os
import signal
import struct
import sys
from types import SimpleNamespace

import pytest

from scripts.convergence_capture import Capture, records, status

TAPS = (("leaf1", "eth1"), ("leaf1", "eth2"))
FRAME = bytes(range(64))
READY = "tcpdump: listening on eth1, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n"
COUNTS = "1 packet captured\n1 packet received by filter\n0 packets dropped by kernel\n"
START = "tcpdump: 1 packet captured, 1 packet received by filter, 0 packets dropped by kernel\n"


def header(order="<", magic=0xA1B2C3D4, snap=262144, link=1):
    return struct.pack(order + "IHHIIII", magic, 2, 4, 0, 0, snap, link)


def packet(order="<", fraction=123456, length=len(FRAME), original=len(FRAME)):
    return struct.pack(order + "IIII", 123, fraction, length, original) + FRAME


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("magic, fraction, expected", [
    (0xA1B2C3D4, 123456, 123.123456),
    (0xA1B23C4D, 123456789, 123.123456789),
])
def test_records_keep_timestamp_precision_and_frame_bytes(tmp_path, order, magic, fraction, expected):
    path = tmp_path / "wire.pcap"
    path.write_bytes(header(order, magic) + packet(order, fraction))
    assert list(records(path)) == [(expected, FRAME)]


@pytest.mark.parametrize("size", [1, 15, 16, 31, 79])
def test_live_read_can_end_mid_record_only(tmp_path, size):
    path = tmp_path / "wire.pcap"
    path.write_bytes(header() + packet() + packet()[:size])
    assert list(records(path, live=True)) == [(123.123456, FRAME)]
    with pytest.raises(ValueError):
        list(records(path))


@pytest.mark.parametrize("data", [
    header()[:-1], header(magic=0), header(link=113), header(snap=0), header(snap=63) + packet(),
    header() + packet(fraction=1000000), header() + packet(original=65), header() + packet(original=63),
    header() + packet(length=0, original=0),
])
def test_live_read_rejects_structural_damage(tmp_path, data):
    path = tmp_path / "wire.pcap"
    path.write_bytes(data)
    with pytest.raises(ValueError):
        list(records(path, live=True))


def test_status_distinguishes_quiet_from_missing_taps(tmp_path):
    (tmp_path / "leaf1-eth1.pcap").write_bytes(header())
    (tmp_path / "leaf1-eth1.log").write_text(READY + COUNTS.replace("1 packet", "0 packets"))
    result = status(tmp_path, TAPS)
    quiet = result["leaf1-eth1"]
    assert quiet["complete"] and quiet["listening"] and quiet["error"] is None
    assert quiet["captured"] == quiet["received"] == quiet["frames"] == quiet["dropped"] == 0
    assert quiet["pcap"] == "leaf1-eth1.pcap" and quiet["log"] == "leaf1-eth1.log"
    assert not result["leaf1-eth2"]["complete"] and result["leaf1-eth2"]["error"]


@pytest.mark.parametrize("log", [
    COUNTS, READY.replace("eth1", "eth10") + COUNTS, READY, READY + COUNTS * 2,
    READY + COUNTS.replace("1 packet received", "2 packets received"),
    READY + COUNTS.replace("0 packets", "1 packet"),
    READY + COUNTS + "1 packet dropped by interface\n",
    READY + COUNTS.split("0 packets")[0],
    READY + COUNTS + "tcpdump: error while writing\n",
])
def test_status_rejects_unproven_capture(tmp_path, log):
    (tmp_path / "leaf1-eth1.pcap").write_bytes(header() + packet())
    (tmp_path / "leaf1-eth1.log").write_text(log)
    result = status(tmp_path, TAPS)["leaf1-eth1"]
    assert not result["complete"] and result["error"]


@pytest.mark.parametrize("progress, valid", [
    (START, True), (START * 2, False), (START.rstrip(), False),
    (START.replace("1 packet received", "2 packets received"), False),
    (START.replace("0 packets", "1 packet"), False),
    (START.replace("1 packet", "2 packets"), False),
])
def test_replay_checks_startup_counters_when_present(tmp_path, progress, valid):
    (tmp_path / "leaf1-eth1.pcap").write_bytes(header() + packet())
    (tmp_path / "leaf1-eth1.log").write_text(READY + progress + COUNTS)
    assert status(tmp_path, TAPS)["leaf1-eth1"]["complete"] is valid


@pytest.mark.parametrize("data", [header(), header() + packet()[:-1], header() + packet(original=128)])
def test_status_cross_checks_counters_with_complete_frames(tmp_path, data):
    (tmp_path / "leaf1-eth1.pcap").write_bytes(data)
    (tmp_path / "leaf1-eth1.log").write_text(READY + COUNTS)
    result = status(tmp_path, TAPS)["leaf1-eth1"]
    assert not result["complete"] and result["error"]


@pytest.fixture
def run(tmp_path, monkeypatch):
    docker = tmp_path / "docker"
    docker.write_text("""#!/bin/sh
[ "$1 $2 $3" = "exec -i clab-leaf1" ] || exit 2
shift 3
exec "$@"
""")
    tcpdump = tmp_path / "tcpdump"
    tcpdump.write_text(f"""#!{sys.executable}
import signal
import sys
import time
from pathlib import Path

iface = sys.argv[sys.argv.index("-i") + 1]
assert "-U" in sys.argv and "--immediate-mode" in sys.argv
assert sys.argv[sys.argv.index("-s") + 1] == "0"
assert sys.argv[sys.argv.index("-w") + 1] == "-"
assert all(x in " ".join(sys.argv) for x in ("icmp", "arp", "4789", "0x3fff"))
directory = Path(__file__).parent
(directory / (iface + ".filter")).write_text(sys.argv[-1])
ready = directory / (iface + ".ready")
first = not ready.exists()

def report(*args):
    mismatch = iface == "busy" or (iface in ("once", "late-drop", "exit") and first)
    counts = {START!r}
    if mismatch:
        counts = counts.replace("1 packet received", "2 packets received")
    elif iface == "drop":
        counts = counts.replace("0 packets", "1 packet")
    elif iface == "reversed":
        counts = counts.replace("1 packet received", "0 packets received")
    elif iface == "bad":
        counts = "tcpdump: no counters available\\n"
    print(counts, end="", file=sys.stderr, flush=True)
    (directory / (iface + ".reported")).touch()

def stop(*args):
    print("4096 packets captured", file=sys.stderr)
    received = 4097 if iface == "late" else 4096
    print(received, "packets received by filter", file=sys.stderr)
    print("1 packet dropped by kernel" if iface == "late-drop" else "0 packets dropped by kernel", file=sys.stderr)
    sys.exit(1 if iface == "exit" else 0)

signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGUSR1, report)
sys.stdout.buffer.write({header()!r} + {packet()!r} * 4096)
sys.stdout.flush()
gate = directory / (iface + ".wait-for")
if gate.exists():
    marker = directory / gate.read_text()
    while not marker.exists():
        time.sleep(0.01)
if iface == "broken":
    sys.exit("tcpdump: no such device")
print({READY!r}.replace("eth1", iface), end="", file=sys.stderr)
ready.touch()
if iface == "early":
    stop()
while True:
    signal.pause()
""")
    docker.chmod(0o700)
    tcpdump.chmod(0o700)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    return SimpleNamespace(container=lambda node: f"clab-{node}")


def test_all_large_taps_are_readable_before_exit_and_replay_afterwards(tmp_path, run):
    capture = Capture(run, tmp_path, TAPS)
    with capture as active:
        assert active is capture
        for node, iface in TAPS:
            assert sum(1 for _ in records(tmp_path / f"{node}-{iface}.pcap", live=True)) == 4096
    assert capture.status == status(tmp_path, TAPS)
    assert all(tap["complete"] for tap in capture.status.values())


def test_only_a_tap_with_excess_startup_receives_is_reopened_before_stimuli(tmp_path, run):
    taps = (TAPS[0], ("leaf1", "once"))
    with Capture(run, tmp_path, taps) as capture:
        assert START in (tmp_path / "leaf1-once.log").read_text()
        assert "2 packets received" in (tmp_path / "leaf1-once.log.startup").read_text()
        assert (tmp_path / "leaf1-once.pcap.startup").read_bytes() == header() + packet() * 4096
        assert not list(tmp_path.glob("leaf1-eth1.*.startup"))
    assert capture.status == status(tmp_path, taps)
    assert all(tap["complete"] for tap in capture.status.values())


@pytest.mark.parametrize("iface", ["busy", "drop", "bad", "reversed", "late-drop", "exit"])
def test_invalid_startup_counters_abort_before_stimuli(tmp_path, run, iface):
    (tmp_path / f"{iface}.wait-for").write_text("eth1.reported")
    taps = (TAPS[0], ("leaf1", iface))
    capture = Capture(run, tmp_path, taps)
    with pytest.raises(RuntimeError, match=f"leaf1-{iface}"):
        with capture:
            pytest.fail("started with invalid counters")
    assert capture.status["leaf1-eth1"]["complete"]
    assert not capture.status[f"leaf1-{iface}"]["complete"]
    assert (tmp_path / f"leaf1-{iface}.log.startup").exists() == (iface == "busy")


def test_invalid_counters_stop_a_sibling_still_waiting_to_listen(tmp_path, run):
    (tmp_path / "eth1.wait-for").write_text("not-released")
    taps = (TAPS[0], ("leaf1", "reversed"))
    capture = Capture(run, tmp_path, taps)
    with pytest.raises(RuntimeError, match="leaf1-reversed invalid startup counters"):
        with capture:
            pytest.fail("started before the first tap was listening")
    assert not capture.status["leaf1-eth1"]["listening"]
    assert not any(tap["complete"] for tap in capture.status.values())
    assert all(proc.stdin.closed and proc.poll() is not None for proc in capture._procs.values())
    assert capture.status == status(tmp_path, taps)


def test_excess_receives_after_stimuli_fail_without_retry(tmp_path, run):
    with Capture(run, tmp_path, (("leaf1", "late"),)) as capture:
        assert START in (tmp_path / "leaf1-late.log").read_text()
    assert not capture.status["leaf1-late"]["complete"]
    assert not list(tmp_path.glob("*.startup"))


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_signal_stops_all_and_restores_handler(tmp_path, run, sig):
    previous = signal.signal(sig, signal.default_int_handler)
    try:
        with pytest.raises(KeyboardInterrupt):
            with Capture(run, tmp_path, TAPS) as capture:
                signal.raise_signal(sig)
        assert signal.getsignal(sig) == signal.default_int_handler
        assert len(capture.status) == 2 and all(tap["complete"] for tap in capture.status.values())
    finally:
        signal.signal(sig, previous)


def test_startup_failure_stops_healthy_sibling_and_retains_error(tmp_path, run):
    (tmp_path / "broken.wait-for").write_text("eth1.reported")
    taps = (TAPS[0], ("leaf1", "broken"))
    capture = Capture(run, tmp_path, taps)
    with pytest.raises(RuntimeError, match="leaf1-broken"):
        with capture:
            pytest.fail("started without every tap")
    assert capture.status["leaf1-eth1"]["complete"]
    assert not capture.status["leaf1-broken"]["complete"]
    assert all(proc.stdin.closed for proc in capture._procs.values())
    assert capture.status == status(tmp_path, taps)


def test_early_clean_exit_is_not_a_healthy_capture(tmp_path, run):
    (tmp_path / "delayed.wait-for").write_text("not-released")
    taps = (("leaf1", "early"), ("leaf1", "delayed"))
    capture = Capture(run, tmp_path, taps)
    with pytest.raises(RuntimeError, match="leaf1-early"):
        with capture:
            pytest.fail("one tcpdump exited before the others started")
    assert not capture.status["leaf1-early"]["complete"]
    assert all(proc.stdin.closed for proc in capture._procs.values())
    assert capture.status == status(tmp_path, taps)


def test_additional_udp_capture_is_opt_in(tmp_path, run):
    directory = tmp_path / "proof"
    with Capture(run, directory, TAPS):
        assert "45100" not in (tmp_path / "eth1.filter").read_text()
    with Capture(run, directory, TAPS, udp_port=45100):
        assert "udp port 45100" in (tmp_path / "eth1.filter").read_text()

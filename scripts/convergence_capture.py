from __future__ import annotations

import re
import struct
import subprocess
import time
from collections.abc import Iterator
from contextlib import ExitStack
from pathlib import Path

from scripts.runtime import Run, handle_termination
from scripts.verify_capture import VXLAN_PORT

Taps = tuple[tuple[str, str], ...]
_FORMATS = {
    bytes.fromhex("d4c3b2a1"): ("<", 1_000_000),
    bytes.fromhex("a1b2c3d4"): (">", 1_000_000),
    bytes.fromhex("4d3cb2a1"): ("<", 1_000_000_000),
    bytes.fromhex("a1b23c4d"): (">", 1_000_000_000),
}
_COUNTER = re.compile(r"([0-9]+) packets? (captured|received by filter|dropped by kernel|dropped by interface)")


def records(path: Path, *, live: bool = False) -> Iterator[tuple[float, bytes]]:
    """Read classic pcap, tolerating only an unfinished final packet during capture."""
    with path.open("rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in _FORMATS:
            raise ValueError("truncated or invalid pcap header")
        order, scale = _FORMATS[header[:4]]
        major, minor, _, _, snaplen, link = struct.unpack_from(order + "HHIIII", header, 4)
        if (major, minor) != (2, 4) or link != 1 or not 0 < snaplen <= 262144:
            raise ValueError(f"unsupported pcap {major}.{minor}, link type {link}, snapshot length {snaplen}")
        packet = struct.Struct(order + "IIII")
        while raw := stream.read(packet.size):
            offset = stream.tell() - len(raw)
            if len(raw) != packet.size:
                if live:
                    return
                raise ValueError(f"truncated packet header at offset {offset}")
            seconds, fraction, length, original = packet.unpack(raw)
            if fraction >= scale or not 0 < length <= snaplen or length != original:
                raise ValueError(f"invalid timestamp or packet length at offset {offset}")
            frame = stream.read(length)
            if len(frame) != length:
                if live:
                    return
                raise ValueError(f"truncated packet data at offset {offset}")
            yield seconds + fraction / scale, frame


def _listening(line: str, iface: str) -> bool:
    return line.startswith(f"tcpdump: listening on {iface},")


def _status(directory: Path, key: str, iface: str) -> dict:
    pcap, log = directory / f"{key}.pcap", directory / f"{key}.log"
    counters = {}
    errors = []
    listening = False
    frames = 0
    try:
        for line in log.read_text().splitlines():
            if not listening and _listening(line, iface):
                listening = True
            elif listening and (m := _COUNTER.fullmatch(line)) and m[2] not in counters:
                counters[m[2]] = int(m[1])
            else:
                errors.append(line or "empty log line")
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
    try:
        for _ in records(pcap):
            frames += 1
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
    captured = counters.get("captured")
    received = counters.get("received by filter")
    dropped = counters.get("dropped by kernel")
    if dropped is not None:
        dropped += counters.get("dropped by interface", 0)
    if not listening:
        errors.append(f"no listening banner for {iface}")
    if captured != frames or received != frames or dropped != 0:
        errors.append("missing or inconsistent tcpdump counters or dropped packets")
    return {
        "pcap": pcap.name, "log": log.name, "listening": listening, "frames": frames,
        "captured": captured, "received": received, "dropped": dropped,
        "complete": not errors, "error": "; ".join(errors) or None,
    }


def status(directory: Path, taps: Taps) -> dict[str, dict]:
    """Reconstruct the capture verdict solely from retained files."""
    return {f"{node}-{iface}": _status(directory, f"{node}-{iface}", iface) for node, iface in taps}


_BPF = f"arp or icmp or udp port {VXLAN_PORT} or (ip[6:2] & 0x3fff != 0)"
# Keep the control pipe in the parent shell. Only its own child can match
# both $! and PPid, even if tcpdump exited and its PID was recycled.
_CAPTURE = """
trap 'exit 1' CHLD
timeout -s TERM 300 "$@" </dev/null &
pid=$!
read -r stop || echo "capture control pipe closed" >&2
trap - CHLD
read -r child name state parent rest < "/proc/$pid/stat" || exit 1
[ "$child" = "$pid" ] && [ "$parent" = "$$" ] && [ "$state" != Z ] || exit 1
kill -TERM "$pid" || exit 1
wait "$pid"
"""


class Capture:
    def __init__(self, run: Run, directory: Path, taps: Taps, *, udp_port: int | None = None,
                 tcp_port: int | None = None):
        self.bpf = _BPF if udp_port is None else f"{_BPF} or udp port {udp_port}"
        if tcp_port is not None:
            self.bpf += f" or tcp port {tcp_port}"
        self.run, self.directory, self.taps = run, directory, taps
        self.status: dict[str, dict] = {}
        self._procs: dict[str, subprocess.Popen] = {}
        self._stack = ExitStack()

    def __enter__(self) -> Capture:
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            self._stack.enter_context(handle_termination())
            self._stack.callback(self._stop)
            for node, iface in self.taps:
                key = f"{node}-{iface}"
                if key in self._procs:
                    raise ValueError(f"duplicate capture tap {key}")
                argv = ["docker", "exec", "-i", self.run.container(node), "sh", "-c", _CAPTURE, "sh",
                        "tcpdump", "-i", iface, "-nn", "-s", "0", "--immediate-mode", "-U", "-w", "-", self.bpf]
                with (
                    handle_termination(defer=True),
                    (self.directory / f"{key}.pcap").open("wb") as out,
                    (self.directory / f"{key}.log").open("wb") as err,
                ):
                    self._procs[key] = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=out, stderr=err, process_group=0)
            self._wait_ready()
            return self
        except BaseException:
            self._stack.close()
            raise

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 10
        while True:
            waiting = []
            for node, iface in self.taps:
                key = f"{node}-{iface}"
                log = (self.directory / f"{key}.log").read_text(errors="replace")
                banner, newline, rest = log.partition("\n")
                if self._procs[key].poll() is not None or rest or (newline and not _listening(banner, iface)):
                    raise RuntimeError(f"{key} failed to start: {log.strip()}")
                if not newline:
                    waiting.append(key)
            if not waiting:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"timed out waiting for tcpdump on {', '.join(waiting)}")
            time.sleep(0.05)

    def __exit__(self, *exc) -> None:
        self._stack.close()

    def _stop(self) -> None:
        with handle_termination(defer=True):
            for proc in self._procs.values():
                try:
                    proc.stdin.write(b"stop\n")
                    proc.stdin.close()
                except BrokenPipeError:
                    pass
            deadline = time.monotonic() + 5
            for key, proc in self._procs.items():
                try:
                    proc.wait(timeout=max(0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                if proc.returncode:
                    with (self.directory / f"{key}.log").open("a") as log:
                        print(f"capture exited with status {proc.returncode}", file=log)
            self.status = status(self.directory, self.taps)

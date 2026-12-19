from __future__ import annotations

import struct
import subprocess
import time
from collections.abc import Iterator
from contextlib import ExitStack
from pathlib import Path

from scripts import tcpdump
from scripts.runtime import Run, handle_termination
from scripts.verify_capture import VXLAN_PORT

Taps = tuple[tuple[str, str], ...]
_FORMATS = {
    bytes.fromhex("d4c3b2a1"): ("<", 1_000_000),
    bytes.fromhex("a1b2c3d4"): (">", 1_000_000),
    bytes.fromhex("4d3cb2a1"): ("<", 1_000_000_000),
    bytes.fromhex("a1b23c4d"): (">", 1_000_000_000),
}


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


def _status(directory: Path, key: str, iface: str) -> dict:
    pcap, log = directory / f"{key}.pcap", directory / f"{key}.log"
    errors = []
    text = ""
    frames = 0
    try:
        text = log.read_text()
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
    try:
        frames = sum(1 for _ in records(pcap))
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
    listening = tcpdump.listening(text.partition("\n")[0], iface)
    report = tcpdump.report(text)
    if error := report.validate(frames):
        errors.append(error)
    captured, received, dropped = report.captured, report.received, report.dropped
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
                self._start(node, iface)
            self._wait_ready()
            return self
        except BaseException:
            self._stack.close()
            raise

    def _start(self, node: str, iface: str) -> None:
        key = f"{node}-{iface}"
        if key in self._procs:
            raise ValueError(f"duplicate capture tap {key}")
        argv = ["docker", "exec", "-i", self.run.container(node), *tcpdump.command(300, iface, 0, self.bpf)]
        with (
            handle_termination(defer=True),
            (self.directory / f"{key}.pcap").open("wb") as out,
            (self.directory / f"{key}.log").open("wb") as err,
        ):
            self._procs[key] = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=out, stderr=err, process_group=0)

    def _reopen(self, node: str, iface: str) -> None:
        key = f"{node}-{iface}"
        with handle_termination(defer=True):
            proc = self._procs.pop(key)
            self._finish({key: proc})
            report = tcpdump.report((self.directory / f"{key}.log").read_text())
            frames = sum(1 for _ in records(self.directory / f"{key}.pcap"))
            if proc.returncode or not report.can_reopen(frames):
                raise RuntimeError(f"{key} failed to close during startup: {report}")
            for ext in ("pcap", "log"):
                path = self.directory / f"{key}.{ext}"
                path.rename(path.with_name(f"{path.name}.startup"))
            self._start(node, iface)

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 10
        requested, restarted = set(), set()
        while True:
            waiting = []
            for node, iface in self.taps:
                key = f"{node}-{iface}"
                proc = self._procs[key]
                log = (self.directory / f"{key}.log").read_text(errors="replace")
                banner, newline, rest = log.partition("\n")
                bad_banner = newline and not tcpdump.listening(banner, iface)
                if proc.poll() is not None or bad_banner or (rest and key not in requested):
                    raise RuntimeError(f"{key} failed to start: {log.strip()}")
                if newline and key not in requested:
                    try:
                        tcpdump.control(proc, b"stats")
                    except BrokenPipeError as exc:
                        raise RuntimeError(f"{key} exited during startup") from exc
                    requested.add(key)
                if "\n" in rest:
                    counts = tcpdump.progress(rest.removesuffix("\n"))
                    if counts is None:
                        raise RuntimeError(f"{key} unexpected startup log: {rest.strip()}")
                    if counts.ready:
                        continue
                    if not counts.can_reopen or key in restarted:
                        raise RuntimeError(f"{key} invalid startup counters: {rest.strip()}")
                    self._reopen(node, iface)
                    requested.remove(key)
                    restarted.add(key)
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
            self._finish(self._procs)
            self.status = status(self.directory, self.taps)

    def _finish(self, processes: dict[str, subprocess.Popen]) -> None:
        for proc in processes.values():
            try:
                with proc.stdin:
                    tcpdump.control(proc, b"stop")
            except BrokenPipeError:
                pass
        deadline = time.monotonic() + 5
        for key, proc in processes.items():
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if proc.returncode:
                with (self.directory / f"{key}.log").open("a") as log:
                    print(f"capture exited with status {proc.returncode}", file=log)

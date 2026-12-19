import re
import subprocess
from typing import NamedTuple

_PROGRESS = re.compile(r"tcpdump: ([0-9]+) packets? captured, ([0-9]+) packets? received by filter, "
                       r"([0-9]+) packets? dropped by kernel")
_COUNTER = re.compile(r"([0-9]+) packets? (captured|received by filter|dropped by kernel|dropped by interface)")


class Counters(NamedTuple):
    captured: int
    received: int
    dropped: int

    @property
    def ready(self) -> bool:
        return self.dropped == 0 and self.received == self.captured

    @property
    def can_reopen(self) -> bool:
        return self.dropped == 0 and self.received > self.captured


def progress(line: str) -> Counters | None:
    match = _PROGRESS.fullmatch(line)
    return Counters(*map(int, match.groups())) if match else None


class Report(NamedTuple):
    startup: Counters | None
    captured: int | None
    received: int | None
    dropped: int | None
    error: str | None

    def can_reopen(self, frames: int) -> bool:
        return (self.error is None and self.startup is not None and self.startup.can_reopen
                and self.dropped == 0 and self.captured == frames >= self.startup.captured
                and self.received is not None and self.received >= max(frames, self.startup.received))

    def validate(self, frames: int) -> str | None:
        if self.startup and (not self.startup.ready or self.startup.captured > frames):
            return "inconsistent startup counters or dropped packets"
        return self.error


def report(log: str) -> Report:
    values = {}
    startup = error = None
    for index, line in enumerate(log.splitlines()[1:]):
        if index == 0 and (counts := progress(line)):
            startup = counts
        elif (match := _COUNTER.fullmatch(line)) and match[2] not in values:
            values[match[2]] = int(match[1])
        elif not (line.startswith("startup: ") and "dropped by kernel" in values):
            error = line or "empty log line"
    drops = values.get("dropped by kernel")
    if drops is not None:
        drops += values.get("dropped by interface", 0)
    return Report(startup, values.get("captured"), values.get("received by filter"), drops, error)


def listening(line: str, iface: str) -> bool:
    return line.startswith(f"tcpdump: listening on {iface},")


def control(proc: subprocess.Popen, command: bytes) -> None:
    proc.stdin.write(command + b"\n")
    proc.stdin.flush()


_CONTROL = """
signal_capture() {
    read -r child name state parent rest < "/proc/$pid/stat" || exit 1
    [ "$child" = "$pid" ] && [ "$parent" = "$$" ] && [ "$state" != Z ] || exit 1
    kill "$1" "$pid" || exit 1
}
stop_capture() {
    trap - CHLD
    signal_capture -TERM
    wait "$pid"
}
trap 'exit 1' CHLD
"$@" </dev/null &
pid=$!
trap 'stop_capture; exit 1' HUP INT TERM
while read -r action; do
    case "$action" in
        stats) signal_capture -USR1 ;;
        timed)
            trap - CHLD
            trap 'stop_capture; exit $?' TERM
            wait "$pid"
            exit 1
            ;;
        stop) stop_capture; exit $? ;;
        *) break ;;
    esac
done
echo "capture control pipe closed" >&2
stop_capture
exit 1
"""


def command(seconds: int, iface: str, snaplen: int, bpf: str) -> list[str]:
    return ["timeout", "-s", "TERM", str(seconds), "sh", "-c", _CONTROL, "sh",
            "tcpdump", "-i", iface, "-nn", "-U", "--immediate-mode", "-s", str(snaplen), "-w", "-", bpf]

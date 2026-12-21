from pytest import approx, mark, raises

from scripts import fault_probe
from scripts.fault_probe import REPLY_DEADLINE_S, Stream, assess, parse_ping, ping, tail_streak

DST = "10.254.0.12"
SEND_INTERVAL_S = 0.1


def ping_log(last, lost=(), late=(), dup=(), t0=100.0):
    lines = [f"PING {DST} ({DST}) from 10.254.0.11 : 120(148) bytes of data."]
    for seq in range(1, last + 1):
        sent = t0 + (seq - 1) * SEND_INTERVAL_S
        if seq - 1 in set(lost) | set(late):
            lines.append(f"[{sent:.6f}] no answer yet for icmp_seq={seq - 1}")
        if seq in lost:
            continue
        ms = 1500.0 if seq in late else 0.6
        lines.append(f"[{sent + ms / 1000:.6f}] 128 bytes from {DST}: icmp_seq={seq} ttl=63 time={ms} ms")
        if seq in dup:
            lines.append(f"[{sent + 0.002:.6f}] 128 bytes from {DST}: icmp_seq={seq} ttl=63 time=2.00 ms (DUP!)")
    lines.append(f"{last} packets transmitted, {last - len(lost)} received")
    return "\n".join(lines) + "\n"


def marks(**at):
    return {k: 100.0 + v for k, v in at.items()} | {"drift": 0.001}


def with_errors(log, errors):
    head, *body, tail = log.splitlines()
    body += [f"[{at:.6f}] From {src} icmp_seq={seq} {msg}" for at, src, seq, msg in errors]
    return "\n".join([head, *sorted(body, key=lambda line: float(line[1:line.index("]")])), tail]) + "\n"


def test_parse_numbers_every_transmitted_probe_with_send_times():
    text = f"""PING {DST} ({DST}) from 10.254.0.11 : 120(148) bytes of data.
[100.000500] 128 bytes from {DST}: icmp_seq=1 ttl=63 time=0.500 ms
[100.100500] 128 bytes from {DST}: icmp_seq=2 ttl=63 time=0.500 ms
[100.102000] 128 bytes from {DST}: icmp_seq=2 ttl=63 time=2.00 ms (DUP!)
[100.300000] no answer yet for icmp_seq=3
[100.310000] From 10.0.0.0 icmp_seq=4 Destination Net Unreachable
[100.500000] no answer yet for icmp_seq=4
[100.500500] 128 bytes from 10.9.9.9: icmp_seq=5 ttl=63 time=0.500 ms
[100.600500] 128 bytes from {DST}: icmp_seq=6 ttl=63 time=0.500 ms

7 packets transmitted, 2 received, +1 duplicates, +1 errors, 71.4286% packet loss
"""
    probes = parse_ping(text, DST, wall_minus_monotonic=40.0)
    assert [p.seq for p in probes] == [1, 2, 3, 4, 5, 6, 7]
    assert [p.ok for p in probes] == [True, True, False, False, False, True, False]
    assert probes[1].dups == 1 and probes[3].error == "Destination Net Unreachable"
    sent = [p.sent_monotonic for p in probes]
    assert sent == approx([60.0, 60.1, 60.2, 60.3, 60.5, 60.6, 60.7])
    assert [p.sent_interpolated for p in probes] == [False, False, True, False, False, False, True]


def test_repeated_pending_reports_date_the_next_send_from_the_last_one():
    text = """[1797556226.560499] no answer yet for icmp_seq=26
[1797556226.664695] no answer yet for icmp_seq=27
[1797556226.778565] no answer yet for icmp_seq=27
[1797556229.129591] no answer yet for icmp_seq=27
[1797556229.223606] From 192.168.10.11 icmp_seq=27 Destination Host Unreachable
ping: sendmsg: Host is unreachable
[1797556229.233671] no answer yet for icmp_seq=28
[1797556232.839642] no answer yet for icmp_seq=39
[1797556234.297673] no answer yet for icmp_seq=39
[1797556234.343905] 128 bytes from 192.168.10.12: icmp_seq=39 ttl=64 time=1608 ms
[1797556234.343907] 128 bytes from 192.168.10.12: icmp_seq=40 ttl=64 time=46.2 ms
"""
    probes = {p.seq: p for p in parse_ping(text, "192.168.10.12", 1797556000.0)}
    sends = [(probes[s].sent_monotonic, probes[s].sent_interpolated, probes[s].ok) for s in (27, 28, 29, 39, 40)]
    assert sends == [(approx(226.560499, abs=1e-6), False, False), (approx(229.129591, abs=1e-6), True, False),
                     (approx(229.233671, abs=1e-6), False, False), (approx(232.735905, abs=1e-6), False, False),
                     (approx(234.297707, abs=1e-6), False, True)]


def test_stopped_stream_ends_at_its_transmitted_count_and_a_running_one_at_the_pending_send():
    lines = ping_log(30, lost=(30,)).splitlines()
    lines.insert(-1, f"[{100.0 + 30 * SEND_INTERVAL_S:.6f}] no answer yet for icmp_seq=30")
    assert parse_ping("\n".join(lines), DST, 0.0)[-1].seq == 30
    assert parse_ping("\n".join(lines[:-1]), DST, 0.0)[-1].seq == 31


def test_tail_streak_skips_probes_still_in_flight_but_not_lost_ones():
    probes = parse_ping(ping_log(30, lost=(10, 30)), DST, 0.0)
    now = probes[-1].sent_monotonic + 0.01
    assert tail_streak(probes, since=100.0, now=now) == 19
    assert tail_streak(probes, since=100.0, now=now + REPLY_DEADLINE_S) == 0
    assert tail_streak(probes, since=101.45, now=now) == 14


def test_recover_reports_gap_recovery_and_sustained_traffic():
    probes = parse_ping(ping_log(120, lost=range(31, 36), dup=(50,)), DST, 0.0)
    result = assess(probes, marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=12.05), "recover")
    assert all(ok for ok, _, _ in result.values())
    fault = result["fault"][2]
    assert fault["lost"] == 5 and fault["lost_seqs"] == [[31, 35]] and fault["duplicates"] == 1
    assert fault["last_ok_before_gap"]["seq"] == 30 and fault["recovered"]["seq"] == 36
    assert fault["recovery_s"] == approx(0.551, abs=0.002)
    assert result["repair"][2]["gap_seqs"] is None and result["repair"][2]["recovery_s"] is None


@mark.parametrize("outcome", ["recover", "uninterrupted"])
@mark.parametrize("phase, first_delayed", [("fault", 31), ("fault", 60), ("repair", 81), ("repair", 110)])
def test_unobserved_time_cannot_prove_continuous_forwarding(outcome, phase, first_delayed):
    probes = parse_ping(ping_log(140), DST, 0.0)
    for p in probes[first_delayed - 1:]:
        p.sent_monotonic += 5
    repair = 12.95 if phase == "fault" else 7.95
    at = marks(start=0, inject=2.95, injected=3.0, repair=repair, stop=19.0)
    ok, _, seen = assess(probes, at, outcome)[phase]
    assert not ok and seen["lost"] == 0 and seen["tail_streak"] >= 20
    assert seen["gap_seqs"] is None and seen["recovery_s"] is None
    assert seen["probe_gap"]["duration_s"] == approx(5.1)


@mark.parametrize("gap", [1.0, 1.0001])
def test_sampling_limit_spans_injection_and_includes_the_exact_deadline(gap):
    probes = parse_ping(ping_log(130), DST, 0.0)
    for index, p in enumerate(probes[30:]):
        p.sent_monotonic = probes[29].sent_monotonic + gap + index * SEND_INTERVAL_S
    at = marks(start=0, inject=3.4, injected=3.5, repair=8.0, stop=14.0)
    ok, _, seen = assess(probes, at, "recover")["fault"]
    assert ok == (gap == 1.0)
    assert seen["recovery_s"] is None


def test_an_early_last_probe_cannot_prove_the_end_of_repair():
    at = marks(start=0, inject=2.95, injected=3.0, repair=7.95, stop=16.0)
    ok, _, seen = assess(parse_ping(ping_log(120), DST, 0.0), at, "recover")["repair"]
    assert not ok and seen["probe_gap"]["duration_s"] == approx(4.1)


def test_an_arp_pause_during_deliberate_outage_keeps_the_repair_clock():
    probes = parse_ping(ping_log(140, lost=range(31, 86)), DST, 0.0)
    for p in probes[50:]:
        p.sent_monotonic += 2.5
    at = marks(start=0, inject=2.95, injected=3.0, repair=10.45, stop=16.55)
    result = assess(probes, at, "outage")
    assert all(ok for ok, _, _ in result.values())
    assert result["repair"][2]["recovery_s"] == approx(0.5506)


def test_recover_fails_when_loss_outlasts_the_bound_or_traffic_is_not_sustained():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=9.95, stop=15.05)
    slow = parse_ping(ping_log(150, lost=range(31, 70)), DST, 0.0)
    ok, _, observed = assess(slow, at, "recover")["fault"]
    assert not ok and observed["recovery_s"] > 3.0
    flapping = parse_ping(ping_log(150, lost=(35, 95)), DST, 0.0)
    ok, _, observed = assess(flapping, at, "recover")["fault"]
    assert not ok and observed["tail_streak"] == 5


def test_recover_bounds_loss_after_repair_like_loss_after_injection():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=50.05)
    result = assess(parse_ping(ping_log(500, lost=range(81, 481)), DST, 0.0), at, "recover")
    ok, expected, observed = result["repair"]
    assert result["fault"][0] and not ok
    assert expected["recovery_bound_s"] == 3.0 and not expected["lossless"]
    assert observed["lost"] == 400 and observed["recovery_s"] == approx(40.051, abs=0.002)


def test_recover_repair_bound_admits_2_95_s_and_rejects_3_05_s():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=15.05)
    ok, _, observed = assess(parse_ping(ping_log(150, lost=range(81, 110)), DST, 0.0), at, "recover")["repair"]
    assert ok and observed["recovery_s"] == approx(2.951, abs=0.002)
    ok, _, observed = assess(parse_ping(ping_log(150, lost=range(81, 111)), DST, 0.0), at, "recover")["repair"]
    assert not ok and observed["recovery_s"] == approx(3.051, abs=0.002)


@mark.parametrize("phase", ["fault", "repair"])
@mark.parametrize("delay", [2.9999, 3.0, 3.0001])
def test_recovery_limit_uses_the_reply_before_rounding(phase, delay):
    first = 6.0006
    at = marks(start=0.0004, inject=first - delay, injected=3.02, repair=9.95, stop=15.05)
    if phase == "repair":
        at = marks(start=0.0004, inject=2.5, injected=2.6, repair=first - delay, stop=15.05)
    probes = parse_ping(ping_log(150, lost=range(32, 61)), DST, 0.0)
    ok, _, observed = assess(probes, at, "recover")[phase]
    assert observed["recovered"]["seq"] == 61
    assert ok == (delay <= 3.0)
    assert observed["recovery_s"] == approx(delay, abs=1e-9)


@mark.parametrize("delay", [0.386195898, 59.9999, 60.0001])
def test_outage_recovery_keeps_the_elapsed_time_from_repair(delay):
    at = marks(start=0.00016, inject=2.95, injected=3.02, repair=68.0006 - delay, stop=71.05)
    probes = parse_ping(ping_log(710, lost=range(31, 681)), DST, 0.0)
    ok, _, observed = assess(probes, at, "outage")["repair"]
    assert observed["recovered"]["seq"] == 681
    assert ok == (delay <= 60.0)
    assert observed["recovery_s"] == approx(delay, abs=1e-9)


def test_uninterrupted_fails_on_any_loss_after_repair():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=12.05)
    ok, expected, observed = assess(parse_ping(ping_log(120, lost=(85,)), DST, 0.0), at, "uninterrupted")["repair"]
    assert not ok and expected["lossless"] and observed["lost_seqs"] == [[85, 85]]


def test_late_reply_counts_as_lost():
    probes = parse_ping(ping_log(120, late=(40,)), DST, 0.0)
    ok, _, observed = assess(probes, marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=12.05),
                             "uninterrupted")["fault"]
    assert not ok and observed["late"] == 1 and observed["lost_seqs"] == [[40, 40]]


def test_outage_needs_silence_until_repair_then_recovery_measured_from_repair():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=14.05)
    result = assess(parse_ping(ping_log(140, lost=range(31, 86)), DST, 0.0), at, "outage")
    assert all(ok for ok, _, _ in result.values())
    assert result["fault"][2]["dark"]["probes"] == 39 and result["fault"][2]["dark"]["replied"] == 0
    assert result["repair"][2]["recovered"]["seq"] == 86
    assert result["repair"][2]["recovery_s"] == approx(0.551, abs=0.002)

    leaky = parse_ping(ping_log(140, lost=[s for s in range(31, 86) if s != 60]), DST, 0.0)
    ok, _, observed = assess(leaky, at, "outage")["fault"]
    assert not ok and observed["dark"]["replied"] == 1 and "late_before_repair" not in observed["dark"]


@mark.parametrize("offset", [-0.0001, 0.0, 0.0001])
def test_replies_to_outstanding_requests_only_disprove_silence_before_repair(offset):
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=14.05)
    probes = parse_ping(ping_log(140, lost=range(31, 77)), DST, 0.0)
    for probe in probes[76:80]:
        probe.rtt_s = at["repair"] + offset - probe.sent_monotonic
    result = assess(probes, at, "outage")
    passed, _, fault = result["fault"]
    assert fault["replied"] == 4 and fault["lost_seqs"] == [[31, 76]]
    if offset < 0:
        assert not passed and fault["dark"]["replied"] == 4
        return
    assert passed and fault["dark"]["replied"] == 0
    assert fault["dark"]["lost_seqs"] == [[42, 76]]
    assert fault["replied_after_repair"] == [[77, 80]] and fault["recovered"] is None
    ok, _, repair = result["repair"]
    assert ok and repair["recovered"]["seq"] == 81
    assert repair["recovery_s"] == approx(0.0506)
    assert not assess(probes, at, "outage", source_capture=True)["fault"][0]


def test_unresolved_requests_do_not_contribute_to_the_three_required_outage_losses():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=4.35, stop=10.05)
    probes = parse_ping(ping_log(100, lost=range(31, 44)), DST, 0.0)
    probes[43].rtt_s = 0.2
    ok, _, fault = assess(probes, at, "outage")["fault"]
    assert not ok and fault["dark"]["lost"] == 2
    assert fault["replied_after_repair"] == [[44, 44]]


def test_outage_fails_on_a_late_reply_received_before_repair_but_not_after():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=14.05)

    def fault(late):
        log = ping_log(140, lost=[s for s in range(31, 86) if s not in late], late=late)
        ok, _, observed = assess(parse_ping(log, DST, 0.0), at, "outage")["fault"]
        return ok, observed["dark"]

    ok, dark = fault(late=(64,))
    assert not ok and dark["replied"] == 0 and dark["late"] == dark["late_before_repair"] == 1
    ok, dark = fault(late=(10, 66, 77, 78, 79, 80))
    assert ok and dark["late"] == 5 and dark["late_before_repair"] == 0
    assert dark["replied"] == 0 and dark["lost"] == 39 and dark["lost_seqs"] == [[42, 80]]


def test_windows_with_errors_report_the_first_error_from_each_source_in_arrival_order():
    clock = 1797589000.0
    host, net = "Destination Host Unreachable", "Destination Net Unreachable"
    errors = [(2.312, "192.168.10.1", 23, host), (2.33, "192.168.10.1", 23, net), (2.415, "192.168.10.1", 24, host),
              (2.519, "10.1.0.0", 25, host), (2.623, "10.1.0.0", 26, host), (5.5, "10.1.0.0", 24, host)]
    log = with_errors(ping_log(100, lost=range(23, 64), t0=clock + 100.0),
                      [(clock + 100.0 + at, src, seq, msg) for at, src, seq, msg in errors])
    result = assess(parse_ping(log, DST, clock), marks(start=0.0, inject=2.15, injected=2.2, repair=6.25, stop=10.05), "outage")
    assert all(ok for ok, _, _ in result.values())
    fault = result["fault"][2]
    assert fault["errors"] == 4 and list(fault["first_error_by_source"].items()) == [
        ("192.168.10.1", {"seq": 23, "sent_s": 2.2, "at_s": 2.312, "msg": host}),
        ("10.1.0.0", {"seq": 25, "sent_s": 2.4, "at_s": 2.519, "msg": host}),
    ]
    assert [name for name, (_, _, observed) in result.items() if "first_error_by_source" in observed] == ["fault"]
    assert fault["dark"]["errors"] == 0 and "first_error_by_source" not in fault["dark"]


def test_outage_keeps_the_restore_bound_after_repair():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=25.05)
    ok, expected, observed = assess(parse_ping(ping_log(250, lost=range(31, 181)), DST, 0.0), at, "outage")["repair"]
    assert ok and expected["recovery_bound_s"] == 60.0 and observed["recovery_s"] == approx(10.051, abs=0.002)
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=72.05)
    ok, _, observed = assess(parse_ping(ping_log(720, lost=range(31, 691)), DST, 0.0), at, "outage")["repair"]
    assert not ok and observed["recovery_s"] == approx(61.051, abs=0.002)


def test_gap_on_window_boundaries_keeps_last_reply_and_recovery_streak():
    lost = range(36, 63)
    first_lost = (lost.start - 1) * SEND_INTERVAL_S
    first_reply = (lost.stop - 1) * SEND_INTERVAL_S
    at = marks(start=0.0, inject=first_lost - SEND_INTERVAL_S / 2, injected=first_lost,
               repair=first_reply - SEND_INTERVAL_S / 2, stop=10.05)
    result = assess(parse_ping(ping_log(100, lost=lost), DST, 0.0), at, "outage")
    assert all(ok for ok, _, _ in result.values())
    fault, repair = result["fault"][2], result["repair"][2]
    assert fault["gap_seqs"] == [36, 62] and fault["last_ok_before_gap"]["seq"] == 35
    assert fault["last_ok_before_gap"]["reply_s"] == approx(3.4006, abs=0.002)
    assert repair["lost"] == 0 and repair["gap_seqs"] == [36, 62]
    assert repair["last_ok_before_gap"]["seq"] == 35 and repair["recovered"]["seq"] == 63
    assert repair["recovery_s"] == approx(0.051, abs=0.002)


def test_unstable_baseline_and_clock_drift_fail():
    probes = parse_ping(ping_log(40, lost=(25,)), DST, 0.0)
    result = assess(probes, {"start": 100.0, "inject": 102.65, "stop": 103.95, "drift": 0.2}, "recover")
    assert not result["baseline"][0] and result["baseline"][2]["tail_streak"] == 2
    assert not result["clock"][0] and "fault" not in result


def test_streams_ending_before_injection_or_repair_fail_the_windows_they_miss():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=12.05)
    result = assess(parse_ping(ping_log(29), DST, 0.0), at, "recover")
    assert result["baseline"][0] and not result["fault"][0] and not result["repair"][0]
    assert result["fault"][2]["probes"] == 0 and result["fault"][2]["recovery_s"] is None
    result = assess(parse_ping(ping_log(75), DST, 0.0), at, "recover")
    assert result["fault"][0] and not result["repair"][0] and result["repair"][2]["probes"] == 0
    result = assess(parse_ping(ping_log(75, lost=range(31, 76)), DST, 0.0), at, "outage")
    assert result["fault"][0] and not result["repair"][0] and result["repair"][2]["gap_seqs"] == [31, 75]


def test_unreported_probes_count_as_lost_after_repair():
    text = "".join(line for line in ping_log(150).splitlines(keepends=True)
                   if not any(f"icmp_seq={seq} " in line for seq in range(81, 121)))
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=15.05)
    ok, _, observed = assess(parse_ping(text, DST, 0.0), at, "recover")["repair"]
    assert not ok and observed["lost_seqs"] == [[81, 120]] and observed["estimated_sends"] == 40


def test_drifted_or_unmeasured_clock_fails_even_when_every_window_passes():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=12.05)
    probes = parse_ping(ping_log(120), DST, 0.0)
    for clock in (at | {"drift": 0.2}, at | {"drift": -1}, {k: v for k, v in at.items() if k != "drift"}):
        assert [name for name, (ok, _, _) in assess(probes, clock, "recover").items() if not ok] == ["clock"]


def test_unknown_outcome_is_rejected():
    with raises(ValueError, match="recovr"):
        assess(parse_ping(ping_log(40), DST, 0.0), marks(start=0.0, stop=4.05), "recovr")


class FakeRun:
    def __init__(self):
        self.calls = []

    def container(self, node):
        return f"clab-t-{node}"

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, *argv))
        return ""


class FakeProcess:
    def __init__(self, argv, stdout, text, code):
        self.argv, self.returncode = argv, code
        stdout.write(text.encode())
        stdout.flush()

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode


def spawn(monkeypatch, text, code):
    started = []

    def popen(argv, stdout=None, **_):
        started.append(FakeProcess(argv, stdout, text, code))
        return started[-1]

    monkeypatch.setattr(fault_probe.subprocess, "Popen", popen)
    return started


def test_ping_reports_exit_and_counts_or_none_without_statistics(tmp_path, monkeypatch):
    argv = ["ping", "-n", "-c", "3", "-I", "10.254.0.11", DST]
    started = spawn(monkeypatch, "3 packets transmitted, 2 received, 33% packet loss\n", 1)
    assert ping(FakeRun(), "leaf1", argv, tmp_path / "pinned.txt") == {"exit": 1, "transmitted": 3, "received": 2}
    assert started[0].argv == ["docker", "exec", "clab-t-leaf1", *argv]
    assert "2 received" in (tmp_path / "pinned.txt").read_text()
    spawn(monkeypatch, "Error response from daemon: No such container\n", 1)
    assert ping(FakeRun(), "leaf1", argv, tmp_path / "gone.txt") == {"exit": 1, "transmitted": None, "received": None}


def test_stream_sends_the_requested_payload_and_path_mtu_mode(tmp_path, monkeypatch):
    started = spawn(monkeypatch, "pid 7\n", None)
    Stream(FakeRun(), "hosta", "192.168.10.11", "192.168.10.12", tmp_path / "small.log")
    Stream(FakeRun(), "hosta", "192.168.10.11", "192.168.10.12", tmp_path / "large.log", payload=1472, pmtu="probe")
    small, large = (p.argv[p.argv.index("ping"):] for p in started)
    assert small[small.index("-s"):] == ["-s", "120", "-c", "3000", "-I", "192.168.10.11", "192.168.10.12"]
    assert large[large.index("-s"):] == ["-s", "1472", "-M", "probe", "-c", "3000", "-I", "192.168.10.11", "192.168.10.12"]


def test_stop_records_a_ping_that_exited_before_it_was_stopped(tmp_path, monkeypatch):
    run = FakeRun()
    spawn(monkeypatch, "pid 7\n", 1)
    ended = Stream(run, "leaf1", "10.254.0.11", DST, tmp_path / "ended.log")
    ended.stop()
    assert ended.exited_early == 1 and run.calls == []
    spawn(monkeypatch, "pid 7\n", None)
    running = Stream(run, "leaf1", "10.254.0.11", DST, tmp_path / "running.log")
    running.stop()
    assert running.exited_early is None and run.calls == [("leaf1", "kill", "-INT", "7")]
    assert ended.marks["stop"] <= running.marks["stop"] and "drift" in running.marks


def test_stream_binds_overlapping_sources_to_their_nodes_with_distinct_patterns(tmp_path, monkeypatch):
    started = spawn(monkeypatch, "pid 7\n", None)
    for node, pattern in (("hosta", "aa"), ("hostc", "cc")):
        Stream(FakeRun(), node, "192.168.10.11", "192.168.20.12", tmp_path / f"{node}.log", pattern=pattern)
    for process, node, pattern in zip(started, ("hosta", "hostc"), ("aa", "cc")):
        assert process.argv[2] == f"clab-t-{node}"
        assert process.argv[process.argv.index("-p") + 1] == pattern
        assert process.argv[-3:] == ["-I", "192.168.10.11", "192.168.20.12"]


def test_stream_selects_distinct_echo_identifiers_to_exercise_the_bond(tmp_path, monkeypatch):
    started = spawn(monkeypatch, "pid 7\n", None)
    for ident in (1110, 1112):
        Stream(FakeRun(), "hostb", "192.168.10.12", "192.168.10.11", tmp_path / f"{ident}.log", identifier=ident)
    assert [p.argv[p.argv.index("-e") + 1] for p in started] == ["1110", "1112"]
    for p in started:
        assert p.argv[-3:] == ["-I", "192.168.10.12", "192.168.10.11"]

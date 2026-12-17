from pytest import approx

from scripts.fault_probe import REPLY_DEADLINE, assess, parse_ping, tail_streak

DST = "10.254.0.12"


def ping_log(last, lost=(), late=(), dup=(), t0=100.0):
    """iputils `ping -n -D -O` output where seq n leaves at t0 + (n - 1) * 0.1 and replies take 0.6 ms."""
    lines = [f"PING {DST} ({DST}) from 10.254.0.11 : 120(148) bytes of data."]
    for seq in range(1, last + 1):
        sent = t0 + (seq - 1) * 0.1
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
    probes = parse_ping(text, DST, offset=40.0)
    assert [p.seq for p in probes] == [1, 2, 3, 4, 5, 6, 7]
    assert [p.ok for p in probes] == [True, True, False, False, False, True, False]
    assert probes[1].dups == 1 and probes[3].error == "Destination Net Unreachable"
    sent = [p.sent for p in probes]
    assert sent == approx([60.0, 60.1, 60.2, 60.3, 60.5, 60.6, 60.7])
    assert [p.estimated for p in probes] == [False, False, True, False, False, False, True]


def test_tail_streak_skips_probes_still_in_flight_but_not_lost_ones():
    probes = parse_ping(ping_log(30, lost=(10, 30)), DST, 0.0)
    now = probes[-1].sent + 0.01
    assert tail_streak(probes, since=100.0, now=now) == 19
    assert tail_streak(probes, since=100.0, now=now + REPLY_DEADLINE) == 0
    assert tail_streak(probes, since=101.45, now=now) == 14


def test_recover_reports_gap_recovery_and_sustained_traffic():
    probes = parse_ping(ping_log(120, lost=range(31, 36), dup=(50,)), DST, 0.0)
    result = assess(probes, marks(start=0.0, inject=2.95, injected=3.02, repair=7.95, stop=12.05), "recover")
    assert all(ok for ok, _, _ in result.values())
    fault = result["fault"][2]
    assert fault["lost"] == 5 and fault["lost_seqs"] == [[31, 35]] and fault["duplicates"] == 1
    assert fault["last_ok_before_gap"]["seq"] == 30 and fault["recovered"]["seq"] == 36
    assert fault["recovery_s"] == approx(0.551, abs=0.002)
    assert result["repair"][2]["lost"] == 0 and result["repair"][2]["recovery_s"] == 0.0


def test_recover_fails_when_loss_outlasts_the_bound_or_traffic_is_not_sustained():
    at = marks(start=0.0, inject=2.95, injected=3.02, repair=9.95, stop=15.05)
    slow = parse_ping(ping_log(150, lost=range(31, 70)), DST, 0.0)
    ok, _, observed = assess(slow, at, "recover")["fault"]
    assert not ok and observed["recovery_s"] > 3.0
    flapping = parse_ping(ping_log(150, lost=(35, 95)), DST, 0.0)
    ok, _, observed = assess(flapping, at, "recover")["fault"]
    assert not ok and observed["tail_streak"] == 5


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
    assert not ok and observed["dark"]["replied"] == 1


def test_gap_on_window_boundaries_keeps_last_reply_and_recovery_streak():
    # Loss starts with the first probe after injection and ends with the last probe before repair.
    at = marks(start=0.0, inject=3.45, injected=3.5, repair=6.15, stop=10.05)
    result = assess(parse_ping(ping_log(100, lost=range(36, 63)), DST, 0.0), at, "outage")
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

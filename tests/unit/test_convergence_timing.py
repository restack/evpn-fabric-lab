from copy import deepcopy

import pytest

from scripts.convergence import Flow
from scripts.convergence_timing import assess, contract

PROBE = Flow("hosta", "192.168.10.11", "hostb", "192.168.20.12", "aa", "recover")


def records(missing=()):
    out = ["PATTERN: 0xaa", "PING 192.168.20.12 (192.168.20.12) from 192.168.10.11 : 120(148) bytes of data."]
    paths = []
    for seq in range(1, 181):
        sent = 100 + seq / 10
        path = {"seq": seq, "sent_s": sent, "replies_s": []}
        if seq not in missing:
            path["replies_s"] = [sent + 0.001]
            out.append(f"[{sent + 900.002:.6f}] 128 bytes from 192.168.20.12: icmp_seq={seq} ttl=62 time=1.3 ms")
        paths.append(path)
    out.append(f"180 packets transmitted, {180 - len(missing)} received, 0% packet loss")
    timing = {"marks": {"start": 100.0, "inject": 103.06, "injected": 103.09, "repair": 114.0, "repaired": 114.1,
                        "stop": 118.04, "drift": 0.0}, "expect": "recover", "wall_minus_monotonic_s": 900.0}
    return "\n".join(out), paths, timing


def test_zero_loss_is_distinct_from_a_measured_duration():
    results, problems = assess(*records(), PROBE, "active-uplink-down")
    assert not problems
    assert all(r[0] for r in results.values())
    assert results["fault"][2]["recovery_s"] is None
    assert results["fault"][2]["lost"] == 0
    assert "pcap" in results["fault"][1]["send_times"]


def test_from_wire_clock_and_before_injection_contract():
    args = records(range(31, 115))
    expected = contract(PROBE, "silent-link")
    results, problems = assess(*args, PROBE, "silent-link")
    assert not problems
    ok, rule, window = results["fault"]
    assert ok and rule["recovery_bound_s"] == expected["fault_bound_s"] == 15
    assert window["recovery_s"] == pytest.approx(111.501 - 103.06)
    assert window["last_ok_before_gap"]["seq"] == 30
    assert window["recovered"]["seq"] == 115
    assert window["estimated_sends"] == 0
    assert window["lost_seqs"] == [[31, 114]]
    assert not assess(*args, PROBE, "spine-down")[0]["fault"][0]


def test_recovery_after_outage_is_timed_from_repair():
    text, paths, timing = records(range(31, 145))
    flow = Flow(PROBE.node, PROBE.src, PROBE.target, PROBE.dst, "aa", "outage")
    timing["expect"] = "outage"
    results, problems = assess(text, paths, timing, flow, "vtep-down")
    assert not problems and all(r[0] for r in results.values())
    assert results["repair"][2]["recovery_s"] == pytest.approx(0.501)
    assert results["repair"][1]["recovery_bound_s"] == 60
    assert results["repair"][2]["last_ok_before_gap"]["seq"] == 30
    assert "recovery_s" not in results["fault"][2]


@pytest.mark.parametrize("damage", [
    "stats", "log", "count", "clock", "request", "reply", "late", "duplicate", "outcome", "silence", "pending", "order",
])
def test_nothing_can_remove_or_retime_a_probe_without_failing_a_check(damage):
    text, paths, timing = records()
    match damage:
        case "stats":
            text = text.split("180 packets")[0]
        case "log":
            text = text.replace("icmp_seq=42 ", "icmp_seq=43 ")
        case "count":
            text = text.replace("180 received", "179 received")
        case "clock":
            timing["wall_minus_monotonic_s"] += 1
        case "request":
            paths.pop()
        case "reply":
            paths[2]["replies_s"] = []
        case "late":
            paths[10]["replies_s"][0] += 2.0
        case "duplicate":
            paths[30]["replies_s"] *= 2
        case "outcome":
            timing["expect"] = "outage"
        case "silence":
            timing["marks"]["start"] -= 5
        case "pending":
            text, paths, timing = records([180])
        case "order":
            timing["marks"]["injected"] = 115
    results, problems = assess(text, deepcopy(paths), timing, PROBE, "active-uplink-down")
    assert problems or not all(r[0] for r in results.values())


@pytest.mark.parametrize("original,replacement", [
    ("time=1.3", "time=1500.0"), ("128 bytes", "1480 bytes"),
    ("PATTERN: 0xaa", "PATTERN: 0xcc"), ("120(148)", "1472(1500)"),
    ("from 192.168.10.11", "from 192.168.10.10"),
])
def test_flow_description_and_sends_must_also_match_the_wire(original, replacement):
    text, paths, marks = records()
    _, problems = assess(text.replace(original, replacement), paths, marks, PROBE, "active-uplink-down")
    assert problems


def test_streak_must_arrive_before_the_repair_command():
    text, paths, timing = records([32])
    timing["marks"].update(repair=105.21, repaired=105.3)
    paths[51]["replies_s"] = [105.26]
    text = text.replace("[1005.202000] 128 bytes from 192.168.20.12: icmp_seq=52 ttl=62 time=1.3",
                        "[1005.261000] 128 bytes from 192.168.20.12: icmp_seq=52 ttl=62 time=60.0")
    result, issues = assess(text, paths, timing, PROBE, "active-uplink-down")
    assert not issues
    assert not result["fault"][0]
    assert result["fault"][2]["tail_streak"] == 19

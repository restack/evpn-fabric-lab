from types import SimpleNamespace

import pytest

from scripts import kube_probe as probe

RUN = SimpleNamespace(name="efl-k8-test", manifest={"nodes": {"client": {"ip": "203.0.113.2"}}})
FIRST = "efl-k8-test-worker"
SECOND = FIRST + "2"


def sample(seq, backend):
    start = (seq - 1) * 0.5
    return {
        "seq": seq, "nonce": str(seq), "start_s": start, "end_s": start + 0.05, "exit": 0 if backend else 7,
        "body": backend or "", "src": "203.0.113.2", "status": 200 if backend else 0,
    }


def change(name, backend, start, uninterrupted=False):
    return {"name": name, "backend": backend, "uninterrupted": uninterrupted, "start_s": start, "end_s": start + 0.1}


@pytest.fixture
def withdrawal():
    replies = [FIRST] * 4 + [None] * 6 + [FIRST] * 3
    samples = [sample(i, worker) for i, worker in enumerate(replies, 1)]
    stages = [change("baseline", FIRST, 0, True), change("local-zero", None, 1.75), change("local-return", FIRST, 4.25)]
    return samples, stages


def test_outage_counts_failed_connections_and_times_recovery_from_repair(withdrawal):
    _, outage, repair = probe.assess(RUN, *withdrawal)
    assert outage["last_before_gap"] == 4
    assert outage["first_stable"] == 5
    assert outage["lost"] == [5, 6, 7, 8, 9]
    assert repair["lost"] == [10]
    assert repair["first_stable"] == 11
    assert repair["first_stable_s"] == pytest.approx(0.8)


def test_a_move_tracks_response_identity_even_with_no_lost_requests():
    samples = [sample(i, FIRST if i < 7 else SECOND) for i in range(1, 10)]
    changes = [change("baseline", FIRST, 0, True), change("local-leaf2", SECOND, 1.8)]
    _, moved = probe.assess(RUN, samples, changes)
    assert moved["lost"] == [] and moved["last_before_gap"] is None
    assert moved["first_stable"] == 7
    assert moved["first_stable_s"] == pytest.approx(1.25)


@pytest.mark.parametrize("damage", [
    "no-baseline", "invalid-time", "stale", "duplicate", "early", "short", "during", "management",
    "timeout", "no-recovery", "wrong-backend", "docker", "http-error", "late", "missed-deadline",
])
def test_incomplete_or_misleading_windows_fail_closed(withdrawal, damage):
    samples, stages = withdrawal
    match damage:
        case "no-baseline":
            samples[0] = sample(1, None)
        case "invalid-time":
            stages[1]["start_s"] = 20
        case "stale":
            samples[-1]["nonce"] = samples[-2]["nonce"]
        case "duplicate":
            samples[2]["seq"] = 2
        case "early":
            samples[1]["start_s"] = 0.4
        case "short":
            samples.pop()
        case "during":
            samples[7] = sample(8, FIRST)
        case "management":
            samples[1]["src"] = "172.25.0.3"
        case "timeout":
            samples[-1] = sample(13, None)
            samples[-1]["exit"] = 28
        case "no-recovery":
            samples[10:] = [sample(i, None) for i in range(11, 14)]
        case "wrong-backend":
            samples[-1]["body"] = SECOND
        case "docker":
            samples[5]["exit"] = 125
        case "http-error":
            samples[5].update(exit=0, status=503)
        case "late":
            samples[-1]["end_s"] += 3
        case "missed-deadline":
            for row in samples[10:]:
                row["start_s"] += probe.BOUND_S
                row["end_s"] += probe.BOUND_S
    with pytest.raises(ValueError):
        probe.assess(RUN, samples, stages)

import pytest

from scripts import convergence_capture, mh_paths
from scripts.multihoming import Segment
from tests.unit.mh_samples import manifest
from tests.unit.test_verify_capture import A, B, echo, tunnel


@pytest.fixture(scope="module")
def segment(tmp_path_factory):
    return Segment(manifest(tmp_path_factory.mktemp("mh")), "member1-down")


def timing():
    return {
        "wall_minus_monotonic_s": 1000.0,
        "marks": {"start": 0, "inject": 1, "injected": 1.1, "repair": 6, "repaired": 6.1, "stop": 10},
    }


def trace(n, at, pe, reply=None, skip=(), ident=1110, remote=B):
    data = bytes([n]) * 16 + bytes.fromhex("a6" if ident == 1110 else "b6") * 104
    packets = []
    for src, dst, kind, member in [(remote, A, 8, pe), (A, remote, 0, reply or pe)]:
        request = kind == 8
        raw = bytearray(echo(src, dst, kind, seq=n, data=data))
        raw[38:40] = ident.to_bytes(2, "big")
        ends = ["10.254.0.14", f"10.254.0.1{member}"]
        vx = tunnel(bytes(raw), *ends if request else ends[::-1])
        path = [("hostb-eth1", bytes(raw)), ("leaf3-eth2", vx), (f"leaf{member}-eth1", vx),
                (f"hosta-eth{member}", bytes(raw)), ("hosta-bond0", bytes(raw))]
        for name, packet in path if request else reversed(path):
            if len(packets) not in skip:
                packets.append((name, (at + 1000.0 + len(packets) * .00001, packet)))
            else:
                packets.append(None)
    return [row for row in packets if row]


def replay(segment, monkeypatch, tmp_path, packets):
    def stub(path, *, live=False):
        return [event for name, event in packets if name == path.stem]
    monkeypatch.setattr(convergence_capture, "records", stub)
    return mh_paths.replay(segment, tmp_path, "probe", timing())


def test_recovery_and_control_are_both_subject_to_the_fault(segment):
    pair = mh_paths.flows(segment)
    assert {k: f.expect for k, f in pair.items()} == {"probe": "recover", "control": "recover"}
    assert [f.pattern for f in pair.values()] == ["a6", "b6"]
    assert all((f.node, f.src, f.dst) == ("hostb", B["ip"], A["ip"]) for f in pair.values())
    assert {f.expect for f in mh_paths.flows(Segment(segment.manifest, "df-preference")).values()} == {"uninterrupted"}


def test_one_lost_sequence_is_not_invented_or_discarded(segment, monkeypatch, tmp_path):
    rows = replay(segment, monkeypatch, tmp_path,
                  trace(1, .9, 1, 2) + trace(2, 1.01, 1)[:3] + trace(3, 1.11, 2) + trace(1, .95, 1, 1, ident=1112))
    assert [r["seq"] for r in rows] == [1, 2, 3]
    assert rows[1]["sent_s"] == pytest.approx(1.01)
    assert rows[1]["replies_s"] == [] and rows[1]["request"] is None
    assert rows[0]["request"] == "eth1" and rows[0]["reply"] == "eth2"
    assert rows[2]["replies_s"] == pytest.approx([1.11009])


@pytest.mark.parametrize("step", range(10))
def test_any_copy_of_a_successful_echo_is_required_once(step, segment, monkeypatch, tmp_path):
    rows = trace(1, .9, 1)
    with pytest.raises(ValueError):
        replay(segment, monkeypatch, tmp_path, rows + [rows[step]])
    if step != 9:
        with pytest.raises(ValueError):
            replay(segment, monkeypatch, tmp_path, trace(1, .9, 1, skip={step}))


@pytest.mark.parametrize("step,offset", [(2, 48), (1, 29), (3, 0), (4, 43), (6, 55), (7, 98), (9, 38), (8, 96)])
def test_exact_vni_endpoints_member_and_reply_payload(step, offset, segment, monkeypatch, tmp_path):
    packets = trace(1, .9, 1)
    name, (stamp, raw) = packets[step]
    altered = bytearray(raw)
    altered[offset] ^= 2
    packets[step] = (name, (stamp, bytes(altered)))
    with pytest.raises(ValueError):
        replay(segment, monkeypatch, tmp_path, packets)


def test_egress_only_on_the_surviving_member_in_the_stable_window(segment, monkeypatch, tmp_path):
    with pytest.raises(ValueError):
        replay(segment, monkeypatch, tmp_path, trace(1, 5, 2, 1))


def test_unequal_member_selection_before_and_after_change(segment):
    def path(member):
        return [{"sent_s": tx, "replies_s": [tx + .0001], "reply": port}
                for start, port in [(0, member), (5, "eth2"), (9, member)] for tx in (start+.1, start+.2, start+.3)]
    rows = {"probe": path("eth1"), "control": path("eth2")}
    result = mh_paths.coverage(segment, rows, timing())
    assert result == {"before": ["eth1", "eth2"], "during": ["eth2"], "after": ["eth1", "eth2"]}
    rows["control"] = path("eth1")
    with pytest.raises(ValueError):
        mh_paths.coverage(segment, rows, timing())


@pytest.fixture
def two_sources(segment):
    fabric = segment.manifest
    mh = {**fabric["multihoming"], "control_ip": "192.168.10.24", "dataplane": "native"}
    return Segment({**fabric, "multihoming": mh}, "member1-down")


@pytest.mark.parametrize("request_member", [1, 2])
def test_confirm_both_directions_before_injection(two_sources, tmp_path, monkeypatch, request_member):
    packets = []
    remote = {**B, "ip": "192.168.10.24"}
    assert mh_paths.flows(two_sources)["control"].src == remote["ip"]
    for seq in (1, 2, 3):
        packets.extend(trace(seq, seq / 10, 1))
        packets.extend(trace(seq, seq / 10, request_member, 2, ident=1112, remote=remote))
    monkeypatch.setattr(convergence_capture, "records",
                        lambda p, live: [event for n, event in packets if n == p.stem])
    if request_member == 1:
        with pytest.raises(ValueError, match="request"):
            mh_paths.selection(two_sources, tmp_path)
    else:
        assert mh_paths.selection(two_sources, tmp_path) == {"probe": "eth1", "control": "eth2"}


@pytest.mark.parametrize("phase", ["before", "during", "after"])
def test_replay_checks_request_members_even_with_healthy_replies(two_sources, phase):
    def path(member):
        return [{"sent_s": start + t, "replies_s": [start + t + .001], "reply": port, "request": port}
                for start, port in [(0, member), (5, "eth2"), (9, member)] for t in (.1, .2, .3)]
    rows = {"probe": path("eth1"), "control": path("eth2")}
    assert mh_paths.coverage(two_sources, rows, timing())["during"] == ["eth2"]
    index = {"before": 0, "during": 3, "after": 6}[phase]
    for row in rows["control"][index:index + 3]:
        row["request"] = "eth1"
    with pytest.raises(ValueError, match="request"):
        mh_paths.coverage(two_sources, rows, timing())


@pytest.mark.parametrize("bad", [None, "wrong member", "repeated sequence", "payload"])
def test_confirmation_needs_two_consecutive_member_tails_before_changing_a_link(segment, monkeypatch, tmp_path, bad):
    packets = []
    for seq in [1, 2, 3]:
        packets += trace(seq, .1 * seq, 1)
        index = 1 if bad == "repeated sequence" and seq == 2 else seq
        packets += trace(index, .1 * seq, 1, 1 if bad == "wrong member" else 2, ident=1112)
    if bad == "payload":
        packets = [(n, (t, raw[:-1] + b"x")) for n, (t, raw) in packets]
    monkeypatch.setattr(convergence_capture, "records",
                        lambda p, live: [event for n, event in packets if n == p.stem])
    if bad:
        with pytest.raises(ValueError):
            mh_paths.selection(segment, tmp_path)
    else:
        assert mh_paths.selection(segment, tmp_path) == {"probe": "eth1", "control": "eth2"}

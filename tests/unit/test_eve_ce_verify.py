import pytest
from test_verify_ce import ACCEPTED, B, BORDER_SUMMARY, RECEIVED, TO_CE, data, responses, text
from test_verify_ce import APPROVED as APPROVED_NET
from test_verify_ce import REJECTED as REJECTED_NET
from test_verify_irb_routes import routed
from test_verify_irb_wire import B_EXTERNAL, B_HOSTS, feed, mac, patch
import test_verify_irb_wire as wire
from test_verify_irb_wire import REJECTED as PROBE
from test_verify_static import FakeRun

from scripts import eve_ce_verify, verify_irb, verify_irb_routes, verify_irb_wire, verify_overlay, verify_underlay, verify_vrf
from scripts.fault_wire import ACCESS_BPF
from scripts.verify import Session
from scripts.verify_capture import decode_access
from scripts.verify_underlay import PING

lab = wire.lab
CE_TAP, BORDER_TAP = "ce1 eth1", "border1 eth3"
APPROVED_FLOW, PROBE_FLOW = "192.168.10.11 to 203.0.113.1", f"192.168.10.11 to {PROBE}"
CE_SIDE = {("irb.link-mtu", "ce1"), ("ce.session", "ce1"), ("ce.policy", "ce1"), ("ce.originate", "ce1"),
           ("ce.local-ping", "ce1"), ("ce.return", "ce1")}
BORDER_CE = [("ce.session", "border1"), ("ce.policy", "border1"), ("ce.import", "border1"), ("ce.return", "border1")]
LINK_SHOW = ("ip", "-j", "link", "show")


class EveRun(FakeRun):
    """Like the hybrid run: it knows only its own manifest and refuses any other node."""

    def __init__(self, path, replies, manifest):
        super().__init__(path, replies, manifest)
        self.refused = []

    def _deployed(self, node):
        if node not in self.manifest["nodes"]:
            self.refused.append(node)
            raise RuntimeError(f"{node} is not in this deployment")

    def container(self, node):
        self._deployed(node)
        return super().container(node)

    def exec(self, node, *argv, timeout=10):
        self._deployed(node)
        return super().exec(node, *argv, timeout=timeout)


def deployed(manifest, ce="ce1"):
    return {**manifest, "nodes": {name: node for name, node in manifest["nodes"].items() if name != ce},
            "links": [link for link in manifest["links"] if ce not in (link["a"], link["b"])]}


def fabric_replies():
    replies = responses()
    for link in B["links"]:
        for end in ("a", "b"):
            if B["nodes"][link[end]]["role"] in ("spine", "ce"):
                replies.setdefault((link[end], LINK_SHOW), []).append({"ifname": link[f"{end}_if"], "mtu": link["mtu"]})
    for access in B["irb"]["access"].values():
        argv = (*PING, "-I", B["nodes"][access["host"]]["ip"], access["gateway"])
        replies[access["host"], argv] = "3 packets transmitted, 3 received"
    return replies


def session(path, logical, deployment, replies=None):
    path.mkdir()
    run = EveRun(path, fabric_replies() if replies is None else replies, deployment)
    built = Session(run, 0)
    built.manifest = logical
    return built, run


def execute(path, lab, *, eve=True, replies=None, traffic=None):
    lab.answers[PROBE] = {"exit": 1, "transmitted": 3, "received": 0}
    if traffic is None:
        traffic = {tap: frames for tap, frames in B_EXTERNAL.items() if not eve or tap != CE_TAP}
    feed(lab, B_HOSTS, traffic)
    built, run = session(path, B, deployed(B) if eve else B, replies)
    return (eve_ce_verify.checks if eve else verify_irb.checks)(built), run


def pairs(results):
    return [(check["id"], check["node"]) for check in results]


def failed(results):
    return [(check["id"], check["node"]) for check in results if not check["passed"]]


@pytest.fixture
def stages(monkeypatch):
    """Stub the stages that read only fabric nodes; link MTU, priming, CE policy and the wire stay real."""
    seen = []

    def record(name, node):
        seen.append((name, node))
        return {"id": name, "node": node, "passed": True, "expected": None, "observed": None, "evidence": ""}

    monkeypatch.setattr(verify_underlay, "checks", lambda s: [record("underlay", "spine1")])
    monkeypatch.setattr(verify_overlay, "_sessions", lambda s, n: record("evpn", n))
    monkeypatch.setattr(verify_vrf, "checks", lambda s, n: [record("vrf", n)])
    monkeypatch.setattr(verify_irb, "imet", lambda s, n: record("imet", n))
    monkeypatch.setattr(verify_irb, "gateway", lambda s, segment: record("gateway", segment["host"]))
    monkeypatch.setattr(verify_irb, "local_mac", lambda s, n: record("local", n))
    monkeypatch.setattr(verify_irb_routes, "checks", lambda s: [record("routes", "border1")])
    return seen


def test_eve_runs_the_normal_sequence_without_only_the_ce_side(tmp_path, stages, lab):
    normal, _ = execute(tmp_path / "normal", lab, eve=False)
    eve, run = execute(tmp_path / "eve", lab)

    assert failed(normal) == failed(eve) == []
    assert CE_SIDE <= set(pairs(normal)) and ("irb.wire.external", "leaf1") in pairs(normal)
    kept = [("eve.wire.external" if name == "irb.wire.external" else name, node)
            for name, node in pairs(normal) if (name, node) not in CE_SIDE]
    assert pairs(eve) == kept
    assert run.refused == [] and all(node != "ce1" for _, node in stages + pairs(eve))
    assert [tap for tap, _, _ in lab.started].count(CE_TAP) == 1
    ids = pairs(eve)
    assert [node for name, node in ids if name == "irb.link-mtu"] == ["spine1", "spine2"]
    assert max(ids.index(("irb.gateway-ping", host)) for host in ("hosta", "hostb")) < ids.index(("ce.return", "border1"))
    assert [pair for pair in ids if pair[0].startswith("ce.")] == BORDER_CE
    assert ("vrf", "border1") in ids and ("imet", "border1") in ids


def test_the_eve_window_expects_the_normal_observations_minus_the_ce_tap(tmp_path, stages, lab):
    normal, _ = execute(tmp_path / "normal", lab, eve=False)
    eve, _ = execute(tmp_path / "eve", lab)
    full = next(c for c in normal if c["id"] == "irb.wire.external")["expected"]
    cut = next(c for c in eve if c["id"] == "eve.wire.external")
    observed = cut["observed"]

    assert full["taps"].pop(CE_TAP) == ACCESS_BPF
    full["flows"][APPROVED_FLOW]["hops"].pop(CE_TAP)
    full["flows"][APPROVED_FLOW]["echoes"].pop(CE_TAP)
    assert cut["expected"] == full
    border = full["flows"][APPROVED_FLOW]["hops"][BORDER_TAP]
    assert [border[leg]["inner_src_mac"] for leg in ("request", "reply")] == ["02:00:00:00:04:04", "02:00:00:00:04:05"]
    assert observed["flows"][APPROVED_FLOW]["echoes"][BORDER_TAP] == {"request": [1, 2, 3], "reply": [1, 2, 3]}
    assert observed["flows"][PROBE_FLOW]["echoes"] == {"leaf1 eth3": {"request": [1, 2, 3], "reply": []}}
    assert observed["vnis"] == [50001] and observed["leaks"] == [] and observed["unpinned"] == []


@pytest.mark.parametrize(("mutate", "failure"), [
    pytest.param(data("border1", BORDER_SUMMARY, lambda d: d["peers"]["10.1.0.1"].update(state="Active")),
                 ("ce.session", "border1"), id="ebgp-down"),
    pytest.param(text("border1", "  neighbor 10.1.0.1 prefix-list APPROVED in\n", ""),
                 ("ce.policy", "border1"), id="inbound-filter-removed"),
    pytest.param(data("border1", RECEIVED, lambda d: (d["receivedRoutes"].pop(REJECTED_NET),
                                                      d.update(totalPrefixCounter=1))),
                 ("ce.import", "border1"), id="one-advertisement-received"),
    pytest.param(data("border1", ACCEPTED, lambda d: d["routes"].update({REJECTED_NET: d["routes"][APPROVED_NET]})),
                 ("ce.import", "border1"), id="rejected-accepted"),
    pytest.param(data("border1", TO_CE, lambda d: d.update(
                     totalPrefixCounter=2, advertisedRoutes={**d["advertisedRoutes"], "192.168.20.12/32": {}})),
                 ("ce.return", "border1"), id="hostb-returned"),
])
def test_a_broken_border_fails_its_check_and_holds_back_the_capture(tmp_path, stages, lab, mutate, failure):
    replies = fabric_replies()
    mutate(replies)

    results, run = execute(tmp_path / "eve", lab, replies=replies)

    assert failed(results) == [failure]
    assert lab.started == [] and run.refused == []


def without_replies(traffic):
    traffic[BORDER_TAP] = [f for f in traffic[BORDER_TAP] if decode_access(f).get("kind") != "icmp-echo-reply"]


def foreign_ce_mac(traffic):
    frames = traffic[BORDER_TAP]
    index = next(i for i, f in enumerate(frames) if decode_access(f).get("kind") == "icmp-echo-reply")
    frames[index] = patch(frames[index], 6, mac("02:00:00:00:04:99"))


def leaked(traffic):
    traffic[BORDER_TAP].append(next(f for f in traffic["leaf1 eth3"] if decode_access(f).get("inner_dst") == PROBE))


@pytest.mark.parametrize("fault", [without_replies, foreign_ce_mac, leaked])
def test_the_border_tap_still_proves_the_ce_wire(tmp_path, stages, lab, fault):
    traffic = {tap: list(frames) for tap, frames in B_EXTERNAL.items() if tap != CE_TAP}
    fault(traffic)

    results, run = execute(tmp_path / "eve", lab, traffic=traffic)

    assert failed(results) == [("eve.wire.external", "leaf1")]
    observed = results[-1]["observed"]
    if fault is without_replies:
        assert observed["flows"][APPROVED_FLOW]["echoes"][BORDER_TAP] == {"request": [1, 2, 3], "reply": []}
    if fault is foreign_ce_mac:
        (wrong,) = observed["flows"][APPROVED_FLOW]["mismatched"]
        assert wrong["tap"] == BORDER_TAP and wrong["observed"] == {"inner_src_mac": "02:00:00:00:04:99"}
    if fault is leaked:
        assert [leak["tap"] for leak in observed["leaks"]] == [BORDER_TAP]
    assert run.refused == []


def test_the_normal_verifier_fails_on_ce1_against_the_eve_deployment(tmp_path, stages, lab):
    built, run = session(tmp_path / "eve", B, deployed(B))

    results = verify_irb.checks(built)

    assert failed(results) == [("irb.link-mtu", "ce1")]
    assert run.refused == ["ce1"] and lab.started == []


def logical_without_ce():
    return {**B, "nodes": deployed(B)["nodes"]}


REFUSED = {
    "routed-lab": lambda: (routed(), routed()),
    "ce-deployed": lambda: (B, B),
    "no-external": lambda: ({**B, "irb": {**B["irb"], "external": None}}, deployed(B)),
    "no-ce-in-render": lambda: (logical_without_ce(), deployed(B)),
    "ce-link-deployed": lambda: (B, {**deployed(B), "links": B["links"]}),
    "fabric-link-missing": lambda: (B, {**deployed(B), "links": deployed(B)["links"][1:]}),
    "duplicate-link": lambda: (B, {**deployed(B), "links": [*deployed(B)["links"], B["links"][0]]}),
    "leaf-missing": lambda: (B, deployed(deployed(B), "leaf2")),
    "other-lab-deployed": lambda: (B, {**deployed(B), "lab": "04-symmetric-irb"}),
}


@pytest.mark.parametrize("case", REFUSED)
def test_refuses_anything_but_case_b_with_an_undeployed_ce_before_touching_a_node(tmp_path, stages, case):
    logical, deployment = REFUSED[case]()
    built, run = session(tmp_path / "eve", logical, deployment, {})

    with pytest.raises(ValueError):
        eve_ce_verify.checks(built)
    assert run.calls == [] and stages == []


def test_the_ce_flags_refuse_a_lab_without_a_ce(tmp_path, stages):
    built, run = session(tmp_path / "routed", routed(), routed(), {})

    with pytest.raises(ValueError, match="no CE to leave out"):
        verify_irb.checks(built, ce_reachable=False)
    with pytest.raises(ValueError, match="no CE tap to leave out"):
        verify_irb_wire.checks(built, ce_tap=False)
    assert run.calls == [] and stages == []

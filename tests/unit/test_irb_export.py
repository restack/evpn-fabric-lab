import json
import signal
from ipaddress import ip_network
from types import SimpleNamespace

import pytest
from test_verify_ce import B
from test_verify_static import FakeRun

from scripts.verify_ce import _handoff
from tests.integration import irb_export

EDITS = ("widen-ingress", "lift-export", "restore-export", "restore-ingress")


def crash():
    raise RuntimeError("vtysh exited 1")


def terminate():
    signal.raise_signal(signal.SIGTERM)


class Fabric:
    def __init__(self, path, manifest=B, *, leak=False, lag=0, trip=None, export="APPROVED-ONLY", lists=None,
                 stray=None, withdraw=0):
        self.path, self.manifest, self.ext, self.calls = path, manifest, _handoff(manifest), []
        self.lists = {"APPROVED": [self.ext.approved], **(lists or {})}
        self.ingress, self.export, self.leak, self.lag, self.trip = "APPROVED", export, leak, lag, trip
        self.stray = stray
        self.edits, self.history, self.imports, self.withdraw, self.withdrawn = 0, [], [], withdraw, 0
        self.initial = self.config()

    def config(self):
        x = self.ext
        lists = [f"ip prefix-list {name} seq {10 * seq} permit {prefix}"
                 for name in sorted(self.lists) for seq, prefix in enumerate(self.lists[name], 1)]
        advertise = [] if self.export is None else [" ".join(["  advertise ipv4 unicast", *(
            ["route-map", self.export] if self.export else [])])]
        return "\n".join(["frr version 10.7.1_git", "!", *lists, "!", f"router bgp {x.border.asn} vrf {x.vrf}",
                          " address-family ipv4 unicast", f"  neighbor {x.ce.ip} prefix-list {self.ingress} in",
                          " exit-address-family", " address-family l2vpn evpn", *advertise, " exit-address-family",
                          "exit", "!", "end", ""])

    def exec(self, node, *argv, timeout=10):
        self.calls.append((node, argv))
        x, leaf = self.ext, min(self.manifest["irb"]["access"])
        if (node, *argv[:3]) == (x.border.node, "vtysh", "-c", "configure terminal"):
            return self.configure(argv[4::2])
        imported = [prefix for prefix in (x.approved, x.rejected) if prefix in self.lists.get(self.ingress, [])]
        self.imports.append(imported)
        withdrawing = [prefix for prefix in (x.approved, x.rejected) if prefix not in imported
                       and any(prefix in old for old in self.imports[-1 - self.withdraw:])]
        self.withdrawn += len(withdrawing)
        allowed = imported if self.export == "" or self.leak else self.lists["APPROVED"]
        self.history.append([ip_network(p) for p in imported if self.export is not None and p in allowed])
        exported = self.history[max(0, len(self.history) - 1 - self.lag)]
        near = ip_network(x.rejected).supernet()
        paths = [[{"valid": True}] for _ in x.reflectors]

        def type5(net, rows):
            return {f"[5]:[0]:[{net.prefixlen}]:[{net.network_address}]":
                    {"ip": str(net.network_address), "ipLen": net.prefixlen, "paths": rows}}

        rd = self.manifest["nodes"][x.border.node]["l3rd"]
        routes = {key: value for net in exported for key, value in type5(net, paths).items()}
        if self.stray is not None and x.rejected in imported and ip_network(x.rejected) not in exported:
            routes.update(type5(ip_network(x.rejected), [[self.stray]]))
        replies = {
            (x.border.node, "vtysh", "-c", f"show bgp vrf {x.vrf} ipv4 unicast neighbors {x.ce.ip} routes json"):
                {"routes": {**{prefix: [{"valid": True, "peerId": x.ce.ip}] for prefix in imported},
                            **{prefix: [{"removed": True, "peerId": x.ce.ip}] for prefix in withdrawing}}},
            (leaf, "vtysh", "-c", "show bgp l2vpn evpn route detail type 5 json"): {
                rd: {"rd": rd, **routes}, "10.255.0.99:1": {"rd": "10.255.0.99:1", **type5(near, [*paths, [{}]])},
                "numPrefix": len(routes) + 1},
            (leaf, "ip", "-j", "route", "show", "vrf", x.vrf): [
                {"type": "unreachable", "dst": "default"}, {"dst": "192.168.20.12"}, {"dst": str(near)},
                *({"dst": str(net)} for net in exported)],
            (x.border.node, "vtysh", "-c", "show running-config"): self.config(),
        }
        key = (node, *argv)
        if key not in replies:
            raise RuntimeError(f"{node}: unexpected command {argv}")
        return replies[key] if isinstance(replies[key], str) else json.dumps(replies[key])

    def configure(self, lines):
        x, index = self.ext, self.edits
        self.edits += 1
        context = {f"router bgp {x.border.asn} vrf {x.vrf}", irb_export.UNICAST, irb_export.EVPN,
                   "exit-address-family", "exit"}
        for at, line in enumerate(lines):
            if self.trip and self.trip[:2] == (index, at):
                self.trip[2]()
            words = line.split()
            if words[:2] == ["ip", "prefix-list"]:
                self.lists.setdefault(words[2], []).append(words[6])
            elif words[:3] == ["no", "ip", "prefix-list"]:
                self.lists.pop(words[3], None)
            elif words[:3] == ["neighbor", x.ce.ip, "prefix-list"] and words[4] == "in":
                self.ingress = words[3]
            elif line == "no advertise ipv4 unicast":
                self.export = None
            elif words[:3] == ["advertise", "ipv4", "unicast"]:
                self.export = words[4] if len(words) == 5 else ""
            elif line not in context:
                raise RuntimeError(f"unexpected line {line!r}")
        return ""


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    now = [0.0]

    def sleep(seconds):
        now[0] += seconds

    monkeypatch.setattr(irb_export, "time", SimpleNamespace(monotonic=lambda: now[0], sleep=sleep))


def saved(path, name):
    return json.loads((path / irb_export.DIRECTORY / f"{name}.json").read_text())


def edits(path):
    return [(change["edit"], change["error"] is None) for change in saved(path, "changes")]


def test_widened_ingress_stays_off_the_leaf_and_the_border_config_returns_byte_for_byte(tmp_path):
    fabric = Fabric(tmp_path, lag=6)

    assert irb_export.exercise(fabric) == tmp_path / irb_export.DIRECTORY

    irb_export.replay(tmp_path, B)
    assert fabric.config() == fabric.initial
    assert edits(tmp_path) == [(edit, True) for edit in EDITS]
    assert {node for node, _ in fabric.calls} == {"border1", "leaf1"}
    assert all(argv[0] in ("vtysh", "ip") and "write memory" not in argv for _, argv in fabric.calls)
    with pytest.raises(FileExistsError):
        irb_export.exercise(Fabric(tmp_path))


def test_a_leak_that_reaches_the_leaf_late_fails_while_both_prefixes_are_imported(tmp_path):
    fabric = Fabric(tmp_path, leak=True, lag=8)

    with pytest.raises(AssertionError, match="accept-both"):
        irb_export.exercise(fabric)

    assert fabric.config() == fabric.initial
    assert edits(tmp_path) == [("widen-ingress", True), ("restore-ingress", True)]


@pytest.mark.parametrize("stray", [{}, {"valid": "true"}, {"valid": False}])
def test_a_rejected_route_at_the_leaf_without_valid_true_is_not_a_pass(tmp_path, stray):
    fabric = Fabric(tmp_path, stray=stray)

    with pytest.raises(AssertionError, match=f"accept-both.*{irb_export.UNSETTLED}"):
        irb_export.exercise(fabric)

    assert fabric.config() == fabric.initial
    assert edits(tmp_path) == [("widen-ingress", True), ("restore-ingress", True)]
    assert json.loads(saved(tmp_path, "accept-both")["outputs"]["type5"]["output"])


def test_a_withdrawing_path_without_valid_is_polled_until_it_is_gone(tmp_path):
    fabric = Fabric(tmp_path, withdraw=6)

    irb_export.exercise(fabric)

    irb_export.replay(tmp_path, B)
    assert fabric.withdrawn and fabric.config() == fabric.initial


@pytest.mark.parametrize("trip,raised,outcomes", [
    ((0, 1, crash), RuntimeError, [False, True]),
    ((1, 3, crash), RuntimeError, [True, False, True, True]),
    ((1, 3, terminate), KeyboardInterrupt, [True, False, True, True]),
    ((2, 2, terminate), KeyboardInterrupt, [True, True, True, True]),
    ((3, 1, terminate), KeyboardInterrupt, [True, True, True, True]),
])
def test_partial_changes_are_reverted_in_reverse_order(tmp_path, trip, raised, outcomes):
    fabric = Fabric(tmp_path, trip=trip)

    with pytest.raises(raised):
        irb_export.exercise(fabric)

    assert fabric.config() == fabric.initial
    reverts = ["restore-ingress"] if len(outcomes) == 2 else ["restore-export", "restore-ingress"]
    assert edits(tmp_path) == list(zip([*EDITS[:len(outcomes) - len(reverts)], *reverts], outcomes))


def test_a_failed_export_restore_still_restores_the_ingress_allowlist(tmp_path):
    fabric = Fabric(tmp_path, trip=(2, 0, crash))

    with pytest.raises(RuntimeError, match="vtysh exited 1"):
        irb_export.exercise(fabric)

    assert edits(tmp_path) == [(edit, edit != "restore-export") for edit in EDITS]
    assert (fabric.ingress, sorted(fabric.lists)) == ("APPROVED", ["APPROVED"])


@pytest.mark.parametrize("options,refusal", [
    ({"lists": {"WIDENED-IN": ["192.0.2.0/24"]}}, "already has prefix-list WIDENED-IN"),
    ({"export": ""}, "lacks"),
])
def test_unexpected_border_policy_is_refused_before_any_change(tmp_path, options, refusal):
    fabric = Fabric(tmp_path, **options)

    with pytest.raises(RuntimeError, match=refusal):
        irb_export.exercise(fabric)

    assert fabric.edits == 0 and fabric.config() == fabric.initial


@pytest.mark.parametrize("lab,case,external", [
    ("04-symmetric-irb", "routed", None),
    ("04-irb-stretched", "stretched", None),
    ("04-irb-external", "routed", B["irb"]["external"]),
])
def test_manifests_without_the_external_case_are_refused(tmp_path, lab, case, external):
    manifest = {**B, "lab": lab, "irb": {**B["irb"], "case": case, "external": external}}

    with pytest.raises(ValueError):
        irb_export.exercise(FakeRun(tmp_path, {}, manifest))

    assert not (tmp_path / irb_export.DIRECTORY).exists()


def test_names_prefixes_and_policy_come_from_the_manifest(tmp_path):
    swaps = [("tenant-a", "blue"), ("10.1.0.1", "10.9.0.5"), ("10.1.0.0", "10.9.0.4"), ("203.0.113.", "100.64.7."),
             ("198.51.100.", "100.64.8."), ("65103", "65111"), ("border1", "edge7")]
    text = json.dumps(B)
    for old, new in swaps:
        text = text.replace(old, new)
    manifest = json.loads(text)
    fabric = Fabric(tmp_path, manifest)

    irb_export.exercise(fabric)

    irb_export.replay(tmp_path, manifest)
    assert ("edge7", ("vtysh", "-c", "show bgp vrf blue ipv4 unicast neighbors 10.9.0.5 routes json")) in fabric.calls
    assert ("leaf1", ("ip", "-j", "route", "show", "vrf", "blue")) in fabric.calls
    assert saved(tmp_path, "changes")[0]["argv"][-1] == "neighbor 10.9.0.5 prefix-list WIDENED-IN in"
    with pytest.raises(AssertionError):
        irb_export.replay(tmp_path, B)


def first(rows, dst):
    return next(row for row in rows if row["dst"] == dst)


def in_place(change):
    def rewrite(text):
        value = json.loads(text)
        change(value)
        return json.dumps(value)
    return rewrite


@pytest.mark.parametrize("name,kind,rewrite,error", [
    ("after", "config", lambda text: text.replace("APPROVED in", "APPROVED  in"), AssertionError),
    ("accept-both", "installed", in_place(lambda rows: rows.append({"dst": "198.51.100.0/24"})), AssertionError),
    ("no-export-filter", "installed",
     in_place(lambda rows: first(rows, "198.51.100.0/24").update(dst="198.51.100.0/23")), AssertionError),
    ("no-export-filter", "type5",
     in_place(lambda table: table["10.255.0.13:50001"]["[5]:[0]:[24]:[198.51.100.0]"]["paths"][0][0].pop("valid")),
     AssertionError),
    ("no-export-filter", "imported", in_place(lambda reply: reply["routes"].pop("198.51.100.0/24")), AssertionError),
])
def test_replay_refuses_evidence_that_does_not_show_the_filter_holding(tmp_path, name, kind, rewrite, error):
    irb_export.exercise(Fabric(tmp_path))
    path = tmp_path / irb_export.DIRECTORY / f"{name}.json"
    stage = json.loads(path.read_text())
    stage["outputs"][kind]["output"] = rewrite(stage["outputs"][kind]["output"])
    path.write_text(json.dumps(stage))

    with pytest.raises(error):
        irb_export.replay(tmp_path, B)


def test_replay_refuses_a_slow_leak_or_a_failed_change(tmp_path, monkeypatch):
    irb_export.exercise(Fabric(tmp_path))
    changes = tmp_path / irb_export.DIRECTORY / "changes.json"
    recorded = changes.read_text()
    changes.write_text(recorded.replace('"error": null', '"error": "RuntimeError: x"', 1))
    with pytest.raises(AssertionError):
        irb_export.replay(tmp_path, B)

    changes.write_text(recorded)
    monkeypatch.setattr(irb_export, "HOLD_S", saved(tmp_path, "no-export-filter")["settled_s"])
    with pytest.raises(AssertionError, match="the leak took"):
        irb_export.replay(tmp_path, B)

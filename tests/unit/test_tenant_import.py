import json
import signal
from types import SimpleNamespace

import pytest
from test_verify_tenants_routes import command, foreign_import, overlay_responses, vrf_responses

from scripts.render import render
from tests.integration import tenant_import

SCOPE = ("vtysh", "-c", "configure terminal", "-c", "router bgp 65101 vrf tenant-a", "-c",
         "address-family l2vpn evpn", "-c")
LINE = "route-target import 65530:50002"
PREFIX = "192.168.20.12/32"
TABLE = "show bgp vrf tenant-a ipv4 unicast json"
DETAIL = f"show bgp vrf tenant-a ipv4 unicast {PREFIX} json"


class Fabric:
    def __init__(self, tmp_path):
        self.path = tmp_path
        self.manifest = render("05-multi-tenancy", "check", tmp_path / "render")
        self.replies = vrf_responses(self.manifest, overlay_responses(self.manifest))
        self.added = False
        self.changes = []
        self.preexisting = ""
        self.trip = None
        self.lag = 0

    def config(self, leaf):
        node = self.manifest["nodes"][leaf]
        blocks = []
        for t in self.manifest["tenancy"]["tenants"]:
            extra = ""
            if leaf == "leaf1" and t["vrf"] == "tenant-a":
                extra = self.preexisting + (f"  {LINE}\n" if self.added else "")
            blocks.append(f"router bgp {node['asn']} vrf {t['vrf']}\n address-family l2vpn evpn\n"
                          f"  rd {t['l3rds'][leaf]}\n  route-target import {t['l3rt']}\n{extra}"
                          f"  route-target export {t['l3rt']}\n exit-address-family\nexit\n")
        return "".join(blocks)

    def exec(self, node, *argv):
        if argv == command("show running-config"):
            return self.config(node)
        assert node == "leaf1"
        if argv[:-1] == SCOPE:
            self.changes.append(argv[-1])
            assert argv[-1] in (LINE, "no " + LINE)
            self.added = argv[-1] == LINE
            if self.added and self.trip:
                self.trip("apply")
            return ""
        replies = self.replies
        if self.added:
            if self.trip:
                self.trip("read")
            if self.lag:
                self.lag -= 1
            else:
                replies = vrf_responses(self.manifest, overlay_responses(self.manifest))
                foreign_import(replies)
                rib = replies["leaf1", command(TABLE)]
                rib["routes"][PREFIX] *= 2
                rib["totalPaths"] = 4
        return json.dumps(replies[node, argv])


@pytest.fixture
def fabric(tmp_path, monkeypatch):
    ticks = [0.0]
    monkeypatch.setattr(tenant_import, "time", SimpleNamespace(
        monotonic=lambda: ticks[0], sleep=lambda dt: ticks.__setitem__(0, ticks[0] + dt)))
    return Fabric(tmp_path)


def test_nonbest_foreign_paths_are_seen_and_removed(fabric):
    fabric.lag = 5
    directory = tenant_import.exercise(fabric)
    assert fabric.changes == [LINE, "no " + LINE]
    assert not fabric.added
    record = json.loads((directory / "both.json").read_text())
    assert record["polls"] > 1
    assert record["accepted"] == {"tenant-a": False, "tenant-b": True}
    assert record["outputs"][DETAIL]["pathCount"] == 4
    tenant_import.replay(fabric.path, fabric.manifest)
    with pytest.raises(FileExistsError):
        tenant_import.exercise(fabric)
    assert len(fabric.changes) == 2


def test_wrong_lab_cannot_touch_a_leaf(fabric):
    fabric.manifest = render("05-multi-tenancy-stretched", "wrong", fabric.path / "other")
    with pytest.raises(ValueError, match="routed"):
        tenant_import.exercise(fabric)
    assert not fabric.changes


@pytest.mark.parametrize("extra", [LINE, "route-target import 65530:50011", "advertise ipv4 unicast"])
def test_existing_policy_is_never_rolled_back(fabric, extra):
    fabric.preexisting = f"  {extra}\n"
    with pytest.raises(RuntimeError, match="leaf1"):
        tenant_import.exercise(fabric)
    assert not fabric.changes


@pytest.mark.parametrize("step", ["apply", "read"])
@pytest.mark.parametrize("failure", ["error", "interrupt"])
def test_partial_change_and_failed_observation_restore(fabric, step, failure):
    def trip(stage):
        if stage == step:
            if failure == "interrupt":
                signal.raise_signal(signal.SIGTERM)
            else:
                raise RuntimeError("simulated vtysh failure")

    fabric.trip = trip
    with pytest.raises(KeyboardInterrupt if failure == "interrupt" else RuntimeError):
        tenant_import.exercise(fabric)
    assert not fabric.added and fabric.changes == [LINE, "no " + LINE]


def test_no_import_is_not_a_successful_negative_control(fabric):
    fabric.lag = 10000
    with pytest.raises(AssertionError, match="both"):
        tenant_import.exercise(fabric)
    assert not fabric.added and fabric.changes == [LINE, "no " + LINE]


@pytest.mark.parametrize("damage", ["accepted", "peer", "wrong-rd", "wrong-vni", "invalid", "extra",
                                    "best", "withdrawn", "rib", "config", "restore", "wrong-command"])
def test_replay_requires_the_real_cross_import(fabric, damage):
    root = tenant_import.exercise(fabric)
    name = {"restore": "after", "wrong-command": "changes"}.get(damage, "both")
    path = root / f"{name}.json"
    record = json.loads(path.read_text())
    if damage == "wrong-command":
        record[-1]["argv"][-1] = "no route-target import 65530:50001"
    elif damage == "restore":
        record["config"]["leaf2"] += "\n"
    elif damage == "config":
        record["config"]["leaf1"] = fabric.config("leaf1")
    elif damage == "accepted":
        record["accepted"]["tenant-a"] = True
    else:
        detail = record["outputs"][DETAIL]
        rows = detail["paths"]
        if damage == "peer":
            rows[-1]["peer"] = rows[-2]["peer"]
        elif damage == "wrong-rd":
            rows[-1]["importedFrom"] = rows[0]["importedFrom"]
        elif damage == "wrong-vni":
            rows[-1]["vni"] = rows[0]["vni"]
        elif damage == "invalid":
            rows[-1]["valid"] = 1
        elif damage == "extra":
            rows.append(rows[-1])
            detail["pathCount"] += 1
        elif damage == "best":
            rows[-1]["bestpath"] = rows[0].pop("bestpath")
        elif damage == "withdrawn":
            rows.pop()
            detail["pathCount"] -= 1
        elif damage == "rib":
            record["outputs"][TABLE]["routes"][PREFIX][-1]["valid"] = False
    path.write_text(json.dumps(record))
    with pytest.raises((AssertionError, ValueError, RuntimeError)):
        tenant_import.replay(fabric.path, fabric.manifest)

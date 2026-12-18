import copy
import json
import shutil

import pytest
import test_fault_irb as irb_fake

from scripts import fault_irb
from scripts.fault import LEAF, REMOTE
from scripts.fault import fault as run_fault
from scripts.fault_evpn import response_file
from tests.integration import fault_states
from tests.integration.fault_states import PHASES

SCENARIOS = irb_fake.ROUTED + irb_fake.EXTERNAL
RUNS = {}
make = irb_fake.make


def fault_run(make, tmp_path, scenario):
    if scenario not in RUNS:
        fabric = make(irb_fake.manifest(irb_fake.case_of(scenario)))
        RUNS[scenario] = fabric.path, fabric.manifest, {"scenario": scenario, "checks": run_fault(fabric, scenario)}
    source, manifest, event = RUNS[scenario]
    shutil.copytree(source / "faults", tmp_path / "copy" / "faults")
    return tmp_path / "copy", manifest, copy.deepcopy(event)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_each_synthetic_fault_passes_only_as_itself(make, tmp_path, scenario):
    path, manifest, event = fault_run(make, tmp_path, scenario)
    fault_states.check_irb(path, manifest, event)
    for other in SCENARIOS:
        if other != scenario:
            with pytest.raises((AssertionError, ValueError)):
                fault_states.check_irb(path, manifest, {**event, "scenario": other})


def phase(fault, name):
    return fault / f"fault.state.{name}"


def withdrawn(t):
    return t.external.approved if t.external else f"{t.remote.ip}/32"


def rib(t):
    return f"{t.local.leaf.name}/show-bgp-vrf-{t.vrf}-ipv4-unicast-json.json"


def fib(t):
    return f"{t.local.leaf.name}/ip-j-route-show-vrf-{t.vrf}.json"


def believed(edit):
    def change(fault, checks, t, monkeypatch):
        folder = phase(fault, "during")
        edit(folder, phase(fault, "before"), t)
        commands = fault_irb.commands_for(json.loads((folder / "expected.json").read_text()), t)
        raw = {node: {layer: (folder / node / response_file(layer, argv)).read_text() for layer, argv in layers.items()}
               for node, layers in commands.items()}
        view = fault_irb.observe(raw, t, commands)
        for name in ("expected.json", "observed.json"):
            (folder / name).write_text(json.dumps(view))
        monkeypatch.setitem(fault_irb.DURING, t.scenario, lambda before, t: copy.deepcopy(view))
    return change


def unchanged(during, before, t):
    for file in before.glob("*/*"):
        shutil.copy(file, during / file.relative_to(before))


def other_prefix(during, before, t):
    (during / rib(t)).write_text((before / rib(t)).read_text().replace(withdrawn(t), "10.9.9.0/24"))


def backup_path(during, before, t):
    rows = json.loads((during / fib(t)).read_text())
    rows.append({"dst": withdrawn(t), "gateway": "10.9.9.9", "dev": "eth9", "protocol": "bgp"})
    (during / fib(t)).write_text(json.dumps(rows))


def during_from_before(fault, checks, t, monkeypatch):
    shutil.rmtree(phase(fault, "during"))
    shutil.copytree(phase(fault, "before"), phase(fault, "during"))


def config_line(name):
    def change(fault, checks, t, monkeypatch):
        config = phase(fault, name) / REMOTE / "show-running-config.txt"
        config.write_text(config.read_text().replace("\nend\n", "\nip route 10.9.9.0/24 blackhole\n!\nend\n"))
    return change


def reply(name, node, change):
    def edit(fault, checks, t, monkeypatch):
        change(next(phase(fault, name).glob(f"{node}/*.json")))
    return edit


def view_of(name):
    def change(fault, checks, t, monkeypatch):
        value = checks["fault.state.during"]["observed"]["value"]
        value["view"] = value["view"].replace("fault.state.during", f"fault.state.{name}")
    return change


def step(change):
    return lambda fault, checks, t, monkeypatch: change(checks)


def ran(change):
    def edit(fault, checks, t, monkeypatch):
        steps = (checks["fault.gateway"]["observed"], checks["fault.inject"]["observed"],
                 checks["fault.restore"]["observed"]["events"])
        change(*steps)
        (fault / "events.json").write_text(json.dumps([event for events in steps for event in events]))
    return edit


def restore_missing(checks):
    restore = checks["fault.restore"]
    for steps in (restore["expected"]["restored"], restore["observed"]["restored"], restore["observed"]["events"]):
        steps.pop()


def extra_event(fault, checks, t, monkeypatch):
    events = json.loads((fault / "events.json").read_text())
    (fault / "events.json").write_text(json.dumps([*events, events[-1]]))


def unbound(warmed, injected, undone):
    argv = warmed[0]["argv"]
    del argv[argv.index("-I"):argv.index("-I") + 2]


def leaked(fault, checks, t, monkeypatch):
    for name in PHASES:
        folder = phase(fault, name)
        rows = json.loads((folder / fib(t)).read_text())
        (folder / fib(t)).write_text(json.dumps([*rows, {"dst": "10.9.9.0/24", "dev": "eth9", "protocol": "kernel"}]))
        view = json.loads((folder / "observed.json").read_text())
        view[t.local.leaf.name]["fib"]["10.9.9.0/24"] = ["unicast", "kernel", "eth9", None]
        for saved in ("expected.json", "observed.json"):
            (folder / saved).write_text(json.dumps(view))


def stale(fault, checks, t, monkeypatch):
    shutil.copytree(phase(fault, "during"), phase(fault.with_name("earlier"), "during"))
    check = checks["fault.state.during"]
    for value in (check["expected"], check["observed"]["value"]):
        value["view"] = value["view"].replace(fault.name, "earlier")


CHANGES = {
    "during copied from before": during_from_before,
    "model and state both unchanged": believed(unchanged),
    "model and state show another prefix": believed(other_prefix),
    "model and state keep a backup path": believed(backup_path),
    "after config drifted": config_line("after"),
    "during config changed on an untouched router": config_line("during"),
    "raw reply missing": reply("after", LEAF, lambda file: file.unlink()),
    "raw reply failed": reply("before", REMOTE, lambda file: file.rename(file.with_suffix(".err"))),
    "raw reply truncated": reply("during", LEAF, lambda file: file.write_text(file.read_text()[:-9])),
    "extra raw reply": reply("during", LEAF, lambda file: file.with_name("extra.json").write_text("{}")),
    "during check names the before view": view_of("before"),
    "during view saved by an earlier run": stale,
    "a state check names fewer routers": step(lambda checks: checks["fault.state.after"].update(node=REMOTE)),
    "every phase expects a leaked route": leaked,
    "another applied command": step(lambda checks: checks["fault.inject"]["expected"][0].append("9")),
    "a restore missing": step(restore_missing),
    "a change ran on another router": ran(lambda warmed, injected, undone: injected[0].update(node="spine1")),
    "a restore failed": ran(lambda warmed, injected, undone: undone[-1].update(ok=False)),
    "an unrecorded extra event": extra_event,
    "the restore check disagrees with the event log": step(
        lambda checks: checks["fault.restore"]["observed"]["events"][-1].update(ok=False)),
    "gateway ping not source bound": ran(unbound),
    "during measured before the change": step(lambda checks: checks["fault.state.during"]["observed"].update(
        at_s=checks["fault.inject"]["observed"][0]["start_s"] - 0.001)),
    "poll starts before repair": step(lambda checks: checks["fault.state.after"]["observed"].update(
        attempts=2, first_at_s=checks["fault.restore"]["observed"]["events"][0]["start_s"] - 0.001)),
    "unmeasured withdrawal": step(lambda checks: checks["fault.state.during"]["observed"].update(attempts=0)),
    "two dates for one read": step(lambda checks: checks["fault.state.before"]["observed"].update(
        attempts=1, first_at_s=checks["fault.state.before"]["observed"]["at_s"] - 0.001)),
    "withdrawal elapsed time disagrees with the probe": step(
        lambda checks: checks["fault.state.during"]["observed"].update(after_s=100)),
}


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("change", CHANGES.values(), ids=CHANGES)
def test_altered_irb_fault_evidence_fails(make, tmp_path, monkeypatch, scenario, change):
    path, manifest, event = fault_run(make, tmp_path, scenario)
    t = fault_irb.Tenant.from_manifest(manifest, scenario, LEAF, REMOTE)
    checks = {check["id"]: check for check in event["checks"]}
    change((path / checks["fault.inject"]["evidence"]).parent, checks, t, monkeypatch)
    with pytest.raises((AssertionError, ValueError)):
        fault_states.check_irb(path, manifest, event)

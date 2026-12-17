"""Exercise the public commands on a dedicated Linux host with locally built images."""

import json
import os
import secrets
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(
    os.environ.get("EFL_INTEGRATION") != "1",
    reason="use make test-integration on a privileged lab host",
)

LINK_FAULTS = ("active-uplink-down", "both-uplinks-down", "spine-down")


def resources(name):
    containers = subprocess.check_output(
        ["docker", "ps", "-aq", "--filter", f"label=containerlab={name}"], text=True
    )
    networks = subprocess.check_output(
        ["docker", "network", "ls", "--format", "{{.Name}}"], text=True
    )
    return (
        set(containers.split()),
        {n for n in networks.split() if n == f"{name}-mgmt"},
        {p.name for p in Path("/run/netns").glob(f"clab-{name}-*")},
    )


def check_evidence(path, scenarios):
    events = json.loads((path / "results.json").read_text())["events"]
    assert events[0]["command"] == "verify"
    assert all(event["passed"] and event["checks"] for event in events)
    assert [(event["scenario"], event["phase"]) for event in events[1:]] == [
        (scenario, phase) for scenario in scenarios for phase in ("pre", "inject", "post")
    ]
    [snapshot] = (path / "collect").iterdir()
    metadata = json.loads((snapshot / "metadata.json").read_text())
    assert metadata["input_hash"] == metadata["input_hash_now"]
    assert not metadata["inputs_changed"] and not metadata["not_running"]
    assert len(metadata["nodes"]) == 6
    commands = json.loads((snapshot / "index.json").read_text())
    assert commands and all(c["returncode"] == 0 for c in commands)
    for command in commands:
        output = snapshot / command["file"]
        if output.suffix == ".json":
            json.loads(output.read_text())


@pytest.mark.parametrize(
    "lab,slug,scenarios",
    [
        ("00-compatibility", "p0", ("overlay-peer-down", *LINK_FAULTS)),
        ("01-l3-clos", "l1", LINK_FAULTS),
    ],
)
def test_deploy_faults_and_clean_redeploy(lab, slug, scenarios):
    for faults in (scenarios, ()):
        run_id = "it" + secrets.token_hex(5)
        name = f"efl-{slug}-{run_id}"
        path = ROOT / "artifacts" / lab / run_id
        assert not path.exists() and not any(resources(name))

        def make(target, *args, reject=False):
            command = ["make", "--no-print-directory", target, f"LAB={lab}", f"RUN_ID={run_id}", *args]
            print(" ".join(command), flush=True)
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
            assert (result.returncode != 0) == reject, result.stdout + result.stderr

        make("preflight")
        try:
            make("up")
            nodes, networks, _ = resources(name)
            assert len(nodes) == 6 and not networks
            make("up", reject=True)
            assert resources(name)[0] == nodes
            make("verify")
            for scenario in faults:
                make("fault", f"SCENARIO={scenario}")
                assert any((path / "faults" / scenario).glob("*"))
            make("collect")
        finally:
            if (path / "run.json").exists():
                make("down")
        assert not any(resources(name))
        assert not (path / f"clab-{name}").exists()
        assert not Path(f"/etc/ssh/ssh_config.d/clab-{name}.conf").exists()
        make("down")
        assert not any(resources(name))
        check_evidence(path, faults)

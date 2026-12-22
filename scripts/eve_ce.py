"""Lab 04 with its IPv4 CE in EVE-NG and the seven fabric nodes in Containerlab."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

from scripts import eve, eve_ce_router, eve_ce_verify, eve_plan, eve_restore, lab, render, verify
from scripts.runtime import ARTIFACTS, Interrupted, Run, check_run_id, docker, handle_termination

LAB = "04-irb-external"
BORDER, PORT, CE = "border1", "eth3", "ce1"
STATE = "eve-ce/state.json"


def supported_image(tag: str) -> str:
    image = eve_restore.IMAGES["router"]
    if tag != image:
        raise ValueError(f"FRR_IMAGE={tag} is unsupported for the EVE CE. Set "
                         f"FRR_IMAGE={image} in versions.env and run make build-images first")
    return tag


def border_image(topology: str) -> str:
    return supported_image(yaml.safe_load(topology)["topology"]["nodes"][BORDER]["image"])


def plan() -> Path:
    manifest, files = render.build(LAB, "evece")
    manifest["nodes"][CE]["image"] = border_image(files["topology.clab.yml"])
    setup = {name: files[name] for name in ("ce1/bootstrap.sh", "ce1/frr.conf")}
    setup["manifest.json"] = json.dumps(manifest, indent=2) + "\n"
    setup["router.py"] = Path(__file__).with_name("eve_ce_router.py").read_text()
    setup["eve_restore.py"] = Path(__file__).with_name("eve_restore.py").read_text()
    out = eve_plan.OUT / LAB / CE
    eve_plan.write(setup, out, differs="this CE plan or the last one make eve-ce-plan recorded")
    return out


def logical(run: Run) -> dict:
    manifest = run.manifest
    if run.lab != LAB or "eve_ce" not in manifest or CE in manifest["nodes"]:
        raise ValueError(f"{run.name} is not a make eve-ce-up run")
    remote = manifest["eve_ce"]
    if (remote["link"] != {"a": BORDER, "a_if": PORT, "a_ip": "10.1.0.0",
                          "b": CE, "b_if": "eth1", "b_ip": "10.1.0.1", "mtu": 1500}
            or remote["node"].get("asn") != 65201 or manifest["nodes"][BORDER].get("asn") != 65103
            or manifest["irb"]["vrf"] != "tenant-a" or manifest["irb"]["external"]["border_mac"] != "02:00:00:00:04:04"):
        raise ValueError("unexpected Lab 04 CE handoff")
    full = {**manifest, "nodes": {**manifest["nodes"], CE: remote["node"]}, "links": [*manifest["links"], remote["link"]]}
    del full["eve_ce"]
    return full


def require_up(run: Run) -> dict:
    if eve.inputs(run).get("state") != "up":
        raise RuntimeError(f"{run.name} is not up")
    manifest = logical(run)
    lab.require_running(run)
    return manifest


def require_clear(nic: str, port: str) -> None:
    eve.check_nic(nic, port)
    host = eve.observe_host(nic, port)
    if port in host["links"]:
        raise RuntimeError(f"host port {port} already exists")
    if problems := eve.isolation(host, nic, [nic]):
        raise RuntimeError("; ".join(problems))


def image_evidence(run: Run, container: dict) -> dict:
    tag = border_image(run.topology.read_text())
    proc = docker("image", "inspect", tag, timeout=60)
    local = eve_ce_router.image_id(proc.stdout if proc.returncode == 0 else "[]", tag)
    running = ((container.get("Config") or {}).get("Image"), container.get("Image"))
    if running != (tag, local):
        raise RuntimeError(f"{BORDER} runs {running[0]} ({running[1]}), expected local {tag} ({local})")
    version = eve_ce_router.frr_version(run.exec(BORDER, "vtysh", "-c", "show version"))
    return {"tag": tag, "id": local, "frr": version}


def border(run: Run) -> dict:
    rows = eve.rows(run.exec(BORDER, "ip", "-d", "-j", "link", "show"), "border1 ip link")
    return {"links": {row["ifname"]: row for row in rows}}


def observe(run: Run, state: dict, *, quiet: bool) -> dict:
    nic, port = state["nic"], eve.host_port(run.run_id)
    eve.check_nic(nic, port)
    host, router = eve.observe_host(nic, port), border(run)
    problems = eve.owned(run, state, host, router, node=BORDER, interface=PORT)
    if problems:
        raise RuntimeError("; ".join(problems))
    if quiet:
        problems = eve.isolation(host, nic, [nic, port])
    if not state.get("configured") and router["links"][PORT].get("master"):
        problems.append(f"{BORDER} {PORT} already has a master")
    for name, row in ((port, host["links"][port]), (PORT, router["links"][PORT])):
        if row.get("mtu") != 1500 or not eve.up(row):
            problems.append(f"{name} must be up at MTU 1500")
    if problems:
        raise RuntimeError("; ".join(problems))
    return router["links"][PORT]


def confirm(run: Run, state: dict) -> None:
    link = observe(run, state, quiet=True)
    mac = run.manifest["irb"]["external"]["border_mac"]
    if link.get("master") != "tenant-a" or link.get("address") != mac:
        raise RuntimeError(f"{BORDER} {PORT} must be in tenant-a with MAC {mac}")
    [row] = eve.rows(run.exec(BORDER, "ip", "-j", "addr", "show", "dev", PORT), "border1 ip addr")
    addresses = [(a["local"], a["prefixlen"]) for a in row["addr_info"]]
    if addresses != [("10.1.0.0", 31)]:
        raise RuntimeError(f"unexpected addresses on {BORDER} {PORT}: {addresses}")


def connect(run: Run, nic: str) -> None:
    require_up(run)
    port = eve.host_port(run.run_id)
    directory = run.path / "eve-ce"
    directory.mkdir()
    owned = lab.owned_by(run)[BORDER]
    lab.write_json(directory / "image.json", {BORDER: image_evidence(run, owned)})
    container = owned["Id"]
    links = border(run)["links"]
    if PORT in links or eve.kind(links.get("tenant-a")) != "vrf":
        raise RuntimeError(f"{BORDER} needs VRF tenant-a and a free {PORT}")
    require_clear(nic, port)
    with handle_termination(defer=True):
        if eve.create(directory / "create.log", run.container(BORDER), port, PORT):
            raise RuntimeError(f"veth creation failed; see {directory / 'create.log'}")
        pair = eve.pair(eve.observe_host(nic, port), border(run), port, PORT)
        state = {"nic": nic, "container": container, "pair": pair, "configured": False}
        if pair:
            lab.write_json(run.path / STATE, state)
        observe(run, state, quiet=False)
    if problems := eve.silence(port, recovery_hint="then clean up this run and retry with a new RUN_ID"):
        raise RuntimeError("; ".join(problems))
    observe(run, state, quiet=True)
    run.exec(BORDER, "sysctl", "-w", f"net.ipv6.conf.{PORT}.disable_ipv6=1")
    [row] = eve.rows(run.exec(BORDER, "ip", "-j", "addr", "show", "dev", PORT), "border1 ip addr")
    if row["addr_info"] or row.get("master"):
        raise RuntimeError(f"{BORDER} {PORT} is not an unconfigured interface")
    mac = run.manifest["irb"]["external"]["border_mac"]
    with handle_termination(defer=True):
        run.exec(BORDER, "ip", "link", "set", PORT, "address", mac)
        state["pair"]["leaf"]["address"] = mac
        lab.write_json(run.path / STATE, state)
    run.exec(BORDER, "ip", "link", "set", PORT, "master", "tenant-a")
    run.exec(BORDER, "ip", "addr", "add", "10.1.0.0/31", "dev", PORT)
    run.exec(BORDER, "ip", "link", "set", PORT, "up")
    state["configured"] = True
    confirm(run, state)
    lab.write_json(run.path / STATE, state)


def disconnect(run: Run, owned: dict) -> None:
    port = eve.host_port(run.run_id)
    state = lab.read_json(run.path / STATE) or {}
    if not isinstance(state, dict):
        raise RuntimeError(f"invalid {run.path / STATE}; nothing removed")
    nic = state.get("nic", "")
    with eve.bridge_locked(required=False):
        host = eve.observe_host(nic, port)
        router = border(run) if owned.get(BORDER, {}).get("State", {}).get("Running") else {"links": {}}
        if port not in host["links"] and PORT not in router["links"]:
            return
        if problems := eve.owned(run, state, host, router, node=BORDER, interface=PORT):
            raise RuntimeError(f"{'; '.join(problems)}. Nothing removed. Inspect {port} and {BORDER} {PORT} before retrying.")
        with handle_termination(defer=True):
            run.exec(BORDER, "ip", "link", "del", "dev", PORT)
            if port in eve.observe_host(nic, port)["links"] or PORT in border(run)["links"]:
                raise RuntimeError(f"the EVE link is still present; inspect {port} and {BORDER} {PORT} before retrying")
            lab.write_json(run.path / "eve-ce/removed.json", {"at": lab.now(), "pair": state["pair"]})


def up(run_id: str, nic: str, artifacts: Path) -> None:
    supported_image(render.load_images()["router"])
    with eve.bridge_locked():
        require_clear(nic, eve.host_port(run_id))
        run = lab.up(LAB, run_id, artifacts, 120, eve_ce=True)
        with lab.locked(run.path):
            try:
                connect(run, nic)
            except (Exception, KeyboardInterrupt) as exc:
                lab.record(run.path, "failed", detail=f"EVE link: {exc}")
                print(f"Collect and stop this run: make collect LAB={LAB} RUN_ID={run_id} and make down LAB={LAB} RUN_ID={run_id}",
                      file=sys.stderr)
                raise
    print(f"{run.name}: {BORDER} {PORT} is connected to {eve.BRIDGE}. Start ce1 in EVE, then run make eve-ce-check LAB={LAB} RUN_ID={run_id}")


def check(run_id: str, artifacts: Path) -> bool:
    path = artifacts / LAB / run_id
    with lab.locked(path), eve.bridge_locked():
        run = lab.open_run(path, LAB)
        manifest = require_up(run)
        state = lab.read_json(path / STATE)
        if not state or state.get("configured") is not True:
            raise RuntimeError("no completed EVE link for this run")
        confirm(run, state)

        def produce() -> list[dict]:
            session = verify.Session(run, 60, directory=path / "eve-ce" / lab.stamp())
            session.manifest = manifest
            try:
                checks = eve_ce_verify.checks(session)
            except Interrupted as exc:
                lab.write_json(session.dir / "checks.json", exc.checks)
                raise
            lab.write_json(session.dir / "checks.json", checks)
            confirm(run, state)
            return checks

        event = lab.run_step(run, {"command": "eve-ce-check", "phase": "fabric"}, produce)
        if event["passed"]:
            print("Check the return route separately in EVE with router.py --mode verify.")
        return event["passed"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "up", "check"))
    parser.add_argument("--lab", default=os.getenv("LAB"))
    parser.add_argument("--run-id", default=os.getenv("RUN_ID"))
    parser.add_argument("--nic", default=os.getenv("EVE_NIC"))
    args = parser.parse_args(argv)
    if args.lab != LAB:
        parser.error(f"set LAB={LAB} for the EVE CE")
    try:
        with handle_termination():
            if args.command == "plan":
                print(plan())
            elif args.command == "up":
                run_id = check_run_id(args.run_id)
                eve.check_nic(args.nic, eve.host_port(run_id))
                up(run_id, args.nic, ARTIFACTS)
            else:
                return 0 if check(check_run_id(args.run_id), ARTIFACTS) else 1
        return 0
    except KeyboardInterrupt:
        print(f"eve-ce-{args.command} interrupted", file=sys.stderr)
        return 130
    except (OSError, RuntimeError, ValueError, LookupError, TypeError, eve_restore.Stop) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

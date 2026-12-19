from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass

from scripts import fault, fault_probe, kube, kube_probe, verify_kube, verify_underlay
from scripts.runtime import LABS, Interrupted, Run, handle_termination
from scripts.verify import Session
from scripts.verify_kube import Phase

Command = tuple[str, ...]
POD_RESOURCE = "ciliumbgpadvertisement"
POD_FILE = "kubernetes/pod-cidr.yaml"


@dataclass(frozen=True)
class Step:
    name: str
    phase: Phase
    commands: tuple[Command, ...]


class PhaseSession(Session):
    def __init__(self, lab: fault.FaultRun, name: str):
        super().__init__(lab.run, timeout=45, directory=lab.dir / name)
        self.origin = lab.origin

    def check(self, *args, **kwargs) -> dict:
        result = super().check(*args, **kwargs)
        result["end_s"] = time.monotonic() - self.origin
        return result


def _scale(leaf: str, count: int) -> Command:
    return ("kubectl", "scale", f"deployment/backend-{leaf}", f"--replicas={count}")


def _ready(leaf: str) -> Command:
    return ("kubectl", "rollout", "status", f"deployment/backend-{leaf}", "--timeout=35s")


def _policy(name: str) -> Command:
    patch = json.dumps({"spec": {"externalTrafficPolicy": name}})
    return ("kubectl", "patch", "service", "api", "--type=merge", "-p", patch)


def plan(run: Run, scenario: str, spine: str | None, worker_id: str) -> tuple[list[Step], Step]:
    manifest = run.manifest
    if scenario == "service-withdraw":
        move = (_scale("leaf2", 1), _ready("leaf2"), _scale("leaf1", 0))
        steps = [
            Step("local-leaf2", Phase("leaf2"), move),
            Step("local-zero", Phase(None), (_scale("leaf2", 0),)),
            Step("local-return", Phase(), (_scale("leaf1", 1), _ready("leaf1"))),
            Step("cluster-leaf1", Phase(policy="Cluster"), (_policy("Cluster"),)),
            Step("cluster-leaf2", Phase("leaf2", "Cluster"), move),
        ]
        restore = (_scale("leaf1", 1), _ready("leaf1"), _scale("leaf2", 0), _policy("Local"))
        return steps, Step("after", Phase(), restore)
    if scenario == "pod-cidr":
        source = run.path / POD_FILE
        recorded = json.loads((run.path / "run.json").read_text())["inputs"][POD_FILE]
        if hashlib.sha256(source.read_bytes()).hexdigest() != recorded:
            raise RuntimeError(f"{source} changed since make up")
        inject = ("kubectl", "create", "-f", str(source))
        repair = ("kubectl", "delete", POD_RESOURCE, "pod-cidr", "--ignore-not-found")
        phase = Phase(fault="pod-cidr")
    elif scenario == "session-down":
        irb, nodes = manifest["irb"], manifest["nodes"]
        peer = nodes[irb["access"]["leaf1"]["host"]]["ip"]
        router = f"router bgp {nodes['leaf1']['asn']} vrf {irb['vrf']}"
        inject = ("leaf1", *fault.vtyconf(router, f"neighbor {peer} shutdown"))
        repair = ("leaf1", *fault.vtyconf(router, f"no neighbor {peer} shutdown"))
        phase = Phase(fault="session-down")
    elif scenario == "worker-down":
        inject, repair = ("docker", "pause", worker_id), ("docker", "unpause", worker_id)
        phase = Phase(fault="worker-down")
    elif scenario == "active-uplink-down":
        link, = (link for link in verify_underlay.fabric_links(manifest, "leaf1") if link.peer == spine)
        action = fault.cut_link("leaf1", link.interface)
        inject, repair = ("leaf1", *action.apply), ("leaf1", *action.restore)
        phase = Phase(cut_spine=spine)
    else:
        raise ValueError(f"unknown Lab 08 fault {scenario!r}")
    return [Step("during", phase, (inject,))], Step("after", Phase(), (repair,))


def configuration(api: kube.Client, worker_id: str) -> dict:
    run = api.run
    deployments = json.loads(api.kubectl("get", "deployments", "-o", "json"))["items"]
    replicas = {d["metadata"]["name"]: d["spec"]["replicas"] for d in deployments}
    service = json.loads(api.kubectl("get", "service", "api", "-o", "json"))
    state = json.loads((run.path / "cluster.json").read_text())
    assigned, = service["status"]["loadBalancer"]["ingress"]
    if (replicas != {"backend-leaf1": 1, "backend-leaf2": 0}
            or service["metadata"]["uid"] != state["service_uid"] or assigned["ip"] != run.manifest["kubernetes"]["vip"]
            or service["spec"]["externalTrafficPolicy"] != "Local"
            or api.kubectl("get", POD_RESOURCE, "pod-cidr", "--ignore-not-found", "-o", "name").strip()
            or kube._docker("inspect", "-f", "{{.State.Paused}}", worker_id) != "false"):
        raise RuntimeError("expected the original Local Service on leaf1, no PodCIDR advertisement and a running worker")
    return {
        "replicas": replicas, "service_uid": service["metadata"]["uid"], "vip": assigned["ip"], "policy": "Local",
        "worker": worker_id, "paused": False, "pod_cidr": False,
        "routers": {n: run.exec(n, "vtysh", "-c", "show running-config") for n in ("leaf1", "leaf2", "border1", "ce1")},
    }


def counters(session: Session) -> dict:
    m = session.manifest
    result = {}
    for leaf, segment in m["irb"]["access"].items():
        peer = m["nodes"][segment["host"]]["ip"]
        row = session.vtysh(leaf, f"show bgp vrf {m['irb']['vrf']} neighbors {peer} json")[peer]
        if (row["bgpState"] != "Established" or row["addressFamilyInfo"]["ipv4Unicast"]["acceptedPrefixCounter"] != 1
                or row["gracefulRestartInfo"]["remoteGrMode"] != "Disable"):
            raise ValueError(f"{leaf} needs one accepted prefix and a live peer with graceful restart disabled")
        result[leaf] = {
            "up": row["bgpTimerUpEstablishedEpoch"], "updates": row["messageStats"]["updatesRecv"],
            "established": row["connectionsEstablished"], "dropped": row["connectionsDropped"],
        }
        if any(type(value) is not int or value < 0 for value in result[leaf].values()):
            raise ValueError(f"{leaf} has invalid BGP session counters")
    return result


def sessions_steady(before: dict, after: dict) -> bool:
    return before.keys() == after.keys() == {"leaf1", "leaf2"} and all(
        abs(row["up"] - after[leaf]["up"]) <= 1
        and all(row[key] == after[leaf][key] for key in ("established", "dropped", "updates"))
        for leaf, row in before.items()
    )


class Experiment:
    def __init__(self, lab: fault.FaultRun, api: kube.Client, worker_id: str):
        self.lab, self.api, self.worker_id = lab, api, worker_id
        self.run = lab.run
        self.series: kube_probe.Series | None = None
        self.workers = kube.workers(self.run.name)
        self.current = Phase()
        self.control: fault_probe.Stream | None = None
        self.repair: Step | None = None
        self.before: dict | None = None

    def state(self, name: str, phase: Phase) -> dict | None:
        lab = self.lab
        session = PhaseSession(lab, name)
        rows = []
        if lab.scenario == "active-uplink-down":
            border = self.run.manifest["irb"]["external"]["border"]
            for local, remote in (("leaf1", border), (border, "leaf1")):
                rows.extend(verify_underlay._ecmp(session, local, remote, exclude_spine=phase.cut_spine))
        if phase.fault == "worker-down":
            paused = kube._docker("inspect", "-f", "{{.State.Paused}}", self.worker_id)
            lab.add("kube.paused", paused == "true", self.workers["leaf1"], "true", paused)
        rows.extend(verify_kube.observe(session, self.api, phase))
        for row in rows:
            row["stage"] = name
        lab.checks.extend(rows)
        evidence = lab.save(f"{name}/checks.json", rows)
        failures = [f"{c['node']}/{c['id']}" for c in rows if not c["passed"]]
        wire = next((c["observed"] for c in rows if c["id"] == "kube.wire" and c["passed"]), None)
        if phase.cut_spine and wire and phase.cut_spine in (wire["request_spine"], wire["reply_spine"]):
            failures.append("cut spine carried the exchange")
        valid = lab.add(f"fault.state.{name}", not failures, "fabric", {"origins": sorted(phase.origins)},
                        {"failed": failures, "end_s": time.monotonic() - lab.origin}, evidence)
        if not valid:
            raise RuntimeError(f"{name}: {', '.join(failures)}")
        return wire

    def execute(self, step: Step, *, restoring: bool = False) -> None:
        lab = self.lab
        first = len(lab.events)
        for node, *argv in step.commands:
            event = {"stage": step.name, "node": node, "argv": argv, "start_s": time.monotonic() - lab.origin, "ok": False}
            lab.events.append(event)
            try:
                with handle_termination(defer=True):
                    if node == "kubectl":
                        event["reply"] = self.api.kubectl(*argv, timeout=45)
                    elif node == "docker":
                        event["reply"] = kube._docker(*argv)
                    else:
                        event["reply"] = self.run.exec(node, *argv)
                    event["ok"] = True
            except Exception as exc:
                event["error"] = str(exc)
                if not restoring:
                    raise
            finally:
                event["end_s"] = time.monotonic() - lab.origin
        failed = [e for e in lab.events[first:] if not e["ok"]]
        if failed:
            raise RuntimeError(f"repair failed: {failed}")

    def begin(self, step: Step) -> None:
        if self.series is None:
            self.series = kube_probe.Series(self.run, self.lab.origin)
            self.series.start(self.workers[self.current.backend])
        backend = self.workers[step.phase.backend] if step.phase.origins else None
        self.series.begin(kube_probe.Target(step.name, backend, self.lab.scenario == "pod-cidr"))

    def finish(self) -> None:
        series, self.series = self.series, None
        if series is None:
            return
        series.stop()
        name = series.changes[1]["name"] if len(series.changes) > 1 else "baseline"
        evidence = self.lab.save(f"{name}-http.json", {
            "contract": kube_probe.CONTRACT, "changes": series.changes, "samples": series.samples,
        })
        try:
            if series.error:
                raise series.error
            summary = kube_probe.assess(self.run, series.samples, series.changes)
        except Exception as exc:
            self.lab.add(f"kube.http.{name}", False, "client", kube_probe.CONTRACT, str(exc), evidence)
            raise
        self.lab.add(f"kube.http.{name}", True, "client", kube_probe.CONTRACT, summary, evidence)

    def change(self, step: Step) -> None:
        self.begin(step)
        self.execute(step)
        self.series.settle()
        if step.phase.origins:
            self.finish()
        self.state(step.name, step.phase)
        self.current = step.phase

    def control_start(self) -> None:
        m = self.run.manifest
        src = m["nodes"]["client"]["ip"]
        ce = m["irb"]["external"]["ce"]
        border, = (link["a_ip"] for link in m["links"] if link["b"] == ce)
        self.control = fault_probe.Stream(self.run, "client", src, border, self.lab.dir / "control.log")
        if not self.control.wait_streak(self.control.marks["start"], fault_probe.SUSTAINED_REPLIES, time.monotonic() + 10):
            raise TimeoutError("client did not reach the border before injection")

    def control_stop(self) -> None:
        stream = self.control
        if not stream:
            return
        stream.stop()
        log = self.lab.rel("control.log")
        if all(k in stream.marks for k in fault.PHASES):
            self.lab.save("control.json", {"marks": stream.marks, "offset": stream.wall_minus_monotonic, "dst": stream.dst})
            for name, (ok, expected, observed) in fault_probe.assess(stream.probes(), stream.marks, "uninterrupted").items():
                self.lab.add(f"kube.control.{name}", ok and stream.exited_early is None, "client", expected, observed, log)

    def inject(self) -> None:
        lab = self.lab
        self.before = configuration(self.api, self.worker_id)
        lab.save("before.json", self.before)
        spine = None
        if lab.scenario == "active-uplink-down":
            wire = self.state("before", Phase())
            spine = wire["request_spine"]
            lab.add("fault.path-confirmation", True, "leaf1", {"active": True}, {"spine": spine})
        steps, self.repair = plan(self.run, lab.scenario, spine, self.worker_id)
        lab.save("contract.json", {
            "scenario": lab.scenario, "origin_monotonic_s": lab.origin, "http": kube_probe.CONTRACT,
            "steps": [{"name": s.name, "origins": sorted(s.phase.origins), "backend": s.phase.backend,
                       "policy": s.phase.policy, "commands": s.commands} for s in [*steps, self.repair]],
        })
        self.control_start()
        self.control.mark("inject")
        for step in steps:
            if step.name == "cluster-leaf2":
                before = counters(Session(self.run, 0, directory=lab.dir / "counters-before"))
            self.change(step)
            if step.name == "cluster-leaf2":
                after = counters(Session(self.run, 0, directory=lab.dir / "counters-after"))
                lab.add("kube.cluster-steady", sessions_steady(before, after), "leaf1,leaf2", before, after)
        self.control.mark("injected")

    def restore(self, completed: bool) -> None:
        lab = self.lab
        changed = bool(lab.events)
        first = len(lab.events)
        if changed:
            timing_error = None
            if completed:
                try:
                    self.begin(self.repair)
                except Exception as exc:
                    timing_error = exc
            self.control.mark("repair")
            try:
                self.execute(self.repair, restoring=True)
            except Exception as exc:
                lab.error(exc, "fault.restore.error")
            finally:
                self.control.mark("repaired")
            if timing_error:
                lab.error(timing_error, "kube.http.error")
            elif completed and all(e["ok"] for e in lab.events[first:]):
                try:
                    self.series.settle()
                except Exception as exc:
                    lab.error(exc, "kube.http.error")
        try:
            self.finish()
        except Exception as exc:
            lab.error(exc, "kube.http.error")
        if changed:
            evidence = lab.save("commands.json", lab.events)
            for action, events in (("inject", lab.events[:first]), ("restore", lab.events[first:])):
                lab.add(f"fault.{action}", events and all(e["ok"] for e in events), "fabric", {"ok": True}, events, evidence)
        if self.before is not None:
            try:
                after = configuration(self.api, self.worker_id)
                lab.save("after.json", after)
                changed_keys = [key for key in self.before if self.before[key] != after[key]]
                lab.add("fault.config.restored", not changed_keys, "fabric", {"changed": []}, {"changed": changed_keys},
                        lab.rel("before.json") + " " + lab.rel("after.json"))
            except Exception as exc:
                lab.error(exc, "fault.config.error")
        if changed:
            self.state("after", Phase())


def run(run: Run, scenario: str) -> list[dict]:
    spec = LABS[run.lab]
    if not spec.kubernetes or scenario not in spec.scenarios or not run.manifest.get("kubernetes"):
        raise ValueError(f"{scenario} does not apply to {run.lab}")
    lab = fault.FaultRun(run, scenario)
    try:
        with handle_termination(), kube.client(run) as api:
            _, nodes = kube._owned(run, require_running=True)
            worker_id = nodes[kube.workers(run.name)["leaf1"]]["Id"]
            experiment = Experiment(lab, api, worker_id)
            completed = False
            try:
                experiment.inject()
                completed = True
            except Exception as exc:
                lab.error(exc)
            finally:
                with handle_termination(defer=True):
                    try:
                        experiment.restore(completed)
                    except Exception as exc:
                        lab.error(exc, "fault.after.error")
                    finally:
                        experiment.control_stop()
    except KeyboardInterrupt as exc:
        raise Interrupted(lab.checks) from exc
    except Exception as exc:
        lab.error(exc)
    finally:
        lab.save("checks.json", lab.checks)
    return lab.checks

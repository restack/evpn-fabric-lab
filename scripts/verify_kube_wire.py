from __future__ import annotations

import json
import secrets
import shlex
import time
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from typing import TYPE_CHECKING, NamedTuple

from scripts import kube
from scripts.runtime import Run, docker, handle_termination, read_versions
from scripts.verify_capture import Capture, capture_frames_and_status, decode_access, decode_wire
from scripts.verify_underlay import fabric_links, node_links

if TYPE_CHECKING:
    from scripts.verify import Session

WINDOW = 5


class Tap(NamedTuple):
    node: str
    iface: str
    bpf: str
    worker: bool = False


def request(run: Run, node: str, ip: str, nonce: str) -> dict:
    port = run.manifest["kubernetes"]["port"]
    link, = node_links(run.manifest, node)
    argv = (
        "exec", run.container(node), "curl", "--silent", "--show-error", "--interface", link.interface,
        "--noproxy", "*", "--connect-timeout", "1", "--max-time", "2",
        "--write-out", "\\n%{response_code} %{exitcode} %{local_port} %{local_ip}", f"http://{ip}:{port}/?efl={nonce}",
    )
    proc = docker(*argv, timeout=6)
    body, _, info = proc.stdout.rpartition("\n")
    fields = info.split()
    if len(fields) not in (3, 4) or int(fields[1]) != proc.returncode:
        raise RuntimeError(f"docker {shlex.join(argv)}: {proc.stderr or proc.stdout}")
    return {
        "command": "docker " + shlex.join(argv), "exit": proc.returncode, "error": proc.stderr.strip(),
        "status": int(fields[0]), "src_port": int(fields[2]), "src": fields[3] if len(fields) == 4 else None,
        "body": body.strip(), "nonce": nonce,
    }


def blocked(session: Session, node: str, ip: str) -> dict:
    def probe():
        result = request(session.run, node, ip, secrets.token_hex(6))
        session.save(node, "curl.json", json.dumps(result, indent=2))
        blocked = (result["exit"] in (7, 28) and result["status"] == 0 and not result["body"]
                   and result["src"] is None and result["src_port"] <= 0)
        return blocked, result

    return session.check(f"kube.blocked.{ip}", node, {"destination": ip, "connected": False}, probe, retry=False)


def taps(m: dict) -> dict[str, Tap]:
    config = m["kubernetes"]
    port = config["port"]
    vip = f"tcp port {port} and host {config['vip']}"
    test = f"tcp port {port} and ( host {config['vip']} or net {config['pod_cidr']} )"
    border = m["irb"]["external"]["border"]
    ce, = (link for link in node_links(m, border) if link.peer == m["irb"]["external"]["ce"])
    result = {"handoff": Tap(border, ce.interface, vip)}
    for link in fabric_links(m, border):
        result[link.peer] = Tap(border, link.interface, f"udp port 4789 and host {m['nodes'][border]['vtep']}")
    for leaf, worker in kube.workers(m["name"]).items():
        port = m["tenancy"]["tenants"][0]["access"][leaf]["port"]
        result[leaf] = Tap(leaf, port, vip)
        result[f"{leaf}-worker"] = Tap(worker, config["worker_if"], vip, True)
        result[f"{leaf}-management"] = Tap(worker, "eth0", test, True)
        result[f"{leaf}-pod"] = Tap(worker, "pod0", test, True)
    return result


def _exchange(packets: list[dict], client: str, sport: int, destination: str, port: int) -> tuple:
    data = [[], []]
    for packet in packets:
        if not packet.get("tcp_payload"):
            continue
        for index in (0, 1):
            a, b = ("src", "dst") if index == 0 else ("dst", "src")
            if packet[f"inner_{b}"] != destination or packet[f"tcp_{b}"] != port:
                continue
            if packet[f"inner_{a}"] != client or packet[f"tcp_{a}"] != sport:
                continue
            data[index].append((packet["tcp_seq"], bytes.fromhex(packet["tcp_payload"])))
    streams = []
    for segments in data:
        if not segments:
            raise ValueError(f"incomplete TCP exchange with {destination}:{port}")
        first = segments[0][0]
        payload = b""
        for sequence, body in segments:
            if sequence != (first + len(payload)) % (1 << 32):
                raise ValueError("non-contiguous TCP payload")
            payload += body
        streams.append((first, payload))
    return tuple(streams)


def path(m: dict, frames: dict[str, list[bytes]], http: dict, origins: set[str], backend: str, pod: str,
         worker_ips: dict[str, str]) -> dict:
    config, info = m["kubernetes"], m["nodes"]
    vip, port = config["vip"], config["port"]
    client, sport = info["client"]["ip"], http["src_port"]
    if (http["exit"] != 0 or http["status"] != 200 or http["body"] != backend or http["src"] != client
            or not 0 < sport <= 65535):
        raise ValueError(f"client did not reach {backend} through {vip}: {http}")
    border = m["irb"]["external"]["border"]
    spines = {link.peer for link in fabric_links(m, border)}
    packets = {}
    for key in taps(m):
        decode = decode_wire if key in spines else decode_access
        rows = [decode(frame, with_payload=True) for frame in frames[key]]
        if any(row is None for row in rows):
            raise ValueError(f"malformed packet at {key}")
        packets[key] = rows
    reference = _exchange(packets["handoff"], client, sport, vip, port)
    (_, get), (_, reply) = reference
    if (not get.startswith(f"GET /?efl={http['nonce']} HTTP/1.".encode())
            or not reply.startswith(b"HTTP/1.1 200 ") or reply.partition(b"\r\n\r\n")[2].strip() != backend.encode()):
        raise ValueError("CE capture does not contain this HTTP request and backend identity")

    tunnel, ingress, legs = [], set(), {"request": set(), "reply": set()}
    for spine in spines:
        for row in packets[spine]:
            if not row.get("tcp_payload") or {row["inner_src"], row["inner_dst"]} != {client, vip}:
                continue
            forward = row["inner_src"] == client
            src, dst = (row["outer_src"], row["outer_dst"]) if forward else (row["outer_dst"], row["outer_src"])
            leaf, = (node for node in origins if info[node]["vtep"] == dst)
            macs = (info[border]["rmac"], info[leaf]["rmac"])
            if (src != info[border]["vtep"] or row["vni"] != m["irb"]["l3vni"]
                    or (row["inner_src_mac"], row["inner_dst_mac"]) != (macs if forward else macs[::-1])):
                raise ValueError(f"wrong VXLAN path via {spine}")
            ingress.add(leaf)
            legs["request" if forward else "reply"].add(spine)
            tunnel.append(row)
    leaf, = ingress
    request_spine, = legs["request"]
    reply_spine, = legs["reply"]
    if _exchange(tunnel, client, sport, vip, port) != reference:
        raise ValueError("VXLAN payload differs from the CE exchange")
    names = kube.workers(m["name"])
    remote = names[leaf] != backend
    if remote:
        nat_port, = {row["tcp_src"] for row in packets[f"{leaf}-pod"]
                     if row.get("tcp_payload") and row["inner_src"] == worker_ips[leaf] and row["inner_dst"] == pod}
    for entry in names:
        if packets[f"{entry}-management"]:
            raise ValueError(f"Service traffic reached {entry}'s management interface")
        for key in (entry, f"{entry}-worker"):
            if entry == leaf:
                if _exchange(packets[key], client, sport, vip, port) != reference:
                    raise ValueError(f"Service exchange changed at {key}")
            elif packets[key]:
                raise ValueError(f"duplicate Service traffic at {key}")
        interconnect = packets[f"{entry}-pod"]
        if remote:
            if _exchange(interconnect, worker_ips[leaf], nat_port, pod, port) != reference:
                raise ValueError(f"cross-worker exchange changed at {entry}")
        elif interconnect:
            raise ValueError("local Service traffic used the worker interconnect")
    return {
        "ingress": leaf, "backend": backend, "pod": pod, "vni": m["irb"]["l3vni"],
        "request_spine": request_spine, "reply_spine": reply_spine, "remote_backend": remote,
    }


def trace(session: Session, origins: set[str], backend: str, pod: str, worker_ips: dict[str, str]) -> dict:
    m = session.manifest
    sources = taps(m)
    image = read_versions()["HOST_IMAGE"]

    def open_tap(tap: Tap):
        container = tap.node if tap.worker else session.run.container(tap.node)
        return Capture(container, tap.iface, WINDOW, bpf=tap.bpf, own_process_group=True,
                       image=image if tap.worker else None, snaplen=512)

    def probe():
        frames, statuses = {}, {}

        def save(key: str, task: Future[Capture]) -> None:
            if task.exception() is not None:
                return
            capture = task.result()
            pcap, log = capture.finish()
            session.save("wire", key + ".pcap", pcap)
            session.save("wire", key + ".log", log)
            frames[key], statuses[key] = capture_frames_and_status(capture.listening, pcap, log)

        start = time.monotonic()
        with (
            handle_termination(defer=True) as pending,
            ExitStack() as stack,
            ThreadPoolExecutor(max_workers=len(sources)) as pool,
        ):
            tasks = []
            for key, tap in sources.items():
                task = pool.submit(open_tap, tap)
                stack.callback(save, key, task)
                tasks.append(task)
            ready = all(task.result().listening for task in tasks)
            if pending:
                raise KeyboardInterrupt
            if not ready:
                raise RuntimeError("a Service capture did not start")
            http = request(session.run, "client", m["kubernetes"]["vip"], secrets.token_hex(6))
            session.save("client", "curl.json", json.dumps(http, indent=2))
            elapsed = time.monotonic() - start
        observed = {"client": http, "captures": statuses, "request_finished_s": elapsed}
        if elapsed >= WINDOW or not all(status["complete"] for status in statuses.values()):
            return False, observed
        observed.update(path(m, frames, http, origins, backend, pod, worker_ips))
        return True, observed

    expected = {"origins": sorted(origins), "backend": backend, "pod": pod, "vni": m["irb"]["l3vni"]}
    return session.check("kube.wire", "client", expected, probe, retry=False)

import json

from scripts.fault_evpn import response_file

PHASES = ("before", "during", "after")
CONFIG = "show-running-config.txt"


def replay(path, checks, expect, commands_for, observe):
    views, folders = {}, {}
    for phase in PHASES:
        check = checks[f"fault.state.{phase}"]
        folder = folders[phase] = (path / check["expected"]["view"]).parent
        observed = str(folder.relative_to(path) / "observed.json")
        assert folder.name == check["id"] and check["observed"]["value"] == {"view": observed, "mismatch": {}}, check
        expected, views[phase] = (json.loads((folder / name).read_text()) for name in ("expected.json", "observed.json"))
        assert views[phase] == expected == expect(phase), phase
        assert sorted(check["node"].split(",")) == sorted(expected), check["node"]
        commands = commands_for(expected)
        files = {node: {layer: folder / node / response_file(layer, argv) for layer, argv in layers.items()}
                 for node, layers in commands.items()}
        saved = {folder / "expected.json", folder / "observed.json", *(f for row in files.values() for f in row.values())}
        assert {f for f in folder.rglob("*") if f.is_file()} == saved, phase
        raw = {node: {layer: f.read_text() for layer, f in layers.items()} for node, layers in files.items()}
        assert observe(raw, commands) == views[phase], phase
    assert len({folder.parent for folder in folders.values()}) == 1 and views["before"] == views["after"]
    for node in (node for node, layers in views["before"].items() if "config" in layers):
        assert len({(folders[phase] / node / CONFIG).read_bytes() for phase in ("before", "after")}) == 1, node
    return views, folders

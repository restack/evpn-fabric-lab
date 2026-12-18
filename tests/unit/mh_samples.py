import json
import tarfile
from pathlib import Path

from scripts import render

LAB = "06-evpn-multihoming"
FIXTURES = Path(__file__).parents[1] / "fixtures" / "multihoming"
SCENARIOS = {"steady": None, "down1": "member1-down", "down2": "member2-down", "prefer2": "df-preference"}


def manifest(tmp_path):
    return render.render(LAB, "dual", tmp_path)


with tarfile.open(FIXTURES / "states.tar.xz") as archive:
    RECORDS = {item.name: archive.extractfile(item).read().decode() for item in archive}


def sample(phase, node, key):
    return json.loads(RECORDS[f"{phase}/{node}/{key}"])

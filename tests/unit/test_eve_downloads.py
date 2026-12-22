import hashlib
import re
from pathlib import Path

import pytest

from scripts import eve_export, eve_plan
from scripts.runtime import ROOT

SITE = ROOT / ".site"
LIST = (SITE / "src" / "lib" / "downloads.ts").read_text()
PUBLIC = SITE / "public" / "eve" / "7.4.0-2"


def approved() -> dict[str, tuple[str, int]]:
    rows = re.findall(r"file: '([^']+)',\s*profile: '([^']+)',\s*shape: '[^']+',\s*bytes: (\d+),\s*sha256: '([0-9a-f]{64})'", LIST)
    return {profile: (file, int(size), digest) for file, profile, size, digest in rows}


def test_the_site_offers_only_the_two_topology_zips():
    assert sorted(approved()) == ["base", "leaf3"]
    assert sorted(path.name for path in PUBLIC.iterdir()) == sorted(file for file, _, _ in approved().values())
    assert sorted(path.relative_to(SITE / "public").as_posix() for path in (SITE / "public" / "eve").rglob("*")) == [
        "eve/7.4.0-2", *sorted(f"eve/7.4.0-2/{file}" for file, _, _ in approved().values())
    ]


@pytest.mark.parametrize("profile", ["base", "leaf3"])
def test_each_download_is_the_exact_make_eve_export_zip(profile):
    file, size, digest = approved()[profile]
    served = (PUBLIC / file).read_bytes()
    built = eve_export.export(profile, eve_plan.plan(eve_plan.LAB, profile))[file]
    assert served == built
    assert (len(served), hashlib.sha256(served).hexdigest()) == (size, digest)

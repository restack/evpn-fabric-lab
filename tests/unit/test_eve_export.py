import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import zipfile
from xml.etree import ElementTree

import pytest

from scripts import eve_export, eve_plan, render
from scripts.runtime import ROOT

LAB = "03-evpn-l2"
GENUINE = {
    "base": "9b67c1ebe2af72bedb2984848fcc4bb00be05f873c97ec58fb5782db261939be",
    "leaf3": "e08df6bb8e320143a0770f98e687ff87e750ca55c5d4fccbf8388df7295bbf69",
}
ZIPS = {
    "base": "25f42ea533f8a003244563925144dd8a46f41aaf007271976ba8546ff7beb2cd",
    "leaf3": "6a2a5470854ec5efe74bb192fd19b7a071533b6e1f7163d39c10207540caa4e8",
}
DOCKERFILE = b'FROM evpn-fabric-lab/host:0.15-1\nCMD ["/bin/sleep", "infinity"]\n'
DOCKERFILE_SHA = "77aea6e98446df414d42ae13375a5dc99a4e883cd5424c0bd2218680e5fc0fb6"
RESTORE = (ROOT / "scripts" / "eve_restore.py").read_bytes()
GUIDE = ROOT / "labs" / LAB / "eve-native.md"
RESULTS = ROOT / "docs" / "integration-results.md"
HASH_ROW = re.compile(r"^\| `(efl-native-[a-z0-9]+(?:\.zip|-setup\.tar))` \| `([0-9a-f]{64})` \|$", re.M)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def genuine(profile):
    return (ROOT / "labs" / LAB / "eve" / f"efl-native-{profile}.unl").read_bytes()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / "labs" / LAB / "eve").mkdir(parents=True)
    (root / "scripts").mkdir()
    for profile in eve_plan.PROFILES:
        (root / "labs" / LAB / "eve" / f"efl-native-{profile}.unl").write_bytes(genuine(profile))
    (root / "scripts" / "eve_restore.py").write_bytes(RESTORE)
    monkeypatch.setattr(eve_export, "ROOT", root)
    monkeypatch.setattr(eve_plan, "OUT", tmp_path / "build" / "eve")
    return root


def out(tmp_path, profile="base"):
    return tmp_path / "build" / "eve" / LAB / profile / eve_export.EXPORT


def files(root):
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


def test_the_tracked_files_are_the_genuine_eve_exports_without_a_lab_id():
    for profile, digest in GENUINE.items():
        data = genuine(profile)
        assert sha(data) == digest
        assert b' id="' not in data.split(b"\n")[1] and f'<lab name="efl-native-{profile}" '.encode() in data


@pytest.mark.parametrize("profile", eve_plan.PROFILES)
def test_export_writes_a_stored_zip_of_the_genuine_file_and_a_setup_tar(repo, tmp_path, capsys, profile):
    name = f"efl-native-{profile}"
    plan = {path: text.encode() for path, text in eve_plan.plan(LAB, profile).items()}

    assert eve_export.main(["--lab", LAB, "--profile", profile]) == 0

    written = files(out(tmp_path, profile))
    zipped, tarred = written[f"{name}.zip"], written[f"{name}-setup.tar"]
    assert sorted(written) == sorted([eve_plan.RECORD, f"{name}.zip", f"{name}-setup.tar"])
    assert json.loads(written[eve_plan.RECORD]) == {f"{name}-setup.tar": sha(tarred), f"{name}.zip": sha(zipped)}
    assert capsys.readouterr().out.splitlines() == [
        f"{sha(zipped)}  {out(tmp_path, profile) / f'{name}.zip'}",
        f"{sha(tarred)}  {out(tmp_path, profile) / f'{name}-setup.tar'}",
    ]
    assert sha(zipped) == ZIPS[profile]

    with zipfile.ZipFile(io.BytesIO(zipped)) as archive:
        [info] = archive.infolist()
        assert (info.filename, info.compress_type, info.date_time) == (f"{name}.unl", zipfile.ZIP_STORED, (1980, 1, 1, 0, 0, 0))
        assert (info.create_system, info.external_attr >> 16, archive.comment) == (3, 0o100644, b"")
        assert sha(archive.read(info)) == GENUINE[profile]

    setup = {**plan, eve_plan.RECORD: eve_plan.record(plan), "restore.py": RESTORE, "host/Dockerfile": DOCKERFILE}
    assert len(tarred) % tarfile.RECORDSIZE == 0 and tarred[257:263] == b"ustar\x00"
    with tarfile.open(fileobj=io.BytesIO(tarred), mode="r:") as archive:
        members = archive.getmembers()
        assert [member.name for member in members] == [f"{name}/{path}" for path in sorted(setup)]
        for member in members:
            assert member.isreg() and (member.mode, member.mtime, member.uid, member.gid) == (0o644, 0, 0, 0)
            assert (member.uname, member.gname) == ("", "")
            assert archive.extractfile(member).read() == setup[member.name.split("/", 1)[1]]
    assert json.loads(setup[eve_plan.RECORD]) == {path: sha(data) for path, data in plan.items()}
    assert sha(DOCKERFILE) == DOCKERFILE_SHA


def test_reruns_are_byte_identical_and_leave_the_plan_output_alone(repo, tmp_path):
    plan_out = tmp_path / "build" / "eve" / LAB / "base"
    assert eve_plan.main(["--lab", LAB]) == 0
    (plan_out / "wiring.md").write_text("operator copy\n")
    before = files(plan_out)

    assert eve_export.main(["--lab", LAB]) == 0
    first = files(out(tmp_path))
    assert eve_export.main(["--lab", LAB]) == 0

    assert files(out(tmp_path)) == first
    assert {path: data for path, data in files(plan_out).items() if not path.startswith("export/")} == before
    with tarfile.open(out(tmp_path) / "efl-native-base-setup.tar") as archive:
        assert archive.extractfile("efl-native-base/wiring.md").read() == eve_plan.plan(LAB, "base")["wiring.md"].encode()


@pytest.mark.parametrize("profile", eve_plan.PROFILES)
def test_the_tar_unpacks_into_one_sealed_folder(repo, tmp_path, profile):
    assert eve_export.main(["--lab", LAB, "--profile", profile]) == 0
    target = tmp_path / "unpacked"
    with tarfile.open(out(tmp_path, profile) / f"efl-native-{profile}-setup.tar") as archive:
        archive.extractall(target, filter="data")

    [folder] = target.iterdir()
    unpacked = files(folder)
    record = json.loads(unpacked.pop(eve_plan.RECORD))
    assert folder.name == f"efl-native-{profile}"
    assert (unpacked.pop("restore.py"), unpacked.pop("host/Dockerfile")) == (RESTORE, DOCKERFILE)
    assert record == {path: sha(data) for path, data in unpacked.items()}
    assert sorted(record) == sorted(eve_plan.plan(LAB, profile))


def unpacked_helper(folder, monkeypatch):
    spec = importlib.util.spec_from_file_location("unpacked_restore", folder / "restore.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("profile", eve_plan.PROFILES)
def test_the_unpacked_restore_helper_expects_the_zipped_layout(repo, tmp_path, monkeypatch, profile):
    name = f"efl-native-{profile}"
    assert eve_export.main(["--lab", LAB, "--profile", profile]) == 0
    with tarfile.open(out(tmp_path, profile) / f"{name}-setup.tar") as archive:
        archive.extractall(tmp_path / "eve", filter="data")
    with zipfile.ZipFile(out(tmp_path, profile) / f"{name}.zip") as archive:
        lab = ElementTree.fromstring(archive.read(f"{name}.unl"))
    helper = unpacked_helper(tmp_path / "eve" / name, monkeypatch)

    plan = helper.load(tmp_path / "eve" / name)

    manifest = json.loads(eve_plan.plan(LAB, profile)["manifest.json"])
    zipped = [(node.get("name"), int(node.get("id")), node.get("image")) for node in lab.iter("node")]
    expected = [(node.name, node.eve_id, helper.IMAGES["router" if node.router else "host"]) for node in plan.nodes]
    assert plan.profile == profile and sorted(expected, key=lambda row: row[1]) == zipped
    assert {node.name: node.role for node in plan.nodes} == {name: spec["role"] for name, spec in manifest["nodes"].items()}
    assert helper.EVE_IDS[profile] == {name: number for number, name in enumerate(eve_export.IDS[profile], 1)}
    images = render.load_images()
    assert helper.IMAGES == {"router": images["router"], "host": images["host"] + eve_export.HOST_SUFFIX}
    assert helper.HOST_CMD == ["/bin/sleep", "infinity"] and f"CMD {json.dumps(helper.HOST_CMD)}\n".encode() in DOCKERFILE


MUTATIONS = [
    ('<lab name="efl-native-base" ', '<lab name="efl-native-base" id="e9b906d3-c0de-4b55-8713-35333da8c923" ', "attributes ['id']"),
    ('<lab name="efl-native-base" ', '<lab name="efl-native-leaf3" ', "<lab> name is 'efl-native-leaf3'"),
    ('id="1" name="spine1"', 'id="7" name="spine1"', "node spine1 id is '7', expected '1'"),
    ('name="leaf2" type="docker"', 'name="leaf02" type="docker"', "nodes ['spine1', 'spine2', 'leaf1', 'leaf02'"),
    ('type="docker" template="docker"', 'type="qemu" template="docker"', "node spine1 type is 'qemu'"),
    ('template="docker" image="evpn-fabric-lab/frr', 'template="iol" image="evpn-fabric-lab/frr', "template is 'iol'"),
    ('image="evpn-fabric-lab/frr:10.7.1-1"', 'image="evpn-fabric-lab/frr:10.7.0-1"', "node spine1 image is"),
    ('image="evpn-fabric-lab/host:0.15-1-eve-abscmd"', 'image="evpn-fabric-lab/host:0.15-1"', "node hosta image is"),
    ('console="telnet" e0dhcp', 'console="telnet" password="secret" e0dhcp', "attributes ['password']"),
    ('<interface id="2" name="eth2"', '<interface id="2" name="eth3"', "node spine1 port 2 name is 'eth3'"),
    ('<interface id="1" name="eth1" type="ethernet" network_id="1"',
     '<interface id="0" name="eth0" type="ethernet" network_id="1"', "eth0 stays unconnected"),
    ('<interface id="1" name="eth1" type="ethernet" network_id="1"',
     '<interface id="01" name="eth1" type="ethernet" network_id="1"', "interface id '01'"),
    ('ethernet="4"', 'ethernet="5"', "node leaf1 ethernet is '5', expected '4'"),
    ('name="eth1" type="ethernet" network_id="5"', 'name="eth1" type="ethernet" network_id="6"', "network 5 joins"),
    ('name="eth1" type="ethernet" network_id="6"', 'name="eth1" type="ethernet" network_id="0"', "network 6 joins"),
    ('type="bridge" name="L1-', 'type="pnet0" name="L1-', "network 1 type is 'pnet0'"),
    ('type="bridge" name="L6-', 'type="cloud" name="L6-', "network 6 type is 'cloud'"),
    ("L5-leaf1.eth3-hosta.eth1", "L5-leaf1.eth3-hostA.eth1", "network 5 name is 'L5-leaf1.eth3-hostA.eth1'"),
    ('<network id="2" ', '<network id="9" ', "network 2 id is '9'"),
    ("    </networks>", '      <network id="7" smart="0"/>\n    </networks>', "7 networks differ from the plan's 6 links"),
    ("    </nodes>", "    </nodes>\n    <textobjects/>", "<topology> holds ['nodes', 'textobjects', 'networks']"),
    ("  </topology>", "  </topology>\n  <objects/>", "<lab name=\"efl-native-base\"> holds"),
    ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n',
     '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<!DOCTYPE lab [<!ENTITY x "y">]>\n', "no DOCTYPE"),
    ("<topology>", "<!-- edited --><topology>", "no DOCTYPE, entities or comments"),
    ("  <topology>", "  stray<topology>", "stray text"),
    ("</lab>", "", "not valid UTF-8 XML"),
    ('e0dhcp="0"', 'e0dhcp="1"', "node spine1 e0dhcp is '1', expected '0'"),
    ('dock_ipv6="0"', 'dock_ipv6="1"', "node spine1 dock_ipv6 is '1', expected '0'"),
    ('config="0"', 'config="1"', "node spine1 config is '1', expected '0'"),
    ('sat="-1" icon="Router.png"', 'sat="2" icon="Router.png"', "node spine1 sat is '2', expected '-1'"),
    ('ram="512"', 'ram="128"', "node spine1 ram is '128', expected '512'"),
    ('network_id="1" vid="1"', 'network_id="1" vid="10"', "node spine1 port 1 vid is '10', expected '1'"),
    ('smart="0"', 'smart="1"', "network 1 smart is '1', expected '0'"),
    ('native_vlan="1"', 'native_vlan="10"', "network 1 native_vlan is '10', expected '1'"),
    ('vlan8021ad="0"', 'vlan8021ad="1"', "network 1 vlan8021ad is '1', expected '0'"),
    ('l2filter_lacp="0"', 'l2filter_lacp="1"', "network 1 l2filter_lacp is '1', expected '0'"),
]


@pytest.mark.parametrize("old, new, message", MUTATIONS)
def test_a_mismatched_export_is_refused_before_any_write(repo, tmp_path, capsys, old, new, message):
    text = genuine("base").decode()
    assert old in text
    (repo / "labs" / LAB / "eve" / "efl-native-base.unl").write_bytes(text.replace(old, new, 1).encode())

    assert eve_export.main(["--lab", LAB]) == 1

    assert message in capsys.readouterr().err
    assert not (tmp_path / "build").exists()


def test_cosmetic_layout_edits_are_left_alone(repo, tmp_path):
    edited = genuine("base").replace(b'left="300" top="100"', b'left="320" top="90"').replace(b'icon="lan.png"', b'icon="cloud.png"')
    (repo / "labs" / LAB / "eve" / "efl-native-base.unl").write_bytes(edited)

    assert eve_export.main(["--lab", LAB]) == 0

    with zipfile.ZipFile(out(tmp_path) / "efl-native-base.zip") as archive:
        assert archive.read("efl-native-base.unl") == edited


def test_non_utf8_bytes_are_refused(repo, tmp_path, capsys):
    (repo / "labs" / LAB / "eve" / "efl-native-base.unl").write_bytes(genuine("base").replace(b'author="efl"', b'author="\xff"'))

    assert eve_export.main(["--lab", LAB]) == 1

    assert "not valid UTF-8 XML" in capsys.readouterr().err and not (tmp_path / "build").exists()


def test_each_profile_needs_its_own_export(repo, tmp_path, capsys):
    leaf3 = repo / "labs" / LAB / "eve" / "efl-native-leaf3.unl"
    leaf3.unlink()

    assert eve_export.main(["--lab", LAB, "--profile", "leaf3"]) == 1
    assert f"labs/{LAB}/eve/efl-native-leaf3.unl is missing" in capsys.readouterr().err

    shutil.copy(repo / "labs" / LAB / "eve" / "efl-native-base.unl", leaf3)
    assert eve_export.main(["--lab", LAB, "--profile", "leaf3"]) == 1
    assert "<lab> name is 'efl-native-base', expected 'efl-native-leaf3'" in capsys.readouterr().err

    leaf3.write_bytes(genuine("leaf3").replace(b'<node id="5" name="leaf3"', b'<node id="7" name="leaf3"'))
    assert eve_export.main(["--lab", LAB, "--profile", "leaf3"]) == 1
    assert "node leaf3 id is '7', expected '5'" in capsys.readouterr().err
    assert not (tmp_path / "build").exists()


@pytest.mark.parametrize("argv", [["--lab", "02-evpn-l2"], ["--lab", LAB, "--profile", "leaf4"], []])
def test_a_wrong_lab_or_profile_is_a_usage_error(repo, tmp_path, argv, monkeypatch):
    monkeypatch.delenv("LAB", raising=False)
    monkeypatch.delenv("EVE_PROFILE", raising=False)

    with pytest.raises(SystemExit) as stop:
        eve_export.main(argv)

    assert stop.value.code == 2 and not (tmp_path / "build").exists()


def test_the_restore_script_must_be_present_and_plain(repo, tmp_path, capsys):
    restore = repo / "scripts" / "eve_restore.py"
    restore.unlink()
    assert eve_export.main(["--lab", LAB]) == 1
    assert "scripts/eve_restore.py is missing" in capsys.readouterr().err

    (tmp_path / "elsewhere.py").write_bytes(RESTORE)
    restore.symlink_to(tmp_path / "elsewhere.py")
    assert eve_export.main(["--lab", LAB]) == 1
    assert "scripts/eve_restore.py is not a regular file in the repository" in capsys.readouterr().err
    assert not (tmp_path / "build").exists()


def test_a_symlinked_export_or_folder_is_refused(repo, tmp_path, capsys):
    folder = repo / "labs" / LAB / "eve"
    moved = tmp_path / "moved"
    folder.rename(moved)
    folder.symlink_to(moved, target_is_directory=True)
    assert eve_export.main(["--lab", LAB]) == 1
    assert f"labs/{LAB}/eve/efl-native-base.unl is not a regular file" in capsys.readouterr().err

    folder.unlink()
    folder.mkdir()
    (folder / "efl-native-base.unl").symlink_to(moved / "efl-native-base.unl")
    assert eve_export.main(["--lab", LAB]) == 1
    assert "is not a regular file" in capsys.readouterr().err
    assert not (tmp_path / "build").exists()


def test_a_special_file_is_refused_without_being_opened(repo, tmp_path, capsys):
    source = repo / "labs" / LAB / "eve" / "efl-native-base.unl"
    source.unlink()
    os.mkfifo(source)
    result = []
    worker = threading.Thread(target=lambda: result.append(eve_export.main(["--lab", LAB])), daemon=True)
    worker.start()
    worker.join(5)
    hung = worker.is_alive()
    if hung:
        os.close(os.open(source, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(5)

    assert not hung and result == [1]
    assert "is not a regular file" in capsys.readouterr().err
    assert stat.S_ISFIFO(os.lstat(source).st_mode) and not (tmp_path / "build").exists()


def test_an_edited_artifact_or_redirected_output_blocks_the_write(repo, tmp_path, capsys):
    assert eve_export.main(["--lab", LAB]) == 0
    archive = out(tmp_path) / "efl-native-base.zip"
    archive.write_bytes(b"operator copy")
    before = files(out(tmp_path))

    assert eve_export.main(["--lab", LAB]) == 1
    err = capsys.readouterr().err
    assert "efl-native-base.zip (differs from this export and from the last one make eve-export recorded)" in err
    assert "eve-plan" not in err
    assert files(out(tmp_path)) == before

    shutil.rmtree(out(tmp_path))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    out(tmp_path).symlink_to(elsewhere, target_is_directory=True)
    assert eve_export.main(["--lab", LAB]) == 1
    assert f"{out(tmp_path)} (not a plain directory)" in capsys.readouterr().err
    assert list(elsewhere.iterdir()) == []


@pytest.fixture(scope="module")
def delivered():
    return {profile: eve_export.export(profile, eve_plan.plan(LAB, profile)) for profile in eve_plan.PROFILES}


@pytest.mark.parametrize("doc", [GUIDE, RESULTS], ids=["guide", "results"])
@pytest.mark.parametrize("profile", eve_plan.PROFILES)
def test_the_published_hash_tables_match_a_fresh_export(delivered, profile, doc):
    rows = HASH_ROW.findall(doc.read_text())
    published = [(name, digest) for name, digest in rows if name.startswith(f"efl-native-{profile}")]

    assert sorted(published) == sorted((name, sha(data)) for name, data in delivered[profile].items())


@pytest.mark.parametrize("profile", eve_plan.PROFILES)
def test_the_guide_unpacks_only_the_delivered_setup_tar(delivered, tmp_path, profile):
    [digest] = re.findall(rf"^    {profile}\) tar_sha=([0-9a-f]{{64}}) ;;$", GUIDE.read_text(), re.M)
    name = f"efl-native-{profile}-setup.tar"
    archive = tmp_path / name

    def check():
        return subprocess.run(["sha256sum", "-c", "-"], input=f"{digest}  {name}\n", cwd=tmp_path, capture_output=True,
                              text=True, check=False, env={**os.environ, "LC_ALL": "C"})

    archive.write_bytes(delivered[profile][name])
    valid = check()
    assert (valid.returncode, valid.stdout) == (0, f"{name}: OK\n")
    archive.write_bytes(delivered[profile][name][:-1] + b"\x01")
    assert check().returncode == 1

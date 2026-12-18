from copy import deepcopy

import pytest

from scripts.render import render
from scripts.tenants import pair


@pytest.fixture(scope="module", params=["05-multi-tenancy", "05-multi-tenancy-stretched"])
def fabric(tmp_path_factory, request):
    return render(request.param, "pair", tmp_path_factory.mktemp("pair"))


def test_tenant_identity_survives_serialization(fabric):
    a, b = pair(fabric)
    assert (a["vrf"], b["vrf"]) == ("tenant-a", "tenant-b")
    assert (a["pattern"], b["pattern"]) == ("aa", "cc")


def test_tenants_may_be_renamed(fabric):
    m = deepcopy(fabric)
    a, b = m["tenancy"]["tenants"]
    a["vrf"], b["vrf"] = "blue", "green"
    assert pair(m) == (a, b)


@pytest.mark.parametrize("change", [
    lambda m, a, b: m.update(overlay="none"),
    lambda m, a, b: m.update(lab="04-symmetric-irb"),
    lambda m, a, b: m.pop("tenancy"),
    lambda m, a, b: m["tenancy"].update(case="external"),
    lambda m, a, b: m["tenancy"]["tenants"].pop(),
    lambda m, a, b: m["tenancy"]["tenants"].reverse(),
    lambda m, a, b: m["tenancy"]["tenants"].append(a),
    lambda m, a, b: m["nodes"]["hostd"].update(ip="192.168.10.53"),
    lambda m, a, b: m["nodes"]["hostd"].update(mac=m["nodes"]["hostb"]["mac"]),
    lambda m, a, b: m["nodes"]["hostb"].update(role="leaf"),
    lambda m, a, b: m["nodes"].update(border1=m["nodes"]["leaf1"]),
    lambda m, a, b: a.update(pattern="cc"),
    lambda m, a, b: a.update(vrf=b["vrf"]),
    lambda m, a, b: b.update(table=a["table"]),
    lambda m, a, b: b.update(l3vni=a["l3vni"]),
    lambda m, a, b: b.update(l3rt=a["l3rt"]),
    lambda m, a, b: b.update(l3rds=a["l3rds"]),
    lambda m, a, b: b["access"].pop("leaf2"),
    lambda m, a, b: a["access"]["leaf2"].update(host="hostd"),
    lambda m, a, b: b["access"]["leaf1"].update(port="eth3"),
    lambda m, a, b: b["access"]["leaf2"].update(host_if="eth8"),
    lambda m, a, b: b["access"]["leaf1"].update(gateway_mac=a["access"]["leaf1"]["gateway_mac"]),
    lambda m, a, b: a["access"]["leaf1"].update(rd=b["access"]["leaf1"]["rd"]),
    lambda m, a, b: b["access"]["leaf2"].update(rt=a["access"]["leaf2"]["rt"]),
    lambda m, a, b: b["access"]["leaf1"].update(vlan=a["access"]["leaf1"]["vlan"]),
    lambda m, a, b: b["access"]["leaf1"].update(subnet="192.168.30.0/24"),
    lambda m, a, b: m["links"].append(m["links"][-1]),
    lambda m, a, b: b["access"]["leaf2"].update(gw_if="wrong"),
    lambda m, a, b: a.update(l3svi=b["l3svi"]),
    lambda m, a, b: b.update(vrf=None),
])
def test_rejects_an_ambiguous_manifest(fabric, change):
    m = deepcopy(fabric)
    change(m, *m["tenancy"]["tenants"])
    with pytest.raises(ValueError):
        pair(m)

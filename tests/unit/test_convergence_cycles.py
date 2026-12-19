import pytest

from scripts import lab, render
from scripts.runtime import CORE_CONVERGENCE, MH_FAULTS, OPTIONAL_CONVERGENCE
from tests.integration import test_labs as cycles

LAB = "07-failure-convergence"


@pytest.mark.parametrize("bfd", [False, True])
def test_three_independent_deployments_and_optional_pairs(bfd):
    mh = "06-evpn-multihoming"
    earlier = [cfg for cfg in cycles.CYCLES if cfg[0] not in (LAB, mh)]
    runs = list(cycles.deployments(bfd))
    assert [p.values for p in runs if p.values[0] not in (LAB, mh)] == earlier
    members = [p for p in runs if p.values[0] == mh]
    assert [p.values[2] for p in members] == [MH_FAULTS] * 3
    assert len({p.id for p in members}) == 3
    planned = [p for p in runs if p.values[0] == LAB]
    assert [p.values[2] for p in planned[:3]] == [CORE_CONVERGENCE] * 3
    assert len({p.id for p in planned}) == len(planned) == 3 + bfd
    if bfd:
        faults = planned[-1].values[2]
        assert faults == (OPTIONAL_CONVERGENCE + OPTIONAL_CONVERGENCE[::-1]) * 2 + OPTIONAL_CONVERGENCE


@pytest.mark.parametrize("damage", ["missing", "unflagged", "wrong command", "other node", "required", "duplicates"])
def test_only_the_generated_optional_queries_may_have_no_result(tmp_path, damage):
    m = render.render(LAB, "index", tmp_path / "build")
    index = [{"file": f"{node}/{file}", "argv": ["docker", "exec", f"clab-{m['name']}-{node}", *argv],
              "returncode": 0, "node": node}
             for node in m["nodes"] for file, argv in lab.convergence_state(m, node)]
    first = index[0]
    for node in m["nodes"]:
        for file, argv in lab.optional_diagnostics(m, node).items():
            index.append({"file": f"{node}/{file}", "argv": ["docker", "exec", f"clab-{m['name']}-{node}", *argv],
                          "returncode": 1, "node": node, "optional": True})
    cycles.check_collection(m, index)
    match damage:
        case "missing":
            index.pop()
        case "unflagged":
            del index[-1]["optional"]
        case "wrong command":
            index[-1]["argv"][-1] = "wrong"
        case "other node":
            index[-1]["node"] = "hosta"
        case "required":
            first.update(optional=True, returncode=2)
        case "duplicates":
            index.append(first)
    with pytest.raises(AssertionError):
        cycles.check_collection(m, index)

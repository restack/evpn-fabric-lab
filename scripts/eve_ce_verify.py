"""Check the fabric end of the Lab 04 handoff. Only the logical manifest includes ce1."""
from __future__ import annotations

from typing import TYPE_CHECKING

from scripts import verify_irb

if TYPE_CHECKING:
    from scripts.verify import Session

LAB = "04-irb-external"


def checks(session: Session) -> list[dict]:
    logical, deployed = session.manifest, session.run.manifest
    irb = logical.get("irb")
    external = irb.get("external") if isinstance(irb, dict) else None
    if logical.get("lab") != LAB or deployed.get("lab") != LAB or not isinstance(external, dict):
        raise ValueError(f"the EVE CE verifier needs {LAB} with its CE, not {logical.get('lab')}")
    ce = external.get("ce")
    if logical["nodes"].get(ce, {}).get("role") != "ce":
        raise ValueError(f"the logical render has no CE named {ce!r}")
    to_ce = [link for link in logical["links"] if ce in (link["a"], link["b"])]
    if len(to_ce) != 1 or external.get("border") not in (to_ce[0]["a"], to_ce[0]["b"]):
        raise ValueError(f"the logical render needs exactly one {ce} link, to the border, got {to_ce}")
    if deployed["nodes"] != {name: spec for name, spec in logical["nodes"].items() if name != ce}:
        raise ValueError(f"the deployment must hold every logical node except {ce}, got {sorted(deployed['nodes'])}")
    if deployed["links"] != [link for link in logical["links"] if link != to_ce[0]]:
        raise ValueError(f"the deployment must hold every logical link except the one to {ce}")
    return verify_irb.checks(session, ce_reachable=False)

from dataclasses import dataclass

from scripts.convergence import link
from scripts.runtime import MH_FAULTS

PES = ("leaf1", "leaf2")
REMOTE = "leaf3"
LEAVES = (*PES, REMOTE)
MEMBER_LOSS = {"member1-down": "leaf1", "member2-down": "leaf2"}


@dataclass(frozen=True)
class Segment:
    manifest: dict
    scenario: str | None = None
    control_source: str | None = None

    def __post_init__(self):
        if self.scenario is not None and self.scenario not in MH_FAULTS:
            raise ValueError(f"unknown multihoming scenario {self.scenario!r}")
        if self.manifest["lab"] != "06-evpn-multihoming" or set(self.ports) != set(PES):
            raise ValueError("expected the two attachment leaves of Lab 06")
        if self.control_source is not None and self.control_source not in self.control_addresses:
            raise ValueError(f"unconfigured control source {self.control_source}")

    @property
    def control_addresses(self) -> tuple[str, ...]:
        if "control_ip" not in self.mh:
            return ()
        return (self.mh["control_ip"], *self.mh.get("control_alternates", ()))

    @property
    def mh(self) -> dict:
        return self.manifest["multihoming"]

    @property
    def evpn(self) -> dict:
        return self.manifest["evpn"]

    @property
    def ports(self) -> dict:
        return self.mh["attachments"]

    @property
    def nodes(self) -> dict:
        return self.manifest["nodes"]

    @property
    def remote_link(self) -> dict:
        return link(self.manifest, REMOTE, "hostb")

    @property
    def active(self) -> tuple[str, ...]:
        return tuple(pe for pe in PES if pe != MEMBER_LOSS.get(self.scenario))

    def uses_peer_fallback(self, leaf: str) -> bool:
        return self.mh["dataplane"] == "native" and leaf == MEMBER_LOSS.get(self.scenario)

    def preference(self, pe: str) -> int:
        if self.scenario == "df-preference" and pe == "leaf1":
            return self.mh["lower_preference"]
        return self.ports[pe]["preference"]

    @property
    def df(self) -> str:
        return max(self.active, key=self.preference)

    def vteps(self, leaves) -> list[str]:
        return sorted(self.nodes[leaf]["vtep"] for leaf in leaves)

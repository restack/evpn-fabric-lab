from pathlib import Path

from scripts import render
from scripts.verify_capture import decode_access, frames

EVIDENCE = Path(__file__).resolve().parents[1] / "fixtures" / "eve" / "ce1"


def test_the_same_six_untagged_echoes_cross_both_ends_of_the_ce_link():
    manifest, _ = render.build("04-irb-external", "ce406f6aef")
    handoff = manifest["irb"]["external"]
    ips = [manifest["nodes"]["hosta"]["ip"], handoff["approved_ip"]]
    macs = [handoff["border_mac"], handoff["ce_mac"]]
    border = frames((EVIDENCE / "border1-eth3.pcap").read_bytes())
    ce = frames((EVIDENCE / "ce1-eth1.pcap").read_bytes())
    assert len(border) == 6 and border == ce
    identifiers = set()
    for index, frame in enumerate(border):
        reply = index % 2
        packet = decode_access(frame, with_ttl=True)
        assert len(frame) == 1514 and packet["inner_len"] == 1500
        assert packet["inner_vlan"] is None
        assert (packet["inner_src"], packet["inner_dst"]) == (ips[reply], ips[1 - reply])
        assert (packet["inner_src_mac"], packet["inner_dst_mac"]) == (macs[reply], macs[1 - reply])
        assert packet["kind"] == ("icmp-echo-request", "icmp-echo-reply")[reply]
        assert packet["inner_ttl"] == (62, 64)[reply]
        assert packet["icmp_seq"] == index // 2 + 1
        identifiers.add(packet["icmp_id"])
    assert len(identifiers) == 1

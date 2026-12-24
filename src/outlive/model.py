"""Plain data shared by the scanner, the matcher and the reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class Service:
    """One thing a device announced about itself over mDNS."""

    type: str  # "_hue._tcp.local."
    name: str  # "Living room._hue._tcp.local."
    props: Dict[str, str] = field(default_factory=dict)


@dataclass
class Host:
    """One device on the network and everything it told us."""

    ip: str
    mac: str = ""  # "AABBCCDDEEFF"
    hostname: str = ""
    services: List[Service] = field(default_factory=list)
    upnp: List[Dict[str, str]] = field(default_factory=list)

    @property
    def private_mac(self) -> bool:
        """Phones and laptops use made-up addresses, marked by one bit."""
        return len(self.mac) == 12 and bool(int(self.mac[:2], 16) & 0b10)

    @property
    def label(self) -> str:
        """The friendliest name the device gave itself."""
        for info in self.upnp:
            if info.get("friendlyName"):
                return info["friendlyName"]
        for service in self.services:
            label = service.name[: -len(service.type) - 1] if service.name != service.type else ""
            if label:
                return label
        return self.hostname


@dataclass
class Result:
    """What we think a device is, and what would happen without its maker."""

    host: Host
    gadget: str = ""  # key in gadgets.json
    name: str = ""  # brand or product name
    category: str = ""
    verdict: str = "unknown"  # local, partly, cloud, ended, unknown
    note: str = ""
    source: str = ""
    clue: str = ""  # why we think so
    sure: bool = True  # False when the clue is weak

    @property
    def counted(self) -> bool:
        """Only confident matches go into the score."""
        return bool(self.gadget) and self.sure and self.verdict != "unknown"


@dataclass
class Score:
    total: int
    keep: int
    partly: int
    borrowed: int
    ended: int


def score(results: List[Result]) -> Score:
    counted = [r.verdict for r in results if r.counted]
    return Score(
        total=len(counted),
        keep=counted.count("local"),
        partly=counted.count("partly"),
        borrowed=counted.count("cloud"),
        ended=counted.count("ended"),
    )


def headline(s: Score) -> str:
    if not s.total:
        return "No known smart gadgets found"
    of_all = f"of my {s.total} smart gadget" + ("" if s.total == 1 else "s")
    text = f"{s.borrowed or 'None'} {of_all} {'are' if s.borrowed > 1 else 'is'} on borrowed time"
    return text + (f", {s.ended} already cut off" if s.ended else "")

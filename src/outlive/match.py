"""Recognise gadgets from what they say on the network, and judge them."""

from __future__ import annotations

import difflib
import json
from fnmatch import fnmatchcase
from importlib import resources
from typing import Dict, Iterator, List, NamedTuple, Optional

from outlive.model import Host, Result

HOMEKIT = ("_hap._tcp.local.", "_hap._udp.local.")
MATTER = ("_matter._tcp.local.",)
# These say which language a gadget speaks, not what the gadget is.
STANDARDS = {
    "homekit_controller", "matter", "thread", "upnp", "dlna_dmr", "dlna_dms",
    "cast", "ipp", "apple_tv",
}  # fmt: skip
# Recognised, but not a smart gadget, so it never counts in the score.
NOT_GADGETS = {"upnp", "dlna_dmr", "dlna_dms", "thread"}


class Match(NamedTuple):
    strength: int
    gadget: str
    clue: str


WEAK = 30  # anything at or below this is shown as "maybe"


def _load(name: str) -> dict:
    text = (resources.files("outlive") / "data" / name).read_text(encoding="utf-8")
    return json.loads(text)


class Catalog:
    """The bundled gadget data, plus our own notes on top."""

    def __init__(self, data: Optional[dict] = None, notes: Optional[dict] = None) -> None:
        self.data = data or _load("gadgets.json")
        self.notes: Dict[str, dict] = notes if notes is not None else _load("notes.json")
        self.gadgets: Dict[str, dict] = self.data["gadgets"]

    # recognising

    def matches(self, host: Host) -> Iterator[Match]:
        for gadget, mac, hostname in self.data["dhcp"]:
            mac_ok = bool(mac) and fnmatchcase(host.mac, mac)
            name_ok = bool(hostname) and fnmatchcase(host.hostname.lower(), hostname)
            if mac and hostname:
                if mac_ok and name_ok:
                    yield Match(85, gadget, "address and network name")
                elif mac_ok and not host.hostname:
                    # Chip makers share address blocks, so this is only a hint.
                    yield Match(WEAK, gadget, "address only")
            elif mac_ok:
                yield Match(50, gadget, "address")
            elif name_ok:
                yield Match(60, gadget, "network name")

        for service in host.services:
            for gadget, kind, name, props in self.data["mdns"]:
                if service.type != kind:
                    continue
                if name and not fnmatchcase(service.name.lower(), name):
                    continue
                if not all(fnmatchcase(service.props.get(k, "").lower(), v) for k, v in props.items()):
                    continue
                strength = 80 if name or props else 75
                yield Match(strength, gadget, f"announces {kind.split('.')[0]}")
            if service.type in HOMEKIT:
                model = service.props.get("md", "")
                for gadget, wanted in self.data["homekit"]:
                    if model and (
                        wanted in (model, model.split(" ")[0], model.split("-")[0])
                        or ("*" in wanted and fnmatchcase(model, wanted))
                    ):
                        yield Match(90, gadget, "HomeKit model")

        for info in host.upnp:
            for gadget, rule in self.data["ssdp"]:
                if all(info.get(key) == value for key, value in rule.items()):
                    yield Match(70, gadget, "UPnP description")

    def recognise(self, host: Host) -> Result:
        best: Optional[Match] = None
        for match in self.matches(host):
            strength = 40 if match.gadget in STANDARDS else match.strength
            if best is None or strength > best.strength:
                best = match._replace(strength=strength)
        if best is None:
            return Result(host)
        result = self.judge(best.gadget, host)
        result.clue = best.clue
        result.sure = best.strength > WEAK and best.gadget not in NOT_GADGETS
        self._local_standard(result)
        return result

    # judging

    def judge(self, gadget: str, host: Optional[Host] = None) -> Result:
        entry = self.gadgets[gadget]
        note = {**self.notes.get(entry.get("via", ""), {}), **self.notes.get(gadget, {})}
        text = note.get("note", "")
        if note.get("ended") and entry["verdict"] == "local":
            text += " Home Assistant can still control it inside your home."
        return Result(
            host=host or Host(ip=""),
            gadget=gadget,
            name=note.get("name", entry["name"]),
            category=entry["category"],
            verdict="ended" if note.get("ended") else note.get("verdict", entry["verdict"]),
            note=text,
            source=note.get("source", ""),
        )

    @staticmethod
    def _local_standard(result: Result) -> None:
        """A cloud gadget that also speaks HomeKit or Matter has a way out."""
        types = {s.type for s in result.host.services}
        standard = "HomeKit" if types & set(HOMEKIT) else "Matter" if types & set(MATTER) else ""
        if standard and result.verdict == "cloud":
            result.verdict = "partly"
            result.note = (
                f"The maker's own app needs its servers, but this one also speaks {standard}, "
                "which works inside your home."
            )

    # looking up by name

    def search(self, text: str, limit: int = 8) -> List[Result]:
        wanted = " ".join(text.lower().split())
        if not wanted:
            return []
        ranked = []
        for key, entry in self.gadgets.items():
            name = entry["name"].lower()
            words = name.replace("-", " ").split()
            if wanted in (name, key) or wanted in self.notes.get(key, {}).get("also", []):
                rank = 0
            elif wanted in words:
                rank = 1
            elif name.startswith(wanted):
                rank = 2
            elif len(wanted) > 2 and (wanted in name or wanted.replace(" ", "_") in key):
                rank = 3
            elif len(name) > 3 and f" {name} " in f" {wanted} ":
                rank = 4
            else:
                continue
            ranked.append((rank, len(name), name, key))
        # Loose matches only help when nothing better was found.
        good = [r for r in ranked if r[0] < 3] or ranked
        return [self.judge(key) for *_, key in sorted(good)[:limit]]

    def suggest(self, text: str) -> List[str]:
        names = {e["name"].lower(): e["name"] for e in self.gadgets.values()}
        close = difflib.get_close_matches(text.lower(), names, n=3, cutoff=0.7)
        return [names[c] for c in close]

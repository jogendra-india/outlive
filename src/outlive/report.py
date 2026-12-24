"""Show the results in the terminal or as JSON."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from outlive.model import Result, Score, headline, score

# verdict -> (title, what it means, colour)
VERDICTS = {
    "local": ("Likely to keep working", "controlled inside your home", "32"),
    "partly": ("Partly needs its maker", "some control stays, some would stop", "33"),
    "cloud": ("On borrowed time", "app control goes through the maker's servers", "31"),
    "ended": ("Already cut off", "the maker has ended the service", "35"),
}

CATEGORIES = {
    "appliances_cleaning": "appliance", "appliances_cleaning.cleaning": "vacuum",
    "blinds_curtains": "blinds", "buttons_remotes": "remote", "climate": "climate",
    "climate.thermostats_heating": "thermostat", "computers_network.nas_servers": "storage",
    "computers_network.printers": "printer", "computers_network.routers_network": "router",
    "diy_makers": "DIY board", "energy": "energy", "energy.ev_charging": "car charger",
    "energy.solar_batteries": "solar", "garden_plants": "garden", "health_wellbeing": "health",
    "hubs_protocols": "hub", "lighting": "light", "media_entertainment": "media player",
    "media_entertainment.gaming": "game console",
    "media_entertainment.speakers_audio": "speaker", "media_entertainment.tv_streaming": "TV",
    "pets": "pet gadget", "plugs_switches": "plug", "security_safety": "security",
    "security_safety.cameras": "camera", "security_safety.doorbells_intercoms": "doorbell",
    "security_safety.locks_access": "lock", "sensors": "sensor", "vehicles_transport": "vehicle",
    "water": "water",
}  # fmt: skip


def clean(text: str) -> str:
    """Device names come from the network, so strip anything that could move the cursor."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]", "", text)[:60]


def category(result: Result) -> str:
    full = result.category
    return CATEGORIES.get(full) or CATEGORIES.get(full.split(".")[0], "")


def _paint(text: str, colour: str, on: bool) -> str:
    return f"\033[{colour}m{text}\033[0m" if on else text


def _line(result: Result) -> str:
    kind = category(result)
    text = result.name + (f" ({kind})" if kind and kind.lower() not in result.name.lower() else "")
    label = clean(result.host.label)
    where = " ".join(p for p in (label if label.lower() != result.name.lower() else "", result.host.ip) if p)
    return f"  {text:<38} {where}".rstrip()


def terminal(results: List[Result], colour: bool = False) -> str:
    s: Score = score(results)
    lines = ["", _paint(headline(s), "1", colour), ""]
    for verdict, (title, meaning, code) in VERDICTS.items():
        group = [r for r in results if r.counted and r.verdict == verdict]
        if not group:
            continue
        lines.append(_paint(f"{title}: {len(group)}", code, colour) + f"  ({meaning})")
        for result in group:
            lines.append(_line(result))
            if result.note:
                lines.append(f"      {result.note}")
        lines.append("")

    maybe = [r for r in results if r.gadget and not r.counted]
    if maybe:
        lines.append(f"Not counted: {len(maybe)}  (a weak clue, or not a smart gadget)")
        lines += [_line(r).replace("  ", "  maybe ", 1) for r in maybe]
        lines.append("")
    unknown = [r for r in results if not r.gadget]
    if unknown:
        phones = sum(r.host.private_mac for r in unknown)
        kind = "probably a phone or laptop" if phones == 1 else "probably phones or laptops"
        lines.append(f"Not recognised: {len(unknown)}" + (f"  ({phones} {kind})" if phones else ""))
        lines += [
            f"  {r.host.ip:<16} {clean(r.host.label)}".rstrip()
            for r in unknown
            if r.host.label or not r.host.private_mac
        ]
        lines.append("")
    if s.total:
        lines.append("These are likely outcomes for each brand, not a promise about your exact model.")
        lines.append('Buttons on the gadget itself may still work. Try "outlive check NAME" for one brand.')
    return "\n".join(lines)


def lookup(results: List[Result], colour: bool = False) -> str:
    lines = []
    for result in results:
        title, meaning, code = VERDICTS.get(result.verdict, ("Unknown", "no data yet", "0"))
        kind = category(result)
        name = result.name + (f" ({kind})" if kind and kind.lower() not in result.name.lower() else "")
        lines.append(f"{name:<38} " + _paint(title, code, colour) + f": {meaning}")
        if result.note:
            lines.append(f"    {result.note}")
        if result.source:
            lines.append(f"    Source: {result.source}")
    return "\n".join(lines)


def as_json(results: List[Result], source: Dict[str, Any]) -> str:
    s = score(results)
    return json.dumps(
        {
            "headline": headline(s),
            "score": vars(s),
            "data": source,
            "devices": [
                {
                    "ip": r.host.ip,
                    "label": clean(r.host.label),
                    "gadget": r.name,
                    "category": category(r),
                    "verdict": r.verdict,
                    "counted": r.counted,
                    "clue": r.clue,
                    "note": r.note,
                    "source": r.source,
                }
                for r in results
            ],
        },
        indent=2,
        ensure_ascii=False,
    )

"""Rebuild src/outlive/data/gadgets.json from a Home Assistant core checkout.

    git clone --depth 1 https://github.com/home-assistant/core
    python tools/build_data.py core

Only facts from the integration manifests are read: name, category, how the
integration reaches the gadget, and the patterns used to recognise it.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "src" / "outlive" / "data" / "gadgets.json"

# Categories that describe things you can hold, as opposed to online services.
PHYSICAL = (
    "appliances_cleaning", "blinds_curtains", "buttons_remotes", "climate",
    "computers_network.nas_servers", "computers_network.printers",
    "computers_network.routers_network", "diy_makers.boards_hardware",
    "energy.backup_power", "energy.ev_charging", "energy.meters_monitoring",
    "energy.solar_batteries", "garden_plants", "health_wellbeing",
    "hubs_protocols", "lighting", "media_entertainment.gaming",
    "media_entertainment.speakers_audio", "media_entertainment.tv_streaming",
    "pets", "plugs_switches", "security_safety", "sensors",
    "vehicles_transport.cars_evs", "vehicles_transport.bikes_scooters", "water",
)  # fmt: skip

# Discovery patterns that phones and laptops also answer to, or that say
# nothing about which gadget is behind them.
TOO_BROAD = {
    "_companion-link._tcp.local.", "_sleep-proxy._udp.local.", "_homekit._tcp.local.",
    "_touch-able._tcp.local.", "_daap._tcp.local.", "_airport._tcp.local.",
    "_hscp._tcp.local.", "_voice-support._tcp.local.", "_api._udp.local.",
}  # fmt: skip

# Same problem for host names that a phone or an unrelated gadget may carry.
BROAD_HOSTNAMES = {"samsung-*", "motion_*", "connector_*"}
# Integration types that are software inside Home Assistant, not gadgets.
SOFTWARE = {"service", "helper", "entity", "system", "hardware"}
NOT_GADGETS = {"emulated_kasa", "emulated_hue", "color_extractor", "device_sun_light_trigger", "ffmpeg_motion",
               "ffmpeg_noise", "flux", "plant", "proxy", "dnsip", "nightscout"}  # fmt: skip


def verdict(manifest: dict) -> str:
    """Turn the manifest's own words into one of: local, partly, cloud, unknown."""
    connectivity = set(manifest.get("connectivity") or [])
    iot_class = manifest.get("iot_class") or ""
    if "cloud" in connectivity:
        if connectivity != {"cloud"} or iot_class.startswith("local"):
            return "partly"
        return "cloud"
    if iot_class.startswith("local"):
        return "local"
    if iot_class.startswith("cloud"):
        return "cloud"
    # assumed_state over infrared or radio still never leaves the house
    return "local" if connectivity else "unknown"


def is_physical(manifest: dict) -> bool:
    if manifest.get("integration_type") in SOFTWARE:
        return False
    return any(c.startswith(PHYSICAL) for c in manifest.get("categories") or [])


def build(core: Path) -> dict:
    manifests = {}
    for path in sorted((core / "homeassistant" / "components").glob("*/manifest.json")):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifests[manifest["domain"]] = manifest

    gadgets, dhcp, mdns, ssdp, homekit = {}, [], [], [], []
    for domain, manifest in manifests.items():
        parent = manifests.get(manifest.get("supported_by") or "")
        source = parent or manifest
        found = any(manifest.get(k) for k in ("dhcp", "zeroconf", "ssdp", "homekit"))
        if domain in NOT_GADGETS or not (is_physical(source) or found):
            continue
        gadgets[domain] = {
            "name": manifest["name"],
            "verdict": verdict(source),
            "category": next(iter(source.get("categories") or []), ""),
            **({"via": parent["domain"]} if parent else {}),
        }
        for rule in manifest.get("dhcp") or []:
            if rule.get("hostname") in BROAD_HOSTNAMES and "macaddress" not in rule:
                continue
            if "macaddress" in rule or "hostname" in rule:
                dhcp.append([domain, rule.get("macaddress", ""), rule.get("hostname", "")])
        for rule in manifest.get("zeroconf") or []:
            rule = {"type": rule} if isinstance(rule, str) else dict(rule)
            if rule["type"] in TOO_BROAD:
                continue
            mdns.append([domain, rule.pop("type"), rule.get("name", ""), rule.get("properties", {})])
        for rule in manifest.get("ssdp") or []:
            ssdp.append([domain, rule])
        for model in (manifest.get("homekit") or {}).get("models", []):
            homekit.append([domain, model])

    git = ["git", "-C", str(core), "log", "-1", "--format=%H %cs"]
    commit, date = subprocess.run(git, capture_output=True, text=True, check=True).stdout.split()
    return {
        "source": {
            "project": "Home Assistant Core",
            "url": "https://github.com/home-assistant/core",
            "commit": commit,
            "date": date,
            "license": "Apache-2.0",
        },
        "gadgets": gadgets,
        "dhcp": dhcp,
        "mdns": mdns,
        "ssdp": ssdp,
        "homekit": homekit,
    }


def dump(data: dict) -> str:
    """JSON with one entry per line, so that updates give readable diffs."""

    def line(value: object) -> str:
        return json.dumps(value, ensure_ascii=False)

    parts = [f'"source": {line(data["source"])}']
    rows = ",\n".join(f"  {line(k)}: {line(v)}" for k, v in data["gadgets"].items())
    parts.append(f'"gadgets": {{\n{rows}\n}}')
    for key in ("dhcp", "mdns", "ssdp", "homekit"):
        rows = ",\n".join("  " + line(rule) for rule in data[key])
        parts.append(f'"{key}": [\n{rows}\n]')
    return "{\n" + ",\n".join(parts) + "\n}\n"


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    result = build(Path(sys.argv[1]))
    OUT.write_text(dump(result), encoding="utf-8")
    print(f"{len(result['gadgets'])} gadget types written to {OUT}")

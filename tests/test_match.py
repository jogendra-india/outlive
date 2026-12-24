import json
from importlib import resources

import pytest

from outlive import card, demo, report
from outlive.cli import main
from outlive.match import Catalog
from outlive.model import Host, Service, headline, score

CATALOG = Catalog()


def see(**kwargs):
    return CATALOG.recognise(Host("192.168.1.5", **kwargs))


def mdns(kind, name="x", **props):
    return Service(f"{kind}.local.", f"{name}.{kind}.local.", props)


def test_cloud_and_local_gadgets():
    assert see(mac="18B430123456").verdict == "cloud"
    hue = see(services=[mdns("_hue._tcp")])
    assert (hue.name, hue.verdict, hue.counted) == ("Philips Hue", "local", True)


def test_a_shared_address_block_is_only_a_hint():
    ring = see(mac="9C7613000001")
    assert ring.name == "Ring" and not ring.counted
    assert see(mac="9C7613000001", hostname="Ring-1").counted
    # the name says it is something else
    assert see(mac="9C7613000001", hostname="laptop").gadget == ""


def test_the_specific_clue_beats_the_general_one():
    both = see(services=[mdns("_googlecast._tcp"), mdns("_http._tcp", "shelly1-aa")])
    assert both.name == "Shelly"


def test_homekit_gives_a_cloud_gadget_a_way_out():
    alone = CATALOG.judge("ecobee")
    paired = see(services=[mdns("_hap._tcp", md="ecobee3 lite")])
    assert (alone.verdict, paired.verdict) == ("cloud", "partly")
    assert "HomeKit" in paired.note


def test_ended_services_say_what_still_works():
    wemo = see(upnp=[{"manufacturer": "Belkin International Inc."}])
    assert wemo.verdict == "ended" and "Home Assistant" in wemo.note and wemo.source.startswith("https://")


def test_routers_and_strangers_are_not_counted():
    router = see(upnp=[{"st": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}])
    assert router.gadget and not router.counted
    assert not see(hostname="toaster").counted


def test_headlines():
    results = [CATALOG.recognise(h) for h in demo.home()]
    assert headline(score(results)) == "4 of my 12 smart gadgets are on borrowed time, 1 already cut off"
    assert headline(score([])) == "No known smart gadgets found"
    assert headline(score([see(services=[mdns("_hue._tcp")])])) == "None of my 1 smart gadget is on borrowed time"


def test_search():
    assert [r.name for r in CATALOG.search("ring")] == ["Ring"]
    assert CATALOG.search("Philips  HUE")[0].verdict == "local"
    assert CATALOG.search("echo")[0].gadget == "alexa_devices"
    assert CATALOG.search("zzz") == [] and CATALOG.search("  ") == []
    assert "Sonos" in CATALOG.suggest("sonoss")


def test_names_from_the_network_cannot_move_the_cursor():
    evil = Host("192.168.1.5", hostname="hue\x1b[2J\r\n\u202eboo")
    assert "\x1b" not in report.terminal([CATALOG.recognise(evil)])
    assert report.clean(evil.hostname) == "hue[2Jboo"


def test_the_card_never_shows_names_or_addresses(tmp_path, monkeypatch):
    image_draw = pytest.importorskip("PIL.ImageDraw")
    written = []
    real = image_draw.ImageDraw.text
    monkeypatch.setattr(
        image_draw.ImageDraw,
        "text",
        lambda self, xy, text, *a, **k: (written.append(text), real(self, xy, text, *a, **k)),
    )
    hosts = demo.home()
    card.draw([CATALOG.recognise(h) for h in hosts], tmp_path / "card.png")
    shown = " ".join(written)
    assert "Philips Hue" in shown
    for host in hosts:
        assert host.ip not in shown
        assert host.label not in ("Ring", "Sonos") and (not host.label or host.label not in shown.split("  "))
    for private in ("Kitchen", "Lamp plug", "greenhouse", "router", "192.168"):
        assert private not in shown


def test_every_rule_points_at_a_gadget_and_every_verdict_is_known():
    data = CATALOG.data
    for table in ("dhcp", "mdns", "ssdp", "homekit"):
        assert {row[0] for row in data[table]} <= set(data["gadgets"])
    assert {g["verdict"] for g in data["gadgets"].values()} <= {"local", "partly", "cloud", "unknown"}
    assert set(CATALOG.notes) <= set(data["gadgets"])
    for note in CATALOG.notes.values():
        assert not note.get("ended") or note["source"].startswith("https://")
    assert len(data["source"]["commit"]) == 40


def test_the_licence_travels_with_the_data():
    folder = resources.files("outlive") / "data"
    assert "Apache License" in (folder / "LICENSE-APACHE-2.0.txt").read_text(encoding="utf-8")
    assert "Home Assistant" in (folder / "NOTICE.txt").read_text(encoding="utf-8")


def test_command_line(capsys):
    assert main(["demo", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["score"] == {"total": 12, "keep": 5, "partly": 2, "borrowed": 4, "ended": 1}
    assert main(["check", "ring"]) == 0
    assert "On borrowed time" in capsys.readouterr().out
    assert main(["check", "sonoss"]) == 1
    assert "Did you mean: Sonos" in capsys.readouterr().out
    assert main(["scan", "--subnet", "8.8.8.0/24"]) == 1
    assert "only scans private networks" in capsys.readouterr().err

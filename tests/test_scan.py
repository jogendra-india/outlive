import ipaddress

import pytest

from outlive import scan

LINUX = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         a4:2b:b0:00:00:01     *        wlan0
192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        wlan0
"""
MAC = """? (192.168.1.1) at a4:2b:b0:0:0:1 on en0 ifscope [ethernet]
? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
"""
WINDOWS = """
Interface: 192.168.1.5 --- 0x4
  Internet Address      Physical Address      Type
  192.168.1.1           a4-2b-b0-00-00-01     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
"""


@pytest.mark.parametrize("listing", [LINUX, MAC, WINDOWS])
def test_reads_every_systems_arp_listing(listing):
    assert scan.parse_neighbours(listing) == {"192.168.1.1": "A42BB0000001"}


def test_default_network_is_the_one_around_this_computer():
    assert scan.pick_network("192.168.7.23", None) == ipaddress.IPv4Network("192.168.7.0/24")


@pytest.mark.parametrize("subnet", ["8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/24", "hello"])
def test_refuses_networks_that_are_not_a_home(subnet):
    with pytest.raises(scan.ScanError):
        scan.pick_network("192.168.1.2", subnet)


def test_ssdp_headers():
    packet = b"HTTP/1.1 200 OK\r\nST: roku:ecp\r\nLocation: http://x/\r\nX_MqttOnLan: 1\r\n\r\n"
    assert scan.parse_headers(packet) == {"st": "roku:ecp", "location": "http://x/", "X_MqttOnLan": "1"}
    assert scan.parse_headers(b"NOTIFY * HTTP/1.1\r\nNT: x\r\n") == {}


@pytest.mark.parametrize(
    "location",
    ["http://192.168.1.99/x", "http://example.com/x", "https://192.168.1.5/", "file:///etc/passwd", "http://[", ""],
)
def test_descriptions_only_come_from_the_gadget_itself(location, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("must not connect")

    monkeypatch.setattr(scan.http.client, "HTTPConnection", refuse)
    assert scan.describe("192.168.1.5", location) == {}


def test_reads_a_description():
    body = b"""<root xmlns="urn:schemas-upnp-org:device-1-0"><device><manufacturer> Roku </manufacturer>
    <deviceType>t</deviceType><serviceList><service/></serviceList></device></root>"""
    assert scan.parse_description(body) == {"manufacturer": "Roku", "deviceType": "t"}


@pytest.mark.parametrize("body", [b"", b"<a", b"<!DOCTYPE a [<!ENTITY b 'c'>]><a>&b;</a>", b"<root/>", b"\xff\xfe"])
def test_bad_descriptions_are_ignored(body):
    assert scan.parse_description(body) == {}

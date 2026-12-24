"""Look around the local network using only the standard library.

Everything here stays on the local network: discovery questions go to the
multicast groups that gadgets already listen on, and device descriptions are
only fetched from the device that offered them.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import select
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from outlive import dns
from outlive.model import Host, Service

MDNS = ("224.0.0.251", 5353)
SSDP = ("239.255.255.250", 1900)
MAX_HOSTS = 1024
MAX_XML = 256 * 1024
Say = Callable[[str], None]


class ScanError(Exception):
    """Something the person can fix, worded for them."""


# this computer


def own_ip() -> str:
    """The address this computer uses at home. Sends nothing."""
    for target in (MDNS, ("192.0.2.1", 9)):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.connect(target)
                ip = sock.getsockname()[0]
            except OSError:
                continue
        if ip not in ("0.0.0.0", "127.0.0.1"):  # noqa: S104
            return ip
    raise ScanError("No network connection found. Join your home Wi-Fi and try again.")


def pick_network(ip: str, subnet: Optional[str]) -> ipaddress.IPv4Network:
    try:
        network = ipaddress.IPv4Network(subnet or f"{ip}/24", strict=False)
    except ValueError as error:
        raise ScanError(f"That is not a network I understand: {error}") from None
    if not network.is_private or network.is_loopback:
        raise ScanError(f"{network} is not a home network. Outlive only scans private networks.")
    if network.num_addresses > MAX_HOSTS:
        raise ScanError(f"{network} is too large. Use /22 or smaller.")
    return network


# who is there


def wake(network: ipaddress.IPv4Network) -> None:
    """Send one empty packet to every address, so the system learns who answers."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for count, ip in enumerate(network.hosts()):
            try:
                sock.sendto(b"", (str(ip), 9))
            except OSError:
                pass
            if count % 32 == 31:
                time.sleep(0.02)


def parse_neighbours(text: str) -> Dict[str, str]:
    """Read IP and hardware address pairs from any system's ARP listing."""
    found = {}
    for line in text.splitlines():
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac = re.search(r"\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b", line)
        if not (ip and mac):
            continue
        value = "".join(part.zfill(2) for part in re.split("[:-]", mac[1])).upper()
        # skip empty, broadcast and multicast entries
        if value != "0" * 12 and not int(value[:2], 16) & 1:
            found[ip[1]] = value
    return found


def neighbours() -> Dict[str, str]:
    try:
        with open("/proc/net/arp", encoding="ascii") as file:
            return parse_neighbours(file.read())
    except OSError:
        pass
    for command in (["arp", "-an"], ["arp", "-a"], ["ip", "neigh"]):
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=10, errors="replace")
        except (OSError, subprocess.SubprocessError):
            continue
        found = parse_neighbours(done.stdout)
        if found:
            return found
    return {}


def router_names(ips: Iterable[str], network: ipaddress.IPv4Network, wait: float = 1.5) -> Dict[str, str]:
    """Ask the home router which names it gave out. Only the router is asked."""
    ids = dict(enumerate(ips, start=1))
    names: Dict[str, str] = {}
    routers = {str(network.network_address + 1), str(network.broadcast_address - 1)}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for ident, ip in ids.items():
            name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa."
            query = dns.build_query([(name, dns.PTR)], unicast=False, ident=ident, recurse=True)
            for router in routers:
                try:
                    sock.sendto(query, (router, 53))
                except OSError:
                    pass
        for packet, (sender, _) in _listen([sock], wait):
            ident = int.from_bytes(packet[:2], "big")
            if sender in routers and ident in ids:
                for record in dns.parse(packet):
                    if record.type == dns.PTR and isinstance(record.value, str):
                        names.setdefault(ids[ident], record.value.split(".")[0])
    return names


def _listen(socks: List[socket.socket], wait: float) -> Iterable[Tuple[bytes, Tuple[str, int]]]:
    end = time.monotonic() + wait
    while (left := end - time.monotonic()) > 0:
        ready, _, _ = select.select(socks, [], [], left)
        for sock in ready:
            try:
                yield sock.recvfrom(9000)
            except OSError:  # Windows reports closed ports this way
                continue


def _multicast_socket(ip: str, ttl: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
    sock.bind((ip, 0))
    return sock


def _group_socket(ip: str) -> Optional[socket.socket]:
    """Also hear gadgets that only answer to the whole group."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("", MDNS[1]))
        group = socket.inet_aton(MDNS[0]) + socket.inet_aton(ip)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
        return sock
    except OSError:
        sock.close()
        return None


# what they say


def ask_mdns(ip: str, types: Iterable[str], wait: float) -> Tuple[Dict[str, List[Service]], Dict[str, str]]:
    """Ask every gadget which services it offers. Returns services and names by address."""
    wanted = sorted(set(types))
    pointers: Dict[str, Tuple[str, str]] = {}  # instance -> (type, sender)
    targets: Dict[str, str] = {}
    texts: Dict[str, Dict[str, str]] = {}
    addresses: Dict[str, Set[str]] = {}

    sock = _multicast_socket(ip, 255)
    group = _group_socket(ip)
    socks = [sock] + ([group] if group else [])

    def ask(questions: List[Tuple[str, int]]) -> None:
        for start in range(0, len(questions), 12):
            try:
                sock.sendto(dns.build_query(questions[start : start + 12]), MDNS)
            except OSError as error:
                raise ScanError(f"This network does not allow discovery ({error}).") from None
            time.sleep(0.02)

    def hear(seconds: float) -> None:
        for packet, (sender, _) in _listen(socks, seconds):
            for record in dns.parse(packet):
                key = record.name.lower()
                if record.type == dns.PTR:
                    pointers.setdefault(str(record.value), (_as_known(record.name, wanted), sender))
                elif record.type == dns.SRV:
                    targets[key] = str(record.value).lower()
                elif record.type == dns.TXT and isinstance(record.value, dict):
                    texts[key] = record.value
                elif record.type == dns.A:
                    addresses.setdefault(key, set()).add(str(record.value))

    try:
        questions = [(kind, dns.PTR) for kind in wanted]
        for _ in range(2):  # Wi-Fi drops multicast packets easily
            ask(questions)
            hear(wait / 2)
        missing = [(name, dns.TXT) for name in pointers if name.lower() not in texts]
        missing += [(name, dns.SRV) for name in pointers if name.lower() not in targets]
        if missing:
            ask(missing)
            hear(min(1.5, wait))
    finally:
        for each in socks:
            each.close()

    found: Dict[str, List[Service]] = {}
    names: Dict[str, str] = {}
    for name, (kind, sender) in pointers.items():
        if not name.lower().endswith(kind.lower()):
            continue
        # Trust the address the gadget gives, unless it is not one we could see.
        target = targets.get(name.lower(), "")
        known = addresses.get(target, set())
        home = sender if sender in known or not known else sorted(known)[0]
        found.setdefault(home, []).append(Service(kind, name, texts.get(name.lower(), {})))
        if target:
            names.setdefault(home, target.split(".")[0])
    return found, names


def _as_known(kind: str, wanted: List[str]) -> str:
    return next((w for w in wanted if w.lower() == kind.lower()), kind)


def ask_ssdp(ip: str, wait: float) -> Dict[str, List[Dict[str, str]]]:
    """Ask UPnP gadgets to speak up, then read the description each one offers."""
    replies: Dict[str, List[Dict[str, str]]] = {}
    with _multicast_socket(ip, 2) as sock:
        for target in ("ssdp:all", "upnp:rootdevice", "roku:ecp") * 2:
            message = (
                f"M-SEARCH * HTTP/1.1\r\nHOST: {SSDP[0]}:{SSDP[1]}\r\n"
                f'MAN: "ssdp:discover"\r\nMX: 2\r\nST: {target}\r\n\r\n'
            )
            try:
                sock.sendto(message.encode("ascii"), SSDP)
            except OSError:
                break
            time.sleep(0.05)
        for packet, (sender, _) in _listen([sock], wait):
            headers = parse_headers(packet)
            if headers and headers not in replies.setdefault(sender, []):
                replies[sender].append(headers)

    places = {(host, h["location"]) for host, all_ in replies.items() for h in all_ if h.get("location")}
    with ThreadPoolExecutor(16) as pool:
        # Small gadgets are easily busy, so ask a second time before giving up.
        details = dict(zip(places, pool.map(lambda place: describe(*place) or describe(*place), places)))
    return {
        host: [{**h, **details.get((host, h.get("location", "")), {})} for h in all_] for host, all_ in replies.items()
    }


def parse_headers(packet: bytes) -> Dict[str, str]:
    lines = packet.decode("utf-8", "replace").split("\r\n")
    if not lines[0].startswith("HTTP/1.1 200"):
        return {}
    pairs = (line.partition(":") for line in lines[1:] if ":" in line)
    # Known headers are lower case; vendor ones (X_...) keep their spelling.
    return {(key.strip() if key.startswith("X_") else key.strip().lower()): value.strip() for key, _, value in pairs}


def describe(host: str, location: str) -> Dict[str, str]:
    """Fetch a UPnP description, but only from the gadget that offered it."""
    try:
        url = urlsplit(location)
        if url.scheme != "http" or url.hostname != host:
            return {}
        connection = http.client.HTTPConnection(host, url.port or 80, timeout=3)
        try:
            connection.request("GET", (url.path or "/") + (f"?{url.query}" if url.query else ""))
            reply = connection.getresponse()
            body = reply.read(MAX_XML) if reply.status == 200 else b""
        finally:
            connection.close()
        return parse_description(body)
    except (OSError, ValueError, http.client.HTTPException):
        return {}


def parse_description(body: bytes) -> Dict[str, str]:
    if not body or b"<!DOCTYPE" in body or b"<!ENTITY" in body:
        return {}
    try:
        root = ET.fromstring(body)
    except (ET.ParseError, ValueError, LookupError):
        return {}
    device = next((e for e in root if e.tag.rpartition("}")[2] == "device"), None)
    if device is None:
        return {}
    return {
        child.tag.rpartition("}")[2]: (child.text or "").strip()
        for child in device
        if len(child) == 0 and (child.text or "").strip()
    }


# all together


def scan(types: Iterable[str], subnet: Optional[str] = None, wait: float = 5.0,
         say: Say = lambda text: None) -> List[Host]:  # fmt: skip
    me = own_ip()
    network = pick_network(me, subnet)
    say(f"Looking around {network} from {me}. This takes about {round(wait + 3)} seconds.")

    with ThreadPoolExecutor(3) as pool:
        waking = pool.submit(wake, network)
        mdns = pool.submit(ask_mdns, me, types, wait)
        ssdp = pool.submit(ask_ssdp, me, wait)
        waking.result()
        (services, own_names), upnp = mdns.result(), ssdp.result()

    macs = neighbours()
    ips = {ip for ip in {*services, *upnp, *macs} if _inside(ip, network)} - {me}
    names = {**own_names, **router_names(sorted(ips), network)}
    hosts = [Host(ip, macs.get(ip, ""), names.get(ip, ""), services.get(ip, []), upnp.get(ip, [])) for ip in ips]
    if not hosts and sys.platform.startswith("win"):
        say("Nothing answered. Windows Firewall may be blocking the replies: allow Python on private networks.")
    return sorted(hosts, key=lambda h: ipaddress.IPv4Address(h.ip))


def _inside(ip: str, network: ipaddress.IPv4Network) -> bool:
    try:
        return ipaddress.IPv4Address(ip) in network
    except ValueError:
        return False

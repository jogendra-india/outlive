"""Run a real scan against a pretend home, without any gadgets.

Linux only, needs root and `pip install zeroconf`. It builds a private network
of namespaces that disappears when the script ends:

    sudo python tools/simulated_home.py

Every pretend gadget has its own address and hardware address. The mDNS side is
played by the python-zeroconf library, so the scanner is not talking to its own code.
"""

from __future__ import annotations

import http.server
import json
import os
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NET = "10.77.0"

# address, hardware address, mDNS services (type, name, properties), UPnP description, expected
HOME = [
    (20, "00:17:88:00:00:20", [("_hue._tcp", "Hue Bridge", {})], None, "Philips Hue/local"),
    (22, "02:00:00:00:00:22", [("_http._tcp", "shellyplus1-22", {"gen": "2"})], None, "Shelly/local"),
    (23, "02:00:00:00:00:23", [("_hap._tcp", "Hall", {"md": "ecobee3 lite", "sf": "0"})], None, "ecobee/partly"),
    (30, "02:00:00:00:00:30", [("_googlecast._tcp", "TV. Den", {"md": "Chromecast"})], None, "Google Cast/partly"),
    (41, "18:B4:30:00:00:41", [], None, "Google Nest/cloud"),
    (50, "02:00:00:00:00:50", [], {"manufacturer": "Belkin International Inc.", "friendlyName": "Lamp"},
     "Belkin WeMo/ended"),
    (51, "02:00:00:00:00:51", [], {"manufacturer": "Nobody", "friendlyName": "Mystery \x1b[31mbox"}, "/unknown"),
    (60, "DA:11:22:00:00:60", [], None, "/unknown"),
]  # fmt: skip


def run(*command: str) -> None:
    subprocess.run(command, check=True)


def gadget(ip: str, services: list, upnp: dict | None) -> None:
    if services:
        from zeroconf import ServiceInfo, Zeroconf

        zc = Zeroconf(interfaces=[ip])
        for kind, name, props in services:
            full = f"{kind}.local."
            info = ServiceInfo(full, f"{name}.{full}", 80, properties=props, server=f"g{ip.split('.')[-1]}.local.",
                               addresses=[socket.inet_aton(ip)])  # fmt: skip
            zc.register_service(info)
    if upnp:
        threading.Thread(target=describe, args=(ip, upnp), daemon=True).start()
        answer_ssdp(ip)
    signal.pause()


def describe(ip: str, upnp: dict) -> None:
    fields = "".join(f"<{k}>{v}</{k}>" for k, v in upnp.items()).replace("\x1b", "\u202e")
    body = f'<root xmlns="urn:schemas-upnp-org:device-1-0"><device>{fields}</device></root>'.encode()

    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            pass

    socketserver.TCPServer((ip, 49153), Page).serve_forever()


def answer_ssdp(ip: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("", 1900))
    group = socket.inet_aton("239.255.255.250") + socket.inet_aton(ip)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
    while True:
        packet, sender = sock.recvfrom(2000)
        if packet.startswith(b"M-SEARCH"):
            reply = (f"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:{ip}\r\n"
                     f"LOCATION: http://{ip}:49153/setup.xml\r\n\r\n")  # fmt: skip
            sock.sendto(reply.encode(), sender)


def router(ip: str, names: dict) -> None:
    """Answers name questions the way a home router does."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((ip, 53))
    while True:
        packet, sender = sock.recvfrom(2000)
        labels, at = [], 12
        while packet[at]:
            labels.append(packet[at + 1 : at + 1 + packet[at]].decode())
            at += 1 + packet[at]
        name = names.get(labels[0])
        answer = b"".join(bytes([len(p)]) + p.encode() for p in (name, "lan")) + b"\0" if name else b""
        head = packet[:2] + struct.pack("!5H", 0x8180, 1, bool(name), 0, 0) + packet[12 : at + 5]
        tail = struct.pack("!3HIH", 0xC00C, 12, 1, 60, len(answer)) + answer if name else b""
        sock.sendto(head + tail, sender)


def add(name: str, last: int, mac: str) -> None:
    run("ip", "netns", "add", name)
    run("ip", "link", "add", f"v{last}", "type", "veth", "peer", "name", "eth0", "netns", name)
    run("ip", "link", "set", f"v{last}", "master", "outlive0", "up")
    inside = ("ip", "-n", name)
    run(*inside, "link", "set", "eth0", "address", mac)
    run(*inside, "addr", "add", f"{NET}.{last}/24", "dev", "eth0")
    run(*inside, "link", "set", "eth0", "up")
    run(*inside, "link", "set", "lo", "up")
    run(*inside, "route", "add", "default", "via", f"{NET}.1") if last != 1 else None


def main() -> int:
    if len(sys.argv) > 2:
        job, ip, payload = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
        router(ip, payload) if job == "router" else gadget(ip, *payload)
        return 0

    names, helpers = [], []
    try:
        run("ip", "link", "add", "outlive0", "type", "bridge", "mcast_snooping", "0")
        run("ip", "link", "set", "outlive0", "up")
        for last, mac in [(1, "02:00:00:00:00:01"), (99, "02:00:00:00:00:99")] + [(g[0], g[1]) for g in HOME]:
            names.append(f"home{last}")
            add(names[-1], last, mac)

        def start(last: int, job: str, payload: object) -> None:
            helpers.append(subprocess.Popen(
                ["ip", "netns", "exec", f"home{last}", sys.executable, __file__, job, f"{NET}.{last}",
                 json.dumps(payload)]))  # fmt: skip

        start(1, "router", {"41": "nest-hall", "60": "my-phone"})
        for last, _, services, upnp, _ in HOME:
            start(last, "gadget", [services, upnp])
        time.sleep(4)

        scan = ["ip", "netns", "exec", "home99", sys.executable, "-m", "outlive", "scan"]
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        print(subprocess.run([*scan], env=env, capture_output=True, text=True).stdout)
        wrong = 0
        for attempt in range(1, 4):
            began = time.monotonic()
            output = subprocess.run([*scan, "--json"], env=env, capture_output=True, check=True).stdout
            took = time.monotonic() - began
            seen = {d["ip"]: f"{d['gadget']}/{d['verdict']}" for d in json.loads(output)["devices"]}
            missed = [(last, want, seen.get(f"{NET}.{last}", "not found")) for last, *_, want in HOME]
            missed = [m for m in missed if m[1] != m[2]]
            wrong += len(missed)
            print(f"scan {attempt}: {len(HOME) - len(missed)} of {len(HOME)} right in {took:.1f} s", *missed)
        return bool(wrong)
    finally:
        for helper in helpers:
            helper.terminate()
        for name in names:
            subprocess.run(["ip", "netns", "del", name], check=False)
        subprocess.run(["ip", "link", "del", "outlive0"], check=False)


if __name__ == "__main__":
    sys.exit(main())

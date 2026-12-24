"""A made-up home, for trying the tool without scanning anything."""

from outlive.model import Host, Service


def home() -> "list[Host]":
    def mdns(kind: str, name: str = "", **props: str) -> Service:
        full = f"_{kind}._tcp.local."
        return Service(full, f"{name}.{full}", props)

    return [
        Host("192.168.1.1", "A42BB0000001", "router"),
        Host("192.168.1.20", "001788000020", services=[mdns("hue", "Hue Bridge")]),
        Host("192.168.1.21", "48A6B8000021", services=[mdns("sonos", "Kitchen")]),
        Host("192.168.1.22", services=[mdns("http", "shellyplus1-22")]),
        Host("192.168.1.23", services=[mdns("esphomelib", "greenhouse")]),
        Host("192.168.1.24", services=[mdns("ipp", "Printer")]),
        Host("192.168.1.30", services=[mdns("googlecast", "TV stick")]),
        Host("192.168.1.31", "", "roborock-vacuum-s7"),
        Host("192.168.1.40", "9C7613000040", "ring-doorbell"),
        Host("192.168.1.41", "18B430000041"),
        Host("192.168.1.42", "", "litter-robot4"),
        Host("192.168.1.43", "", "sensibo-ac"),
        Host("192.168.1.50", upnp=[{"manufacturer": "Belkin International Inc.", "friendlyName": "Lamp plug"}]),
        Host("192.168.1.60", "DA1122000060"),
        Host("192.168.1.61", "7C8899000061", "smart-thing"),
    ]

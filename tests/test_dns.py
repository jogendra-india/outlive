import random
import struct

from outlive import dns


def reply(*records: bytes) -> bytes:
    return struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)


def name(text: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".") if p) + b"\0"


def record(owner: bytes, kind: int, data: bytes) -> bytes:
    return owner + struct.pack("!2HIH", kind, 1, 120, len(data)) + data


def test_reads_each_record_type():
    records = dns.parse(
        reply(
            record(name("_hue._tcp.local"), dns.PTR, name("Bridge._hue._tcp.local")),
            record(name("Bridge._hue._tcp.local"), dns.SRV, struct.pack("!3H", 0, 0, 80) + name("b.local")),
            record(name("Bridge._hue._tcp.local"), dns.TXT, b"\x04id=1\x04flag\x05a=b=c"),
            record(name("b.local"), dns.A, bytes([10, 0, 0, 2])),
        )
    )
    assert [r.value for r in records] == [
        "Bridge._hue._tcp.local.",
        "b.local.",
        {"id": "1", "flag": "", "a": "b=c"},
        "10.0.0.2",
    ]


def test_follows_compressed_names():
    packet = reply(record(name("_hue._tcp.local"), dns.PTR, b"\x01X\xc0\x0c"))
    assert dns.parse(packet)[0].value == "X._hue._tcp.local."


def test_a_name_that_points_at_itself_does_not_hang():
    assert dns.parse(reply(record(b"\xc0\x0c", dns.PTR, b"\xc0\x0c"))) == []


def test_questions_are_not_read_as_answers():
    assert dns.parse(dns.build_query([("_hue._tcp.local.", dns.PTR)])) == []


def test_gadget_names_with_dots_stay_one_label():
    assert dns._split("TV. Den._googlecast._tcp.local.") == ["TV. Den", "_googlecast", "_tcp", "local"]


def test_broken_packets_never_raise():
    rng = random.Random(7)  # noqa: S311
    good = reply(
        record(name("_hue._tcp.local"), dns.PTR, b"\x01X\xc0\x0c"),
        record(name("X.local"), dns.TXT, b"\x04id=1\x04flag"),
    )
    for _ in range(20000):
        packet = bytearray(good)
        for _ in range(rng.randint(1, 6)):
            packet[rng.randrange(len(packet))] = rng.randrange(256)
        dns.parse(bytes(packet[: rng.randint(0, len(packet))]))

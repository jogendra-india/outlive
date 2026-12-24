"""Just enough DNS to ask gadgets on the local network who they are."""

from __future__ import annotations

import struct
from typing import Dict, List, NamedTuple, Sequence, Tuple, Union

A, PTR, TXT, SRV = 1, 12, 16, 33
UNICAST_REPLY = 0x8000


class Record(NamedTuple):
    name: str
    type: int
    value: Union[str, Dict[str, str]]


def build_query(questions: Sequence[Tuple[str, int]], unicast: bool = True, ident: int = 0,
                recurse: bool = False) -> bytes:  # fmt: skip
    packet = struct.pack("!6H", ident, 0x0100 if recurse else 0, len(questions), 0, 0, 0)
    for name, kind in questions:
        for label in _split(name):
            raw = label.encode("utf-8")[:63]
            packet += bytes([len(raw)]) + raw
        packet += b"\0" + struct.pack("!2H", kind, 1 | (UNICAST_REPLY if unicast else 0))
    return packet


def _split(name: str) -> List[str]:
    """Split a name into labels. A gadget's own name may contain dots."""
    name = name.rstrip(".")
    cut = name.find("._")
    if cut > 0 and not name.startswith("_"):
        return [name[:cut], *name[cut + 1 :].split(".")]
    return [label for label in name.split(".") if label]


def parse(packet: bytes) -> List[Record]:
    """Read all records from a reply. Returns what it can, never raises."""
    records: List[Record] = []
    try:
        _, flags, questions, *counts = struct.unpack_from("!6H", packet)
        if not flags & 0x8000:
            return []
        at = 12
        for _ in range(questions):
            _, at = _name(packet, at)
            at += 4
        for _ in range(sum(counts)):
            name, at = _name(packet, at)
            kind, _, _, size = struct.unpack_from("!2HIH", packet, at)
            at += 10
            data = packet[at : at + size]
            if len(data) < size:
                break
            if kind == PTR:
                records.append(Record(name, kind, _name(packet, at)[0]))
            elif kind == SRV:
                records.append(Record(name, kind, _name(packet, at + 6)[0]))
            elif kind == TXT:
                records.append(Record(name, kind, _txt(data)))
            elif kind == A and size == 4:
                records.append(Record(name, kind, ".".join(map(str, data))))
            at += size
    except (struct.error, IndexError, ValueError):
        pass
    return records


def _name(packet: bytes, at: int) -> Tuple[str, int]:
    labels: List[str] = []
    end = -1
    for _ in range(128):  # more hops than any honest name needs
        size = packet[at]
        if size == 0:
            return ".".join(labels) + ".", (end if end >= 0 else at + 1)
        if size >= 0xC0:
            if end < 0:
                end = at + 2
            at = (size & 0x3F) << 8 | packet[at + 1]
            continue
        if size > 63:
            break
        label = packet[at + 1 : at + 1 + size]
        if len(label) < size:
            break
        labels.append(label.decode("utf-8", "replace"))
        at += 1 + size
    raise ValueError("bad name")


def _txt(data: bytes) -> Dict[str, str]:
    props: Dict[str, str] = {}
    at = 0
    while at < len(data):
        size = data[at]
        key, _, value = data[at + 1 : at + 1 + size].partition(b"=")
        if key:
            props.setdefault(key.decode("utf-8", "replace"), value.decode("utf-8", "replace"))
        at += 1 + size
    return props

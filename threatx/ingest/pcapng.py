"""pcapng reader, enough of it to ingest a real capture.

Classic pcap is one global header followed by fixed-size records. pcapng is a
block stream, and the two facts that matter here are that the timestamp
resolution is declared per interface rather than fixed, and that the link type
lives in an interface block rather than in the file header.

Only the blocks that carry packets are interpreted. Everything else --
name resolution, statistics, decryption secrets, custom blocks -- is skipped by
length, which is what the format is designed to allow. That is deliberate rather
than lazy: an ingest path that tried to interpret every optional block would be
a larger attack surface pointed directly at untrusted input.

Written because the tooling that produces real captures on Windows emits
pcapng regardless of the extension it is given, and telling an operator to go
and install Wireshark to convert it is not an ingest path.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from pathlib import Path

SECTION_HEADER = 0x0A0D0D0A
INTERFACE_DESCRIPTION = 0x00000001
ENHANCED_PACKET = 0x00000006
SIMPLE_PACKET = 0x00000003
BYTE_ORDER_MAGIC = 0x1A2B3C4D

#: Option code for if_tsresol inside an interface description block.
OPT_TSRESOL = 9

#: A block header is type + length; the trailing length repeats it.
_MIN_BLOCK = 12

#: Refuse absurd block lengths rather than trying to allocate them. A corrupt or
#: hostile length field is the obvious way to attack a block-structured parser.
MAX_BLOCK = 64 * 1024 * 1024


class PcapngFormatError(ValueError):
    pass


class PcapngReader:
    """Iterate the packet blocks of a pcapng file.

    Yields the same ``PcapPacket`` the classic reader does, so nothing
    downstream needs to know which format it came from.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._fh = self.path.open("rb")
        magic = self._fh.read(4)
        if len(magic) < 4 or struct.unpack("<I", magic)[0] != SECTION_HEADER:
            self._fh.close()
            raise PcapngFormatError(f"{self.path}: not a pcapng file")
        self._fh.seek(0)

        self._endian = "<"
        #: Nanoseconds per timestamp tick, per interface.
        self._tick_ns: list[int] = []
        self._linktypes: list[int] = []
        self.snaplen = 0
        self._peek_first_interface()

    @property
    def linktype(self) -> int:
        """The first interface's link type.

        A pcapng file may describe several interfaces with different link
        types. Mixed-link captures are rare and the pipeline has one parser
        chain, so the first is reported and the rest are read anyway -- a caller
        that cares can inspect ``linktypes``.
        """
        return self._linktypes[0] if self._linktypes else 1

    @property
    def linktypes(self) -> list[int]:
        return list(self._linktypes)

    def _peek_first_interface(self) -> None:
        """Read the section and interface headers without consuming packets."""
        start = self._fh.tell()
        while True:
            here = self._fh.tell()
            block = self._read_block()
            if block is None:
                break
            block_type, body = block
            if block_type == INTERFACE_DESCRIPTION:
                self._parse_interface(body)
                # Keep going: several interfaces may be declared before the
                # first packet, and each one carries its own resolution.
                continue
            if block_type in (ENHANCED_PACKET, SIMPLE_PACKET):
                self._fh.seek(here)
                break
        if not self._linktypes:
            self._fh.seek(start)

    def _read_block(self) -> tuple[int, bytes] | None:
        header = self._fh.read(8)
        if len(header) < 8:
            return None
        block_type, total = struct.unpack(f"{self._endian}II", header)

        if block_type == SECTION_HEADER:
            # The byte-order magic is the first field of the body, and a new
            # section may legally flip endianness mid-file.
            probe = self._fh.read(4)
            if len(probe) < 4:
                return None
            if struct.unpack("<I", probe)[0] != BYTE_ORDER_MAGIC:
                self._endian = ">"
                total = struct.unpack(">I", header[4:8])[0]
            else:
                self._endian = "<"
                total = struct.unpack("<I", header[4:8])[0]
            self._fh.seek(-4, 1)
            # A new section invalidates every interface declared before it.
            self._tick_ns.clear()
            self._linktypes.clear()

        if total < _MIN_BLOCK or total > MAX_BLOCK:
            raise PcapngFormatError(
                f"{self.path}: implausible block length {total} at offset {self._fh.tell() - 8}"
            )
        body = self._fh.read(total - _MIN_BLOCK)
        if len(body) < total - _MIN_BLOCK:
            return None
        if len(self._fh.read(4)) < 4:
            return None
        return block_type, body

    def _parse_interface(self, body: bytes) -> None:
        if len(body) < 8:
            return
        linktype, _reserved, snaplen = struct.unpack(f"{self._endian}HHI", body[:8])
        self._linktypes.append(linktype)
        self.snaplen = max(self.snaplen, snaplen)

        # Default is microseconds unless if_tsresol says otherwise.
        tick_ns = 1000
        offset = 8
        while offset + 4 <= len(body):
            code, length = struct.unpack(f"{self._endian}HH", body[offset : offset + 4])
            offset += 4
            value = body[offset : offset + length]
            offset += (length + 3) & ~3  # options are padded to four bytes
            if code == 0:  # opt_endofopt
                break
            if code == OPT_TSRESOL and value:
                raw = value[0]
                # High bit set means a power-of-two resolution, which nothing in
                # the wild emits; fall back to microseconds rather than guess.
                power_of_two = bool(raw & 0x80)
                tick_ns = 1000 if power_of_two or raw > 9 else max(1, 10**9 // 10**raw)
        self._tick_ns.append(tick_ns)

    def __iter__(self) -> Iterator:
        from threatx.ingest.pcap import PcapPacket

        while True:
            block = self._read_block()
            if block is None:
                return
            block_type, body = block

            if block_type == INTERFACE_DESCRIPTION:
                self._parse_interface(body)
                continue

            if block_type == ENHANCED_PACKET:
                if len(body) < 20:
                    continue
                iface, ts_hi, ts_lo, incl_len, orig_len = struct.unpack(
                    f"{self._endian}IIIII", body[:20]
                )
                if incl_len > len(body) - 20:
                    continue
                ticks = (ts_hi << 32) | ts_lo
                tick_ns = self._tick_ns[iface] if iface < len(self._tick_ns) else 1000
                yield PcapPacket(
                    ts_ns=ticks * tick_ns,
                    data=body[20 : 20 + incl_len],
                    orig_len=orig_len,
                )

            elif block_type == SIMPLE_PACKET:
                # No timestamp and no interface id in this block type, so it
                # cannot carry timing features. Kept for completeness; a capture
                # made of these is not usable for detection.
                if len(body) < 4:
                    continue
                (orig_len,) = struct.unpack(f"{self._endian}I", body[:4])
                yield PcapPacket(ts_ns=0, data=body[4:], orig_len=orig_len)

    def close(self) -> None:
        if not self._fh.closed:
            self._fh.close()

    def __enter__(self) -> PcapngReader:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

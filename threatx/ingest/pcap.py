"""Classic pcap reader and writer.

Dependency-free so the golden captures and the parser under test share no
third-party code path.

A pcapng file is detected by magic and handed to the reader in pcapng.py, which
yields the same PcapPacket, so callers do not need to know which format they
were given. Real captures are overwhelmingly pcapng and telling an operator to
install Wireshark to convert one is not an ingest path.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

MAGIC_USEC_LE = 0xA1B2C3D4
MAGIC_USEC_BE = 0xD4C3B2A1
MAGIC_NSEC_LE = 0xA1B23C4D
MAGIC_NSEC_BE = 0x4D3CB2A1
MAGIC_PCAPNG = 0x0A0D0D0A


class PcapFormatError(ValueError):
    pass


@dataclass(slots=True)
class PcapPacket:
    ts_ns: int  # absolute capture timestamp in nanoseconds
    data: bytes
    orig_len: int


class PcapReader:
    """Iterate a classic pcap file.

    ``ts_ns`` is absolute (from the capture's own clock). The replayer converts
    it to capture-relative time; nothing downstream depends on the absolute
    value except provenance.
    """

    def __new__(cls, path: str | Path):
        """Return a pcapng reader when the file turns out to be pcapng.

        Done here rather than at every call site: the format is an accident of
        whichever tool produced the capture, and nothing downstream cares.
        """
        p = Path(path)
        try:
            with p.open("rb") as probe:
                magic = probe.read(4)
        except OSError:
            return super().__new__(cls)
        if len(magic) == 4 and struct.unpack("<I", magic)[0] == MAGIC_PCAPNG:
            from threatx.ingest.pcapng import PcapngReader

            return PcapngReader(p)
        return super().__new__(cls)

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._fh = self.path.open("rb")
        header = self._fh.read(24)
        if len(header) < 24:
            self._fh.close()
            raise PcapFormatError(f"{self.path}: file too short to be a pcap")
        magic = struct.unpack("<I", header[:4])[0]
        if magic == MAGIC_PCAPNG:
            self._fh.close()
            raise PcapFormatError(
                f"{self.path}: this is a pcapng file. Convert it first:\n"
                f"    editcap -F pcap {self.path} out.pcap"
            )
        if magic in (MAGIC_USEC_LE, MAGIC_NSEC_LE):
            self._endian = "<"
        elif magic in (MAGIC_USEC_BE, MAGIC_NSEC_BE):
            self._endian = ">"
        else:
            self._fh.close()
            raise PcapFormatError(f"{self.path}: not a pcap file (magic 0x{magic:08x})")
        self._nano = magic in (MAGIC_NSEC_LE, MAGIC_NSEC_BE)
        fields = struct.unpack(f"{self._endian}HHiIII", header[4:])
        self.version = (fields[0], fields[1])
        self.snaplen = fields[4]
        self.linktype = fields[5]
        self._rec = struct.Struct(f"{self._endian}IIII")

    def __iter__(self) -> Iterator[PcapPacket]:
        read = self._fh.read
        size = self._rec.size
        unpack = self._rec.unpack
        mult = 1 if self._nano else 1000
        while True:
            hdr = read(size)
            if len(hdr) < size:
                return
            ts_sec, ts_frac, incl_len, orig_len = unpack(hdr)
            data = read(incl_len)
            if len(data) < incl_len:
                return  # truncated final record
            yield PcapPacket(ts_sec * 1_000_000_000 + ts_frac * mult, data, orig_len)

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> PcapReader:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class PcapWriter:
    """Write classic pcap with nanosecond timestamps."""

    def __init__(self, path: str | Path, linktype: int = 1, snaplen: int = 262144) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("wb")
        self._fh.write(struct.pack("<IHHiIII", MAGIC_NSEC_LE, 2, 4, 0, 0, snaplen, linktype))
        self._rec = struct.Struct("<IIII")

    def write(self, ts_ns: int, data: bytes, orig_len: int | None = None) -> None:
        n = len(data)
        self._fh.write(
            self._rec.pack(ts_ns // 1_000_000_000, ts_ns % 1_000_000_000, n, orig_len or n)
        )
        self._fh.write(data)

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> PcapWriter:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


#: How much of a capture the cheap identity covers. Enough that two different
#: captures will not collide in practice; small enough to read instantly.
PREFIX_BYTES = 64 << 20


def capture_sha256(path: str | Path) -> str:
    """Hash of the whole capture, stamped into every alert's provenance.

    This is why per-packet payload hashing is off by default: capture-level
    integrity is what a forensic reader actually needs, and it costs one pass
    instead of one hash per packet.
    """
    from hashlib import sha256

    h = sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def capture_identity(path: str | Path, full: bool = True) -> str:
    """Identify the capture an alert came from.

    `full` gives the digest of the whole file, which is what a forensic reader
    wants and what the batch path uses.

    A live run cannot afford it and, on a real deployment, could not do it at
    all: hashing a 70 GB capture takes minutes before the first packet is even
    read, and a tap has no complete file to hash in the first place. So the
    streaming path covers the first 64 MiB and the length, and says so in the
    value itself -- the prefix is part of the string, so nothing downstream can
    mistake this for a whole-file digest or quote it as one.
    """
    if full:
        return capture_sha256(path)

    from hashlib import sha256

    p = Path(path)
    h = sha256()
    read = 0
    with p.open("rb") as fh:
        while read < PREFIX_BYTES:
            chunk = fh.read(min(1 << 20, PREFIX_BYTES - read))
            if not chunk:
                break
            h.update(chunk)
            read += len(chunk)
    h.update(str(p.stat().st_size).encode())
    return f"prefix64m+len:{h.hexdigest()}"

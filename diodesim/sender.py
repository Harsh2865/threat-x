"""The transmit end of a simulated hardware data diode.

WHY THIS IS A SEPARATE PROCESS. The brief's constraint (a) is a property of the
*deployment*, not of a function call. If replay and detection lived in one
process, "unidirectional" would be an assertion in a docstring. Running the
sender as its own OS process, talking to the enclave over a socket it can only
write to, makes the property observable: kill the enclave and the sender does
not notice, because nothing ever comes back.

WHAT MAKES THIS A DIODE.
  * The socket is created and written to. It is never bound.
  * There is no recv, recvfrom, accept or listen anywhere in this file --
    tests/test_no_return_path.py enforces that by parsing this file's AST.
  * Nothing acknowledges anything at any layer. UDP carries no delivery
    guarantee, and we add none.
  * Loss is therefore real and one-way, exactly as a tap or diode behaves.
    ``--drop-rate`` lets us demonstrate the enclave degrading honestly under
    tap loss rather than pretending the capture was complete.

Usage:
    python -m diodesim.sender --pcap data/demo.pcap --speed 1.0
"""

from __future__ import annotations

import argparse
import random
import socket
import sys
import time
from pathlib import Path

from threatx.ingest.diode_listener import pack_header
from threatx.ingest.pcap import PcapReader
from threatx.ingest.pcap_replay import WallClockPacer

MAX_DATAGRAM = 65000


def transmit(
    pcap_path: str | Path,
    host: str = "127.0.0.1",
    port: int = 9999,
    speed: float = 1.0,
    drop_rate: float = 0.0,
    reorder_rate: float = 0.0,
    loop: bool = False,
    seed: int | None = None,
) -> int:
    rng = random.Random(seed)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 * 1024 * 1024)
    dest = (host, port)

    seq = 0
    sent = 0
    dropped = 0
    held: tuple[bytes, ...] | None = None

    try:
        while True:
            reader = PcapReader(pcap_path)
            pacer = WallClockPacer(speed)
            first = True
            try:
                for pkt in reader:
                    if first:
                        pacer.start(pkt.ts_ns)
                        first = False
                    pacer.wait_for(pkt.ts_ns)

                    frame = pkt.data[: MAX_DATAGRAM - 16]
                    datagram = pack_header(seq, pkt.ts_ns, reader.linktype) + frame
                    seq = (seq + 1) & 0xFFFFFFFF

                    # Simulated tap loss: the sequence gap is what the enclave
                    # will see and report as packets_dropped_source.
                    if drop_rate and rng.random() < drop_rate:
                        dropped += 1
                        continue

                    # Simulated reordering: hold one datagram back a beat.
                    if reorder_rate and held is None and rng.random() < reorder_rate:
                        held = (datagram,)
                        continue

                    sock.sendto(datagram, dest)
                    sent += 1
                    if held is not None:
                        sock.sendto(held[0], dest)
                        sent += 1
                        held = None
            finally:
                reader.close()
            if not loop:
                break
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()

    print(
        f"diode: transmitted {sent} datagrams, dropped {dropped} "
        f"({100.0 * dropped / max(1, sent + dropped):.2f}% simulated tap loss)",
        file=sys.stderr,
    )
    return sent


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Simulated data-diode transmitter (one way only)")
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--speed", type=float, default=1.0)
    ap.add_argument("--drop-rate", type=float, default=0.0, help="simulated tap loss, 0..1")
    ap.add_argument("--reorder-rate", type=float, default=0.0)
    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args(argv)

    t0 = time.perf_counter()
    sent = transmit(
        args.pcap,
        args.host,
        args.port,
        args.speed,
        args.drop_rate,
        args.reorder_rate,
        args.loop,
        args.seed,
    )
    elapsed = time.perf_counter() - t0
    print(f"diode: {sent / max(elapsed, 1e-9):,.0f} datagrams/sec", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

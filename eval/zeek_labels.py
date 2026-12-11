"""Zeek conn.log.labeled -> binetflow-shaped CSV, so the cross-corpus harness
can read IoT-23 without changing the evaluated code path.

The harness reads Argus binetflow: a CSV whose header names SrcAddr and DstAddr,
with the label in the last column and the strings "Botnet" and "Normal" carrying
the meaning. IoT-23 ships Zeek instead: tab-separated, a "#fields" line naming
the columns, and labels of the form "Malicious  C&C" or "Benign  -".

Converting rather than teaching the harness a second format keeps the measured
path identical to the one every published figure came from. A reader comparing
two corpora is then comparing detections, not two different readers.

Label mapping, and it is deliberately coarse:

    Malicious -> Botnet    the host is doing something the capture calls an attack
    Benign    -> Normal    the capture asserts this host is clean
    anything else -> background, which is neither a claim of clean nor of dirty

The detailed label (C&C, DDoS, PartOfAHorizontalPortScan, Okiru, ...) is kept in
its own column so a reader can break results down by attack type afterwards.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import sys
from collections import Counter
from pathlib import Path


def _open(path: Path):
    """IoT-23 ships some logs gzipped and some not."""
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def _num(row: dict, key: str) -> str:
    """Zeek writes an absent number as "-"; the harness wants a number."""
    v = row.get(key, "-")
    return "0" if v in ("-", "", "(empty)") else v


def convert(src: Path, dst: Path) -> dict:
    fields: list[str] | None = None
    stats: Counter = Counter()
    detailed: Counter = Counter()

    with _open(src) as fh, dst.open("w", encoding="utf-8", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(
            ["StartTime", "Proto", "SrcAddr", "Sport", "DstAddr", "Dport",
             "TotPkts", "TotBytes", "DetailedLabel", "Label"]
        )

        for raw in fh:
            line = raw.rstrip("\n")
            if line.startswith("#"):
                if line.startswith("#fields"):
                    # "#fields\tts\tuid\tid.orig_h\t..." -- except IoT-23 packs
                    # the three trailing columns into one tab-separated cell as
                    # "tunnel_parents   label   detailed-label". A Zeek field
                    # name never contains a space, so splitting each on
                    # whitespace recovers them and is a no-op everywhere else.
                    fields = []
                    for name in line.split("\t")[1:]:
                        fields.extend(name.split())
                continue
            if fields is None:
                continue

            parts = line.split("\t")
            if len(parts) < len(fields):
                # The matching data row packs its tail the same way. Expanding
                # the last cell recovers the label and the detailed label;
                # without this both arrive empty and every attack type reads "-".
                parts = parts[:-1] + parts[-1].split()
            # strict=False on purpose: a truncated row is a damaged line in a
            # multi-gigabyte log, not a reason to abandon the conversion.
            row = dict(zip(fields, parts, strict=False))
            if "id.orig_h" not in row or "id.resp_h" not in row:
                continue

            label = (row.get("label") or "").strip()
            detail = (row.get("detailed-label") or "-").strip()

            # Fall back to scanning the tail when the header did not name the
            # label columns, which happens in a few of the published files.
            if not label:
                tail = " ".join(parts[len(fields):] or parts[-2:])
                if "Malicious" in tail:
                    label = "Malicious"
                elif "Benign" in tail:
                    label = "Benign"

            if "Malicious" in label:
                mapped = "flow=From-Botnet"
                stats["malicious"] += 1
                detailed[detail or "-"] += 1
            elif "Benign" in label:
                mapped = "flow=Normal"
                stats["benign"] += 1
            else:
                mapped = "flow=Background"
                stats["background"] += 1

            writer.writerow([
                _num(row, "ts"), row.get("proto", "-"),
                row["id.orig_h"], _num(row, "id.orig_p"),
                row["id.resp_h"], _num(row, "id.resp_p"),
                _num(row, "orig_pkts"), _num(row, "orig_ip_bytes"),
                detail or "-", mapped,
            ])
            stats["rows"] += 1

    return {"stats": dict(stats), "detailed": dict(detailed.most_common(12))}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--conn", required=True, type=Path, help="conn.log.labeled (.gz accepted)")
    ap.add_argument("--out", required=True, type=Path, help="binetflow-shaped CSV to write")
    args = ap.parse_args()

    if not args.conn.exists():
        print(f"no such file: {args.conn}", file=sys.stderr)
        return 1

    report = convert(args.conn, args.out)
    s = report["stats"]
    print(f"wrote {args.out}")
    print(f"  rows        {s.get('rows', 0):,}")
    print(f"  malicious   {s.get('malicious', 0):,}")
    print(f"  benign      {s.get('benign', 0):,}")
    print(f"  background  {s.get('background', 0):,}")
    if report["detailed"]:
        print("  attack types seen:")
        for k, v in report["detailed"].items():
            print(f"    {k:38s} {v:,}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

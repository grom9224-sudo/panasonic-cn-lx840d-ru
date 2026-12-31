#!/usr/bin/env python3
"""Read-only inspection of the documented Panasonic update. No firmware output."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

EXPECTED_SIZE = 169_484_215
EXPECTED_SHA256 = "e11c14505ba31a23be874f67c1281dfe34b60b5c26139621b4d48fbf72d3f194"
START, END, HMI = 0x1BD0, 0x04A91FE7, 0x02E7372B
HMI_SIZE = 23_327_504
SIGNATURE = b"B000FF\n"

def sum32(data):
    return sum(data) & 0xFFFFFFFF

def parse_ce(data, start, end):
    """Parse a bounded Windows CE BIN region; fail closed on malformed structure."""
    if not (0 <= start < end <= len(data)) or end - start < 27:
        raise ValueError("Invalid image bounds")
    if data[start:start + 7] != SIGNATURE:
        raise ValueError("Missing Windows CE signature")
    base, span = struct.unpack_from("<II", data, start + 7)
    cursor = start + 15
    blocks, bad = 0, []
    while cursor + 12 <= end:
        addr, length, check = struct.unpack_from("<III", data, cursor)
        if addr == 0:
            if cursor + 12 != end or check != 0:
                raise ValueError("Unexpected termination record")
            return dict(base=f"0x{base:08x}", address_span=span, blocks=blocks,
                        bad_block_offsets=bad, entry_point=f"0x{length:08x}")
        next_cursor = cursor + 12 + length
        if next_cursor > end:
            raise ValueError("Record crosses image boundary")
        if sum32(memoryview(data)[cursor + 12:next_cursor]) != check:
            bad.append(f"0x{cursor:08x}")
        blocks += 1
        cursor = next_cursor
    raise ValueError("Missing termination record")

def check_rows(hmi, csv_path):
    if not hmi.startswith(b"HMI 20131108"):
        raise ValueError("Missing HMI signature")
    results = []
    with Path(csv_path).open(encoding="utf-8-sig", newline="") as src:
        for row in csv.DictReader(src):
            offset = int(row["offset"], 16)
            start = offset - 10
            if start < 0 or offset > len(hmi):
                raise ValueError("HMI record offset out of range")
            tag, ident, length, _ = struct.unpack_from("<HHIH", hmi, start)
            if length < 10 or start + length > len(hmi) or (length - 10) % 2:
                raise ValueError("Invalid HMI record size")
            original = hmi[offset:start + length].decode("utf-16le").rstrip("\0")
            fits = len(row["translation"].encode("utf-16le")) + 2 <= length - 10
            matches = (tag == 0x2244 and ident == int(row["id"], 16)
                       and length == int(row["record_size"]) and original == row["original"])
            results.append(dict(offset=row["offset"], id=row["id"], matches=matches,
                                translation_fits=fits))
    return results

def inspect(path, translations):
    with Path(path).open("rb") as src:
        data = src.read()
    sha = hashlib.sha256(data).hexdigest()
    result = dict(size=len(data), sha256=sha, known_input=(len(data) == EXPECTED_SIZE
                                                          and sha == EXPECTED_SHA256))
    if not result["known_input"]:
        result["note"] = "Unknown input; fixed offsets intentionally not interpreted."
        return result
    view = memoryview(data)
    image = view[START:END]
    checks = {
        "header_sum32": struct.unpack_from("<I", data, 0)[0] == sum32(view[4:START]),
        "image_sum32": struct.unpack_from("<I", data, 0x25C)[0] == sum32(image),
        "image_md5": data[0x357:0x367] == hashlib.md5(image).digest(),
    }
    ce = parse_ce(data, START, END)
    _, length, check = struct.unpack_from("<III", data, HMI)
    if length != HMI_SIZE:
        raise ValueError("Unexpected HMI block size")
    hmi = data[HMI + 12:HMI + 12 + length]
    checks["hmi_sum32"] = sum32(hmi) == check
    result.update(checks=checks, ce=ce, hmi_rows=check_rows(hmi, translations))
    result["verified_checks_pass"] = (all(checks.values()) and not ce["bad_block_offsets"]
                                      and all(r["matches"] and r["translation_fits"]
                                              for r in result["hmi_rows"]))
    result["note"] = "These limited checks do not establish safe flashing or full integrity."
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path)
    parser.add_argument("--translations", type=Path,
                        default=Path(__file__).resolve().parents[1] / "translations/changes.csv")
    args = parser.parse_args()
    try:
        result = inspect(args.firmware, args.translations)
    except (OSError, ValueError, struct.error, KeyError) as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("verified_checks_pass") else 1

if __name__ == "__main__":
    sys.exit(main())

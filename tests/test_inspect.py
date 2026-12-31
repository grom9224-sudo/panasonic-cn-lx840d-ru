import csv
from pathlib import Path
import struct
import tempfile
import unittest

from tools.inspect_firmware import parse_ce, check_rows, inspect, sum32

class InspectorTests(unittest.TestCase):
    def make_ce(self, data=b'\x01\x02\x03', check=None):
        return (b"B000FF\n" + struct.pack("<II", 0x80000000, 0x1000)
                + struct.pack("<III", 0x80000100, len(data), sum32(data) if check is None else check)
                + data + struct.pack("<III", 0, 0x80000100, 0))

    def test_correct_record(self):
        blob = self.make_ce()
        result = parse_ce(blob, 0, len(blob))
        self.assertEqual(result["blocks"], 1)
        self.assertEqual(result["bad_block_offsets"], [])

    def test_bad_checksum(self):
        blob = self.make_ce(check=0)
        self.assertEqual(len(parse_ce(blob, 0, len(blob))["bad_block_offsets"]), 1)

    def test_bad_bounds(self):
        blob = self.make_ce()[:-1]
        with self.assertRaises(ValueError):
            parse_ce(blob, 0, len(blob))

    def test_unknown_input_does_not_read_fixed_offsets(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "unknown.dat"
            path.write_bytes(b"unknown")
            result = inspect(path, Path(d) / "missing.csv")
            self.assertFalse(result["known_input"])
            self.assertEqual(path.read_bytes(), b"unknown")

    def test_hmi_record_and_fit(self):
        prefix = b"HMI 20131108"
        payload = "設定".encode("utf-16le") + b"\0" * 8
        header = struct.pack("<HHIH", 0x2244, 17, 10 + len(payload), 0)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "test.csv"
            with path.open("w", encoding="utf-8", newline="") as f:
                out = csv.writer(f)
                out.writerow(["offset", "id", "original", "translation", "record_size"])
                out.writerow([hex(len(prefix)+10), "0x11", "設定", "Меню", 10+len(payload)])
                out.writerow([hex(len(prefix)+10), "0x11", "設定", "Очень длинная строка", 10+len(payload)])
            result = check_rows(prefix + header + payload, path)
            self.assertTrue(result[0]["matches"])
            self.assertTrue(result[0]["translation_fits"])
            self.assertFalse(result[1]["translation_fits"])

if __name__ == "__main__":
    unittest.main()

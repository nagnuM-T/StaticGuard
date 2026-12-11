"""Her değiştirmeden sonra çalıştırılabilen basit testler."""
from pathlib import Path
import importlib.util
import unittest

from analyzer import MAX_BYTES, analyze, detect_type, extract_strings, hex_preview, shannon_entropy

ROOT = Path(__file__).resolve().parent.parent

class StaticGuardTests(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(shannon_entropy(b""), 0)
        self.assertEqual(shannon_entropy(b"AAAA"), 0)
        self.assertAlmostEqual(shannon_entropy(bytes(range(256))), 8, places=5)

    def test_magic_bytes(self):
        self.assertEqual(detect_type(b"\x7fELFhello"), "Linux ELF")
        self.assertEqual(detect_type(b"%PDF-1.7"), "PDF")
        self.assertEqual(detect_type(b"merhaba"), "UTF-8 metin")

    def test_hash_output(self):
        result = analyze(b"abc", "ornek.txt")
        self.assertEqual(result["hash"]["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_strings_and_indicators(self):
        data = b"Look https://example.org/docs and 192.0.2.10 here"
        result = analyze(data, "test.txt")
        self.assertIn("https://example.org/docs", result["url"])
        self.assertIn("192.0.2.10", result["ip_adresleri"])
        self.assertTrue(extract_strings(data))

    def test_hex(self):
        self.assertIn("41 42 43", hex_preview(b"ABC"))
        self.assertIn("|ABC|", hex_preview(b"ABC"))

    def test_limits(self):
        with self.assertRaises(ValueError):
            analyze(b"")
        with self.assertRaises(ValueError):
            analyze(b"A" * (MAX_BYTES + 1))

    def test_safe_demo_samples(self):
        clean = analyze((ROOT / "samples" / "temiz_ornek.txt").read_bytes(), "temiz.txt")
        demo = analyze((ROOT / "samples" / "demo_supheli_gostergeler.txt").read_bytes(), "demo.txt")
        self.assertEqual(clean["risk_puani"], 0)
        self.assertGreater(demo["risk_puani"], clean["risk_puani"])
        self.assertIn("WriteProcessMemory", demo["api_gostergeleri"])

    @unittest.skipUnless(importlib.util.find_spec("yara_x"), "yara-x bu test ortamında kurulu değil")
    def test_yara_demo_match(self):
        report = analyze((ROOT / "samples" / "demo_supheli_gostergeler.txt").read_bytes(), "demo.txt")
        self.assertIn("SG_Demo_Suspicious_Text_Cluster", report["yara_eslesmeleri"])
        self.assertFalse([x for x in report["uyarilar"] if "YARA-X hata" in x])

if __name__ == "__main__":
    unittest.main()

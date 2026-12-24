"""Tests for the hnp-lattice CLI: demo, generate, and recover."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

PRIV_HEX = hex(123456789012345678901234567890123456789)


def run_cli(*args):
    env = {"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}
    return subprocess.run(
        [sys.executable, "-m", "hnp_lattice.cli", *args],
        capture_output=True, text=True, env=env, timeout=300)


class TestCLI(unittest.TestCase):
    def test_demo_small_bound(self):
        result = run_cli("demo", "--bound-bits", "64", "--sigs", "4",
                         "--seed", "64")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("recovered key matches signer: True", result.stdout)
        self.assertIn("verified against all signatures: True", result.stdout)

    def test_demo_no_seed(self):
        # Regression test for v1.0.1: demo without --seed used to
        # crash with AttributeError (SystemRandom has no randbelow).
        result = run_cli("demo", "--bound-bits", "64", "--sigs", "4")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("recovered key matches signer: True", result.stdout)
        self.assertIn("verified against all signatures: True", result.stdout)

    def test_generate_no_seed_round_trip(self):
        # Regression test for v1.0.1: generate without --seed used to
        # crash the same way as demo.
        with tempfile.TemporaryDirectory() as tmp:
            fixture = str(Path(tmp) / "sigs.json")
            gen = run_cli("generate", "--priv", PRIV_HEX, "--bound-bits",
                          "64", "--count", "4", "--out", fixture)
            self.assertEqual(gen.returncode, 0, gen.stderr)
            with open(fixture) as fh:
                data = json.load(fh)
            self.assertEqual(len(data["signatures"]), 4)
            rec = run_cli("recover", "--in", fixture, "--bound-bits", "64",
                          "--json")
            self.assertEqual(rec.returncode, 0, rec.stdout + rec.stderr)
            out = json.loads(rec.stdout)
            self.assertTrue(out["found"])
            self.assertTrue(out["verified"])
            self.assertEqual(out["key"], PRIV_HEX)

    def test_generate_and_recover_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = str(Path(tmp) / "sigs.json")
            gen = run_cli("generate", "--priv", PRIV_HEX, "--bound-bits",
                          "64", "--count", "4", "--out", fixture,
                          "--seed", "64")
            self.assertEqual(gen.returncode, 0, gen.stderr)
            with open(fixture) as fh:
                data = json.load(fh)
            self.assertEqual(len(data["signatures"]), 4)
            rec = run_cli("recover", "--in", fixture, "--bound-bits", "64",
                          "--json")
            self.assertEqual(rec.returncode, 0, rec.stdout + rec.stderr)
            out = json.loads(rec.stdout)
            self.assertTrue(out["found"])
            self.assertTrue(out["verified"])
            self.assertEqual(out["key"], PRIV_HEX)

    def test_recover_bad_file(self):
        result = run_cli("recover", "--in", "/nonexistent/sigs.json",
                         "--bound-bits", "64")
        self.assertEqual(result.returncode, 2)

    def test_generate_bad_priv(self):
        result = run_cli("generate", "--priv", "0", "--bound-bits", "64",
                         "--count", "4", "--out", "x.json")
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()

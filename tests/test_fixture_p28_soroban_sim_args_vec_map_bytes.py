"""Focused tests for the Protocol 28 Soroban vec/map/bytes [[args]] fixture (issue #733).

The fixture exercises canary-soroban's argument parser and XDR builder for the
``vec``, ``map`` and ``bytes`` argument kinds against a real, unsigned
simulation of the reserved native-asset Stellar Asset Contract. The checks here
are offline: they validate the fixture structure, verify every argument is
non-empty and well formed, and independently encode the three arguments with the
repository's SCVal codec to pin the expected wire encodings.
"""
from __future__ import annotations

import base64
import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VALIDATE_PATH = REPO_ROOT / "tools" / "validate" / "validate.py"
PACK = REPO_ROOT / "protocol-28"
FIXTURE_PATH = PACK / "soroban" / "p28-soroban-sim-args-vec-map-bytes.toml"

_spec = importlib.util.spec_from_file_location("validate_p28_args_fixture", VALIDATE_PATH)
validate = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules["validate_p28_args_fixture"] = validate
_spec.loader.exec_module(validate)

from tests import scval_xdr

# Independent SCVal encodings for the three arguments the fixture declares,
# produced from the values in the fixture by tests/scval_xdr.py. Each starts
# with its discriminant: 16 (vec), 17 (map), 13 (bytes).
EXPECTED_ARG_HEX = (
    "00000010000000010000000200000003000000010000000e0000000374776f00",
    "0000001100000001000000020000000f000000016100000000000003000000010000000f00000001620000000000000d0000000401020304",
    "0000000d0000000401020304",
)


def to_scval(entry: dict):
    """Convert one parsed TOML [[args]] table to a tests.scval_xdr value."""
    kind = entry["kind"]
    value = entry["value"]
    if kind == "vec":
        return (kind, [to_scval(item) for item in value])
    if kind == "map":
        return (
            kind,
            [(to_scval(item["key"]), to_scval(item["value"])) for item in value],
        )
    if kind == "bytes":
        return (kind, base64.b64decode(value, validate=True))
    return (kind, value)


class Protocol28SorobanArgsFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = validate.validate_directory(PACK)
        cls.fx = validate.load_fixture(FIXTURE_PATH, validate.Report())
        assert cls.fx is not None

    def test_pack_and_fixture_validate(self) -> None:
        self.assertEqual(self.report.errors, [])
        body_report = validate.Report()
        validate.validate_soroban_body(self.fx, body_report)
        self.assertEqual(body_report.errors, [])

    def test_fixture_identity_and_provenance(self) -> None:
        self.assertEqual(self.fx.data["id"], "p28-soroban-sim-args-vec-map-bytes")
        self.assertEqual(self.fx.data["protocol"], 28)
        self.assertEqual(self.fx.data["surface"], "soroban")
        self.assertEqual(self.fx.data["category"], "args-encoding")
        self.assertTrue(self.fx.data["source_reference"].startswith("https://"))
        text = FIXTURE_PATH.read_text(encoding="utf-8")
        first = next(line for line in text.splitlines() if line.strip())
        self.assertTrue(first.lstrip().startswith("#"))
        self.assertRegex(text, r"\b20\d\d-\d\d-\d\d\b")
        self.assertIn("UTC", text)

    def test_declares_the_three_argument_kinds_non_empty(self) -> None:
        args = self.fx.data["args"]
        self.assertEqual([a["kind"] for a in args], ["vec", "map", "bytes"])
        self.assertEqual(len(args[0]["value"]), 2)
        self.assertEqual(len(args[1]["value"]), 2)
        self.assertEqual(
            [entry["key"]["kind"] for entry in args[1]["value"]], ["symbol", "symbol"]
        )
        self.assertEqual(
            [entry["value"]["kind"] for entry in args[1]["value"]], ["u32", "bytes"]
        )
        self.assertEqual(base64.b64decode(args[2]["value"], validate=True), b"\x01\x02\x03\x04")

    def test_arguments_encode_to_expected_scval_bytes(self) -> None:
        encoded = [scval_xdr.encode(to_scval(arg)).hex() for arg in self.fx.data["args"]]
        self.assertEqual(tuple(encoded), EXPECTED_ARG_HEX)

    def test_fixture_asserts_the_observed_type_mismatch(self) -> None:
        expect = self.fx.data["expect"]
        self.assertEqual(expect["kind"], "simulation-error")
        self.assertEqual(expect["message_contains"], "Error(Value, UnexpectedType)")


if __name__ == "__main__":
    unittest.main()

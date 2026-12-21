"""Focused tests for the Protocol 28 getHealth/getFeeStats/getVersionInfo fixtures.

Issues #734. These fixtures add the remaining Protocol 28 RPC method coverage
for the methods ``canary-rpc`` models (``get-health``, ``get-fee-stats`` and
``get-version-info``). The checks are offline: they validate the fixture shape,
the modeled response fields asserted, and that no live-varying value is pinned.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VALIDATE_PATH = REPO_ROOT / "tools" / "validate" / "validate.py"
PACK = REPO_ROOT / "protocol-28"
RPC_DIR = PACK / "rpc"

_spec = importlib.util.spec_from_file_location("validate_p28_rpc", VALIDATE_PATH)
validate = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules["validate_p28_rpc"] = validate
_spec.loader.exec_module(validate)

EXPECTED_METHODS = {
    "p28-rpc-health": "get-health",
    "p28-rpc-fee-stats": "get-fee-stats",
    "p28-rpc-version-info": "get-version-info",
}


class Protocol28RpcMethodFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixtures = {}
        for fixture_id in EXPECTED_METHODS:
            fx = validate.load_fixture(RPC_DIR / f"{fixture_id}.toml", validate.Report())
            assert fx is not None, fixture_id
            cls.fixtures[fixture_id] = fx

    def test_pack_is_structurally_valid(self) -> None:
        self.assertEqual(validate.validate_directory(PACK).errors, [])

    def test_each_fixture_targets_its_rpc_method(self) -> None:
        for fixture_id, method in EXPECTED_METHODS.items():
            with self.subTest(fixture=fixture_id):
                fx = self.fixtures[fixture_id]
                self.assertEqual(fx.data["id"], fixture_id)
                self.assertEqual(fx.data["protocol"], 28)
                self.assertEqual(fx.data["surface"], "rpc")
                self.assertEqual(fx.data["method"], method)
                self.assertTrue(fx.data["source_reference"].startswith("https://"))
                self.assertTrue(fx.data["assert"])

    def test_each_fixture_starts_with_a_dated_header_comment(self) -> None:
        for fixture_id, fx in self.fixtures.items():
            with self.subTest(fixture=fixture_id):
                text = fx.path.read_text(encoding="utf-8")
                first = next(line for line in text.splitlines() if line.strip())
                self.assertTrue(first.lstrip().startswith("#"))
                self.assertRegex(text, r"\b20\d\d-\d\d-\d\d\b")
                self.assertIn("UTC", text)

    def test_health_fixture_checks_stable_shape_only(self) -> None:
        asserts = self.fixtures["p28-rpc-health"].data["assert"]
        self.assertIn(
            {"kind": "field-equals", "field": "status", "value": "healthy"},
            asserts,
        )
        numeric_fields = {
            a["field"]
            for a in asserts
            if a["kind"] == "field-type" and a["expected_type"] == "number"
        }
        self.assertEqual(
            numeric_fields,
            {"latestLedger", "oldestLedger", "ledgerRetentionWindow"},
        )

    def test_fee_stats_fixture_checks_distributions_and_ledger_type(self) -> None:
        asserts = self.fixtures["p28-rpc-fee-stats"].data["assert"]
        self.assertIn(
            {"kind": "field-type", "field": "sorobanInclusionFee", "expected_type": "object"},
            asserts,
        )
        self.assertIn(
            {"kind": "field-type", "field": "inclusionFee", "expected_type": "object"},
            asserts,
        )
        self.assertIn(
            {"kind": "field-type", "field": "latestLedger", "expected_type": "number"},
            asserts,
        )

    def test_version_info_fixture_checks_shape_and_protocol_28_identity(self) -> None:
        asserts = self.fixtures["p28-rpc-version-info"].data["assert"]
        for field in ("version", "commitHash", "buildTimestamp"):
            self.assertIn(
                {"kind": "field-type", "field": field, "expected_type": "string"},
                asserts,
            )
        self.assertIn(
            {"kind": "field-equals", "field": "protocolVersion", "value": 28},
            asserts,
        )
        self.assertNotIn(
            "captiveCoreVersion",
            {a["field"] for a in asserts},
            "captiveCoreVersion is optional in canary-rpc's VersionInfoResponse",
        )

    def test_no_fixture_pins_live_varying_response_values(self) -> None:
        varying = {
            "latestLedger",
            "oldestLedger",
            "ledgerRetentionWindow",
            "sequence",
            "version",
            "commitHash",
            "buildTimestamp",
            "sorobanInclusionFee",
            "inclusionFee",
        }
        for fixture_id, fx in self.fixtures.items():
            for assertion in fx.data["assert"]:
                if assertion["kind"] == "field-equals":
                    with self.subTest(fixture=fixture_id, field=assertion["field"]):
                        self.assertNotIn(assertion["field"], varying)


if __name__ == "__main__":
    unittest.main()

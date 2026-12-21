"""Focused offline checks for the CAP-88 decode-failure vectors (issue #701).

Each payload is a documented mutation of a valid, committed vector. The tests
rebuild it from that source and check that the independent Python codec rejects
it for the intended reason, at the intended offset, so a vector that is
malformed in some other way fails here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests import xdr_codec  # noqa: E402

PACK = REPO_ROOT / "protocol-30"
FIXTURES = PACK / "xdr" / "stellar-value"
SOURCES = PACK / "xdr" / "cap-0088"
RECORDS = PACK / "evidence" / "records"
PREFIX = "p30-xdr-cap0088-stellar-value-"
BAD_DISCRIMINANT = PREFIX + "invalid-ext-discriminant-decode-failure"
SIGNED_TRUNCATED = PREFIX + "signed-ms-truncated-decode-failure"
EMPTY_TRUNCATED = PREFIX + "empty-tx-set-ms-truncated-decode-failure"
TRAILING = PREFIX + "signed-ms-trailing-bytes-decode-failure"
ALL_IDS = (BAD_DISCRIMINANT, SIGNED_TRUNCATED, EMPTY_TRUNCATED, TRAILING)

# txSetHash (32), closeTime (8) and the empty upgrades vector's count (4) come
# before the ext discriminant.
EXT = 32 + 8 + 4
PAYLOAD = EXT + 4
CAP_COMMIT = "1ae39233055a0fb94bb737650a39ede8d77d924c"


def load(path: Path) -> tuple[dict, str, bytes]:
    text = path.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    return data, text, base64.b64decode(data["value_base64"], validate=True)


def malformed(fixture_id: str) -> bytes:
    return load(FIXTURES / f"{fixture_id}.toml")[2]


class Cap88DecodeFailureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.signed = load(SOURCES / f"{PREFIX}signed-ms-roundtrip.toml")[2]
        self.empty = load(SOURCES / f"{PREFIX}empty-tx-set-ms-roundtrip.toml")[2]

    def assert_rejected(self, raw: bytes, reason: str) -> None:
        for name, decode in (
            ("decode_stellar_value", xdr_codec.decode_stellar_value),
            ("decode_xdr", lambda value: xdr_codec.decode_xdr("StellarValue", value)),
        ):
            with (
                self.subTest(decoder=name),
                self.assertRaisesRegex(xdr_codec.XdrCodecError, reason),
            ):
                decode(raw)

    def test_metadata_and_provenance(self) -> None:
        for fixture_id in ALL_IDS:
            with self.subTest(fixture_id=fixture_id):
                data, text, _ = load(FIXTURES / f"{fixture_id}.toml")
                self.assertEqual(data["id"], fixture_id)
                self.assertEqual(data["protocol"], 30)
                self.assertEqual(data["category"], "cap-0088")
                self.assertEqual(data["type"], "StellarValue")
                self.assertEqual(data["kind"], "decode-failure")
                self.assertIn(CAP_COMMIT, data["source_reference"])
                self.assertIn("rs-stellar-xdr/blob/v30.0.0/", text)
                self.assertIn("not a network capture", text)

    def test_the_sources_are_valid_and_the_offsets_are_right(self) -> None:
        for raw, arm in (
            (self.signed, xdr_codec.STELLAR_VALUE_SIGNED_MS),
            (self.empty, xdr_codec.STELLAR_VALUE_EMPTY_TX_SET_MS),
        ):
            with self.subTest(arm=arm):
                self.assertEqual(xdr_codec.decode_stellar_value(raw).ext.ext_type, arm)
                self.assertEqual(raw[EXT:PAYLOAD], arm.to_bytes(4, "big"))

    def test_invalid_discriminant_is_the_only_mutation(self) -> None:
        raw = malformed(BAD_DISCRIMINANT)
        self.assertEqual(raw, self.signed[:EXT] + (5).to_bytes(4, "big") + self.signed[PAYLOAD:])
        self.assert_rejected(raw, "unknown StellarValueType discriminant: 5")

    def test_signed_ms_is_cut_inside_close_time_ms(self) -> None:
        raw = malformed(SIGNED_TRUNCATED)
        self.assertEqual(raw, self.signed[: PAYLOAD + 4])
        self.assert_rejected(raw, "truncated input reading uint64: need 56 bytes, have 52")

    def test_empty_tx_set_ms_is_cut_before_previous_ledger_version(self) -> None:
        raw = malformed(EMPTY_TRUNCATED)
        self.assertEqual(raw, self.empty[: PAYLOAD + 8 + 32 + 32])
        self.assert_rejected(raw, "truncated input reading uint32: need 124 bytes, have 120")

    def test_trailing_bytes_follow_a_complete_value(self) -> None:
        raw = malformed(TRAILING)
        self.assertEqual(raw, self.signed + bytes(4))
        self.assert_rejected(raw, "trailing bytes after XDR structure: 4 unconsumed")

    def test_records_are_structural_and_bind_the_fixture_bytes(self) -> None:
        for fixture_id in ALL_IDS:
            with self.subTest(fixture_id=fixture_id):
                record = json.loads((RECORDS / f"{fixture_id}.json").read_text(encoding="utf-8"))
                digest = hashlib.sha256((FIXTURES / f"{fixture_id}.toml").read_bytes()).hexdigest()
                self.assertEqual(record["fixtureId"], fixture_id)
                self.assertEqual(record["fixtureSha256"], digest)
                self.assertEqual(record["method"], "structural")
                self.assertEqual(record["outcome"], "matched")
                self.assertIsNone(record["evidenceRef"])
                self.assertNotIn("network", record)


if __name__ == "__main__":
    unittest.main()

"""Focused offline checks for two StellarValue decode-failure fixtures (issue #727).

``p28-xdr-stellar-value-upgrade-nonzero-padding`` and
``p28-xdr-stellar-value-signature-too-long`` are each a single mutation of an existing valid
fixture. The upgrade-bounds tests cover counts and lengths; these cover alignment padding and the
64-byte ``Signature`` bound.

Everything here is structural and offline and uses the repository's independent codec in
``tests/xdr_codec.py``. The bytes are synthetic sentinels, not a real ledger value or signature.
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

PACK = REPO_ROOT / "protocol-28"
DIR = PACK / "xdr" / "stellar-value"
PREFIX = "p28-xdr-stellar-value-"
PADDING = PREFIX + "upgrade-nonzero-padding"
SIGNATURE = PREFIX + "signature-too-long"


def load(fixture_id: str) -> tuple[dict, str, bytes]:
    text = (DIR / f"{fixture_id}.toml").read_text(encoding="utf-8")
    data = tomllib.loads(text)
    return data, text, base64.b64decode(data["value_base64"], validate=True)


class StellarValuePaddingAndSignatureTests(unittest.TestCase):
    def test_metadata(self) -> None:
        for fixture_id in (PADDING, SIGNATURE):
            with self.subTest(fixture_id=fixture_id):
                data, _text, _raw = load(fixture_id)
                self.assertEqual(data["id"], fixture_id)
                self.assertEqual((data["protocol"], data["surface"]), (28, "xdr"))
                self.assertEqual((data["type"], data["kind"]), ("StellarValue", "decode-failure"))
                self.assertIn(
                    "/blob/9c9c145953e80990d6ff1ae3a6a973a0ce6d0694/", data["source_reference"]
                )

    def test_padding_is_a_single_byte_mutation_of_six_upgrades(self) -> None:
        _d, _t, source = load(PREFIX + "six-upgrades-boundary")
        _data, _text, raw = load(PADDING)
        self.assertEqual(len(raw), len(source))
        self.assertEqual(source[44:52], (1).to_bytes(4, "big") + b"\xb1\x00\x00\x00")
        self.assertEqual(
            [i for i, (a, b) in enumerate(zip(source, raw, strict=True)) if a != b], [49]
        )
        self.assertEqual(raw[49], 0x01)

    def test_signature_is_a_length_mutation_of_the_signed_roundtrip(self) -> None:
        _d, _t, source = load(PREFIX + "signed-roundtrip")
        _data, _text, raw = load(SIGNATURE)
        self.assertEqual(source[84:88], (64).to_bytes(4, "big"))
        self.assertEqual(raw, source[:84] + (65).to_bytes(4, "big") + b"\x33" * 65 + b"\x00" * 3)
        self.assertEqual(len(raw) % 4, 0)

    def test_valid_sources_decode_and_the_mutations_do_not(self) -> None:
        for source_id in (PREFIX + "six-upgrades-boundary", PREFIX + "signed-roundtrip"):
            with self.subTest(source=source_id):
                _d, _t, source = load(source_id)
                xdr_codec.decode_stellar_value(source)
        for fixture_id, reason in ((PADDING, "padding"), (SIGNATURE, "length")):
            with self.subTest(fixture_id=fixture_id):
                _d, _t, raw = load(fixture_id)
                with self.assertRaisesRegex(xdr_codec.XdrCodecError, reason):
                    xdr_codec.decode_stellar_value(raw)
                with self.assertRaises(xdr_codec.XdrCodecError):
                    xdr_codec.decode_xdr("StellarValue", raw)

    def test_the_signature_bound_is_exactly_64(self) -> None:
        _d, _t, source = load(PREFIX + "signed-roundtrip")
        decoded = xdr_codec.decode_stellar_value(source)
        self.assertEqual(len(decoded.ext.signature.signature), 64)

    def test_headers_state_the_mutation_and_the_check(self) -> None:
        for fixture_id in (PADDING, SIGNATURE):
            with self.subTest(fixture_id=fixture_id):
                _d, text, _raw = load(fixture_id)
                self.assertIn("Malformation rule", text)
                self.assertIn("stellar-xdr", text)
                self.assertIn("2026-12-20 (UTC)", text)

    def test_evidence_records_bind_the_fixture_bytes(self) -> None:
        for fixture_id in (PADDING, SIGNATURE):
            with self.subTest(fixture_id=fixture_id):
                record = json.loads(
                    (PACK / "evidence" / "records" / f"{fixture_id}.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(
                    (record["fixtureId"], record["method"], record["outcome"]),
                    (fixture_id, "structural", "matched"),
                )
                self.assertEqual(
                    record["fixtureSha256"],
                    hashlib.sha256((DIR / f"{fixture_id}.toml").read_bytes()).hexdigest(),
                )


if __name__ == "__main__":
    unittest.main()

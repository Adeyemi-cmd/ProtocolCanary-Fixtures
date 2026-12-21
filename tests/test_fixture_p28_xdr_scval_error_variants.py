"""Focused offline checks for the Protocol 28 ``SCV_ERROR`` variant fixtures (issue #726).

``p28-xdr-scval-error-value`` covers only ``SCE_CONTRACT``. These fixtures cover a
non-contract ``SCErrorType`` carrying an ``SCErrorCode``, the highest accepted type and
code, and the first out-of-range ``SCErrorType`` and ``SCErrorCode``.

Everything here is structural and offline, and uses the repository's independent codec in
``tests/scval_xdr.py``. It is not a claim that a Soroban host produces or accepts these errors.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK = REPO_ROOT / "protocol-28"
SCVAL = PACK / "xdr" / "scval"

_spec = importlib.util.spec_from_file_location("scval_xdr", REPO_ROOT / "tests" / "scval_xdr.py")
assert _spec is not None and _spec.loader is not None
scval_xdr = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("scval_xdr", scval_xdr)
_spec.loader.exec_module(scval_xdr)

PREFIX = "p28-xdr-scval-error-"
ACCEPTED = {
    PREFIX + "wasm-vm-index-bounds": ("wasm-vm", 1),
    PREFIX + "auth-unexpected-size": ("auth", 9),
}
REJECTED = (PREFIX + "type-out-of-range", PREFIX + "code-out-of-range")


def load(fixture_id: str) -> tuple[dict, str, bytes]:
    path = SCVAL / f"{fixture_id}.toml"
    text = path.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    return data, text, base64.b64decode(data["value_base64"], validate=True)


def words(raw: bytes) -> list[int]:
    return [int.from_bytes(raw[i : i + 4], "big") for i in range(0, len(raw), 4)]


class ScErrorVariantFixtureTests(unittest.TestCase):
    def test_fixture_metadata(self) -> None:
        for fixture_id in (*ACCEPTED, *REJECTED):
            with self.subTest(fixture_id=fixture_id):
                data, _text, _raw = load(fixture_id)
                self.assertEqual(data["id"], fixture_id)
                self.assertEqual(
                    (data["protocol"], data["surface"], data["type"]), (28, "xdr", "ScVal")
                )
                self.assertEqual(
                    data["kind"], "roundtrip" if fixture_id in ACCEPTED else "decode-failure"
                )
                self.assertIn(
                    "/blob/9c9c145953e80990d6ff1ae3a6a973a0ce6d0694/", data["source_reference"]
                )

    def test_non_contract_error_types_round_trip_with_an_error_code(self) -> None:
        for fixture_id, (error_type, code) in ACCEPTED.items():
            with self.subTest(fixture_id=fixture_id):
                _data, _text, raw = load(fixture_id)
                self.assertEqual(len(raw), 12)
                self.assertEqual(words(raw)[0], scval_xdr.SCV_ERROR)
                decoded = scval_xdr.decode(raw)
                self.assertEqual(decoded, ("error", {"type": error_type, "code": code}))
                self.assertEqual(scval_xdr.encode(decoded), raw)

    def test_accepted_maximum_is_the_last_type_and_code(self) -> None:
        _data, _text, raw = load(PREFIX + "auth-unexpected-size")
        self.assertEqual(words(raw)[1:], [scval_xdr.SCE_AUTH, scval_xdr.SCEC_UNEXPECTED_SIZE])
        self.assertEqual(scval_xdr.SC_ERROR_CODE_MAX, scval_xdr.SCEC_UNEXPECTED_SIZE)

    def test_type_out_of_range_is_one_above_the_maximum_and_a_single_word_change(self) -> None:
        _data, _text, raw = load(PREFIX + "type-out-of-range")
        self.assertEqual(words(raw), [scval_xdr.SCV_ERROR, scval_xdr.SCE_AUTH + 1, 0])
        valid = scval_xdr.encode(("error", {"type": "contract", "code": 0}))
        self.assertEqual(
            [i for i, (a, b) in enumerate(zip(words(valid), words(raw), strict=True)) if a != b],
            [1],
        )
        with self.assertRaisesRegex(scval_xdr.XdrDecodeError, "SCErrorType"):
            scval_xdr.decode(raw)

    def test_code_out_of_range_is_one_above_the_maximum_and_a_single_word_change(self) -> None:
        _data, _text, raw = load(PREFIX + "code-out-of-range")
        self.assertEqual(
            words(raw),
            [scval_xdr.SCV_ERROR, scval_xdr.SCE_WASM_VM, scval_xdr.SC_ERROR_CODE_MAX + 1],
        )
        _d, _t, source = load(PREFIX + "wasm-vm-index-bounds")
        self.assertEqual(
            [i for i, (a, b) in enumerate(zip(words(source), words(raw), strict=True)) if a != b],
            [2],
        )
        with self.assertRaisesRegex(scval_xdr.XdrDecodeError, "SCErrorCode"):
            scval_xdr.decode(raw)

    def test_contract_error_keeps_a_free_uint32_code(self) -> None:
        # The bound applies to the enum arms only: SCE_CONTRACT carries any uint32.
        for code in (10, 0xFFFFFFFF):
            with self.subTest(code=code):
                raw = scval_xdr.encode(("error", {"type": "contract", "code": code}))
                self.assertEqual(
                    scval_xdr.decode(raw), ("error", {"type": "contract", "code": code})
                )

    def test_headers_state_the_malformation_and_the_check(self) -> None:
        for fixture_id in REJECTED:
            with self.subTest(fixture_id=fixture_id):
                _data, text, _raw = load(fixture_id)
                self.assertIn("Malformation rule", text)
                self.assertIn("stellar-xdr", text)
                self.assertIn("2026-12-20 (UTC)", text)

    def test_evidence_records_bind_the_fixture_bytes(self) -> None:
        for fixture_id in (*ACCEPTED, *REJECTED):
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
                    hashlib.sha256((SCVAL / f"{fixture_id}.toml").read_bytes()).hexdigest(),
                )


if __name__ == "__main__":
    unittest.main()

"""Focused offline checks for a muxed fee-bump fee source (issue #536)."""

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

CAMPAIGN = REPO_ROOT / "protocol-28" / "xdr" / "campaign"
TRANSACTION_ENVELOPE = REPO_ROOT / "protocol-28" / "xdr" / "transaction-envelope"
RECORDS = REPO_ROOT / "protocol-28" / "evidence" / "records"
BASELINE_ID = "p28-xdr-transaction-envelope-fee-bump-roundtrip"
FIXTURE_ID = "p28-xdr-fee-bump-muxed-source-muxed"
KEY_TYPE_MUXED_ED25519 = 0x100


def load_fixture() -> tuple[dict, bytes, Path]:
    path = CAMPAIGN / f"{FIXTURE_ID}.toml"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return data, base64.b64decode(data["value_base64"], validate=True), path


def load_baseline() -> tuple[dict, bytes, Path]:
    path = TRANSACTION_ENVELOPE / f"{BASELINE_ID}.toml"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return data, base64.b64decode(data["value_base64"], validate=True), path


class FeeBumpMuxedSourceTests(unittest.TestCase):
    def test_fixture_metadata_is_pinned(self) -> None:
        data, _, path = load_fixture()
        self.assertEqual(data["id"], FIXTURE_ID)
        self.assertEqual(data["protocol"], 28)
        self.assertEqual(data["surface"], "xdr")
        self.assertEqual(data["type"], "TransactionEnvelope")
        self.assertEqual(data["kind"], "roundtrip")
        self.assertIn("/blob/9c9c145953e80990d6ff1ae3a6a973a0ce6d0694/", data["source_reference"])
        header = path.read_text(encoding="utf-8")
        self.assertIn("`stellar-xdr` 28.0.1", header)
        self.assertIn("MuxedAccountMed25519", header)

    def test_fee_source_is_the_muxed_composite_layout(self) -> None:
        _, raw, _ = load_fixture()
        decoded = xdr_codec.decode_transaction_envelope(raw)
        generic = xdr_codec.decode_xdr("TransactionEnvelope", raw)
        self.assertEqual(decoded, generic)
        self.assertEqual(decoded.envelope_type, xdr_codec.ENVELOPE_TYPE_TX_FEE_BUMP)
        fee_source = decoded.fee_bump.tx.fee_source
        self.assertEqual(fee_source.key_type, KEY_TYPE_MUXED_ED25519)
        self.assertIsNone(fee_source.ed25519)
        self.assertIsNotNone(fee_source.muxed)
        self.assertEqual(fee_source.muxed.id, 7)
        self.assertEqual(fee_source.muxed.ed25519, b"\xcc" * 32)
        self.assertEqual(raw[4:8], KEY_TYPE_MUXED_ED25519.to_bytes(4, "big"))
        self.assertEqual(raw[8:16], (7).to_bytes(8, "big"))
        self.assertEqual(raw[16:48], b"\xcc" * 32)

    def test_inner_envelope_and_outer_fields_are_preserved(self) -> None:
        _, raw, _ = load_fixture()
        _, baseline_raw, _ = load_baseline()
        decoded = xdr_codec.decode_transaction_envelope(raw)
        baseline = xdr_codec.decode_transaction_envelope(baseline_raw)
        self.assertEqual(decoded.fee_bump.tx.fee, baseline.fee_bump.tx.fee)
        self.assertEqual(decoded.fee_bump.tx.inner_tx, baseline.fee_bump.tx.inner_tx)
        self.assertEqual(decoded.fee_bump.tx.ext_type, baseline.fee_bump.tx.ext_type)
        self.assertEqual(decoded.fee_bump.signatures, baseline.fee_bump.signatures)
        self.assertEqual(baseline.fee_bump.tx.fee_source.key_type, xdr_codec.KEY_TYPE_ED25519)
        self.assertEqual(len(raw) - len(baseline_raw), 8)

    def test_exact_roundtrip_with_both_codec_interfaces(self) -> None:
        _, raw, _ = load_fixture()
        decoded = xdr_codec.decode_transaction_envelope(raw)
        self.assertEqual(xdr_codec.encode_transaction_envelope(decoded), raw)
        self.assertEqual(xdr_codec.encode_xdr("TransactionEnvelope", decoded), raw)

    def test_structural_record_binds_the_fixture_bytes(self) -> None:
        _, _, path = load_fixture()
        record = json.loads((RECORDS / f"{FIXTURE_ID}.json").read_text(encoding="utf-8"))
        self.assertEqual(record["fixtureId"], FIXTURE_ID)
        self.assertEqual(record["method"], "structural")
        self.assertEqual(record["fixtureSha256"], hashlib.sha256(path.read_bytes()).hexdigest())


# Issue #722: negative fixtures for the two discriminants of a FeeBumpTransaction
# that select a union arm (feeSource and innerTx). Each is the classic fee-bump
# baseline with one 4-byte discriminant replaced, so the only thing wrong with it
# is that discriminant.
BASELINE_FEE_BUMP_ID = "p28-xdr-transaction-envelope-fee-bump-roundtrip"
FEE_SOURCE_OFFSET = 4  # right after the 4-byte envelope discriminant
INNER_TX_OFFSET = 48  # 4 envelope + 4 key type + 32 key + 8 fee
NEGATIVE_CASES = (
    # fixture id, discriminant offset, value written there, text the error must carry
    ("p28-xdr-fee-bump-inner-tx-nested-fee-bump", INNER_TX_OFFSET, 5, "innerTx discriminant: 5"),
    (
        "p28-xdr-fee-bump-inner-tx-unknown-discriminant",
        INNER_TX_OFFSET,
        99,
        "innerTx discriminant: 99",
    ),
    (
        "p28-xdr-fee-bump-fee-source-unknown-discriminant",
        FEE_SOURCE_OFFSET,
        4,
        "CryptoKeyType discriminant: 4 (a MuxedAccount accepts only",
    ),
    (
        "p28-xdr-fee-bump-fee-source-preauth-tx-discriminant",
        FEE_SOURCE_OFFSET,
        1,
        "CryptoKeyType discriminant: 1 (a MuxedAccount accepts only",
    ),
)


def load_negative(fixture_id: str) -> tuple[dict, bytes, Path]:
    path = TRANSACTION_ENVELOPE / f"{fixture_id}.toml"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return data, base64.b64decode(data["value_base64"], validate=True), path


class FeeBumpDiscriminantDecodeFailureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        path = TRANSACTION_ENVELOPE / f"{BASELINE_FEE_BUMP_ID}.toml"
        cls.baseline = base64.b64decode(
            tomllib.loads(path.read_text(encoding="utf-8"))["value_base64"], validate=True
        )

    def test_the_baseline_they_are_derived_from_decodes(self) -> None:
        decoded = xdr_codec.decode_transaction_envelope(self.baseline)
        self.assertEqual(decoded.fee_bump.tx.fee_source.key_type, xdr_codec.KEY_TYPE_ED25519)
        self.assertEqual(
            self.baseline[INNER_TX_OFFSET : INNER_TX_OFFSET + 4],
            xdr_codec.ENVELOPE_TYPE_TX.to_bytes(4, "big"),
        )
        self.assertEqual(self.baseline[FEE_SOURCE_OFFSET : FEE_SOURCE_OFFSET + 4], bytes(4))

    def test_each_fixture_differs_from_the_baseline_in_exactly_one_discriminant(self) -> None:
        for fixture_id, offset, value, _ in NEGATIVE_CASES:
            with self.subTest(fixture=fixture_id):
                _, raw, _ = load_negative(fixture_id)
                self.assertEqual(len(raw), len(self.baseline))
                changed = [i for i in range(len(raw)) if raw[i] != self.baseline[i]]
                self.assertTrue(changed)
                self.assertTrue(offset <= changed[0] and changed[-1] < offset + 4, changed)
                self.assertEqual(raw[offset : offset + 4], value.to_bytes(4, "big"))
                self.assertEqual(raw[:offset], self.baseline[:offset])
                self.assertEqual(raw[offset + 4 :], self.baseline[offset + 4 :])

    def test_fixtures_are_pinned_decode_failures(self) -> None:
        for fixture_id, _, _, _ in NEGATIVE_CASES:
            with self.subTest(fixture=fixture_id):
                data, _, path = load_negative(fixture_id)
                self.assertEqual(data["id"], fixture_id)
                self.assertEqual(data["protocol"], 28)
                self.assertEqual(data["surface"], "xdr")
                self.assertEqual(data["type"], "TransactionEnvelope")
                self.assertEqual(data["kind"], "decode-failure")
                self.assertIn(
                    "/blob/9c9c145953e80990d6ff1ae3a6a973a0ce6d0694/", data["source_reference"]
                )
                header = path.read_text(encoding="utf-8")
                self.assertIn("`stellar-xdr`\n# 28.0.1 crate", header)
                self.assertIn("returned Err(Invalid)", header)

    def test_codec_rejects_each_with_an_error_naming_the_discriminant(self) -> None:
        for fixture_id, _, _, expected in NEGATIVE_CASES:
            with self.subTest(fixture=fixture_id):
                _, raw, _ = load_negative(fixture_id)
                for decode in (
                    xdr_codec.decode_transaction_envelope,
                    lambda value: xdr_codec.decode_xdr("TransactionEnvelope", value),
                ):
                    with self.assertRaises(xdr_codec.XdrCodecError) as caught:
                        decode(raw)
                    self.assertIn(expected, str(caught.exception))
                    # The failure is the discriminant, not a length or padding problem.
                    self.assertNotIn("truncated", str(caught.exception).lower())
                    self.assertNotIn("trailing", str(caught.exception).lower())

    def test_encoder_refuses_the_same_discriminants(self) -> None:
        decoded = xdr_codec.decode_transaction_envelope(self.baseline)
        tx = decoded.fee_bump.tx
        replaced = xdr_codec.FeeBumpTransaction(
            fee_source=xdr_codec.MuxedAccount(key_type=1, ed25519=b"\x01" * 32),
            fee=tx.fee,
            inner_tx=tx.inner_tx,
            ext_type=tx.ext_type,
        )
        envelope = xdr_codec.TransactionEnvelope(
            envelope_type=xdr_codec.ENVELOPE_TYPE_TX_FEE_BUMP,
            fee_bump=xdr_codec.FeeBumpTransactionEnvelope(
                tx=replaced, signatures=decoded.fee_bump.signatures
            ),
        )
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.encode_transaction_envelope(envelope)
        self.assertIn(
            "CryptoKeyType discriminant: 1 (a MuxedAccount accepts only", str(caught.exception)
        )

    def test_a_valid_muxed_source_still_decodes(self) -> None:
        # Regression guard for the reworded error: the muxed arm is untouched.
        _, raw, _ = load_fixture()
        self.assertEqual(
            xdr_codec.encode_transaction_envelope(xdr_codec.decode_transaction_envelope(raw)), raw
        )

    def test_structural_records_bind_the_fixture_bytes(self) -> None:
        for fixture_id, _, _, _ in NEGATIVE_CASES:
            with self.subTest(fixture=fixture_id):
                _, _, path = load_negative(fixture_id)
                record = json.loads((RECORDS / f"{fixture_id}.json").read_text(encoding="utf-8"))
                self.assertEqual(record["fixtureId"], fixture_id)
                self.assertEqual(record["method"], "structural")
                self.assertEqual(
                    record["fixtureSha256"], hashlib.sha256(path.read_bytes()).hexdigest()
                )


if __name__ == "__main__":
    unittest.main()

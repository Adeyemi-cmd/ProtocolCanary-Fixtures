"""Focused offline checks for non-empty ``LedgerFootprint`` keys (issue #721).

The independent codec used to refuse any Soroban transaction whose footprint
held a key. It now decodes and encodes every ``LedgerKey`` arm. The payloads
were produced and round-tripped by the official ``stellar-xdr`` 28.0.1 crate.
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

from tests import xdr_codec as x  # noqa: E402

PACK = REPO_ROOT / "protocol-28"
DIRECTORY = PACK / "xdr" / "transaction-envelope"
RECORDS = PACK / "evidence" / "records"
PREFIX = "p28-xdr-transaction-envelope-"
EMPTY_BASELINE = "soroban-invoke-roundtrip"

ROUNDTRIP = (
    "soroban-footprint-contract-keys",
    "soroban-footprint-classic-keys",
    "soroban-footprint-ttl-config-keys",
)
# slug, derived-from slug, anchor, byte offset from the anchor, new word, old word, error text
NEGATIVE = (
    (
        "soroban-footprint-key-unknown-discriminant",
        "soroban-footprint-contract-keys",
        b"\x99" * 32,
        -4,
        10,
        7,
        "unknown LedgerKey discriminant: 10",
    ),
    (
        "soroban-footprint-claimable-balance-id-type-1",
        "soroban-footprint-classic-keys",
        b"\x55" * 32,
        -4,
        1,
        0,
        "unknown ClaimableBalanceID discriminant: 1",
    ),
    (
        "soroban-footprint-config-setting-id-21",
        "soroban-footprint-ttl-config-keys",
        b"\xaa" * 32,
        36,
        21,
        1,
        "unknown ConfigSettingID discriminant: 21",
    ),
    (
        "soroban-footprint-contract-data-durability-2",
        "soroban-footprint-contract-keys",
        b"counter\x00",
        8,
        2,
        1,
        "unknown ContractDataDurability discriminant: 2",
    ),
    (
        "soroban-footprint-length-prefix-exceeds-remaining",
        "soroban-footprint-contract-keys",
        b"\x99" * 32,
        -8,
        0xFFFFFFFF,
        2,
        "cannot fit in the",
    ),
)


def _load(slug: str) -> tuple[dict, str, bytes, Path]:
    path = DIRECTORY / f"{PREFIX}{slug}.toml"
    text = path.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    return data, text, base64.b64decode(data["value_base64"], validate=True), path


def _footprint(slug: str) -> x.LedgerFootprint:
    envelope = x.decode_xdr("TransactionEnvelope", _load(slug)[2])
    return envelope.v1.tx.ext.soroban_data.resources.footprint


def _offset(raw: bytes, anchor: bytes, delta: int) -> int:
    return raw.index(anchor) + delta


def _patched(raw: bytes, offset: int, value: int, old: int) -> bytes:
    assert int.from_bytes(raw[offset : offset + 4], "big") == old, "fixture layout changed"
    return raw[:offset] + value.to_bytes(4, "big") + raw[offset + 4 :]


def _hash(byte: int) -> bytes:
    return bytes([byte]) * 32


class SorobanFootprintLedgerKeyTests(unittest.TestCase):
    def test_metadata_is_pinned_and_explained(self) -> None:
        for slug in ROUNDTRIP + tuple(n[0] for n in NEGATIVE):
            with self.subTest(slug=slug):
                data, text, _, _ = _load(slug)
                self.assertEqual(data["id"], PREFIX + slug)
                self.assertEqual(data["protocol"], 28)
                self.assertEqual(data["surface"], "xdr")
                self.assertEqual(data["type"], "TransactionEnvelope")
                self.assertEqual(
                    data["kind"], "roundtrip" if slug in ROUNDTRIP else "decode-failure"
                )
                self.assertIn("/Stellar-transaction.x", data["source_reference"])
                self.assertIn("`stellar-xdr 28.0.1`", text)
                self.assertIn("synthetic", text)

    def test_every_roundtrip_fixture_decodes_and_reencodes_byte_for_byte(self) -> None:
        for slug in ROUNDTRIP:
            with self.subTest(slug=slug):
                _, _, raw, _ = _load(slug)
                envelope = x.decode_xdr("TransactionEnvelope", raw)
                self.assertEqual(x.encode_xdr("TransactionEnvelope", envelope), raw)

    def test_contract_keys_footprint(self) -> None:
        footprint = _footprint("soroban-footprint-contract-keys")
        self.assertEqual(
            [k.key_type for k in footprint.read_only],
            [x.LEDGER_ENTRY_TYPE_CONTRACT_CODE, x.LEDGER_ENTRY_TYPE_CONTRACT_DATA],
        )
        self.assertEqual(footprint.read_only[0].hash, _hash(0x99))
        self.assertEqual(footprint.read_only[1].key, ("symbol", "counter"))
        self.assertEqual(footprint.read_only[1].durability, x.CONTRACT_DATA_PERSISTENT)
        self.assertEqual(len(footprint.read_write), 1)
        self.assertEqual(footprint.read_write[0].key, ("u32", 1))
        self.assertEqual(footprint.read_write[0].durability, x.CONTRACT_DATA_TEMPORARY)

    def test_classic_keys_footprint(self) -> None:
        footprint = _footprint("soroban-footprint-classic-keys")
        account, trustline, offer = footprint.read_only
        data, claimable, pool = footprint.read_write
        self.assertEqual(account.account_id.ed25519, _hash(0x11))
        self.assertEqual(trustline.account_id.ed25519, _hash(0x33))
        self.assertEqual(trustline.asset.alpha_num4.issuer.ed25519, _hash(0x44))
        self.assertEqual(offer.offer_id, 77)
        self.assertEqual(data.data_name, b"home")
        self.assertEqual(claimable.balance_id, _hash(0x55))
        self.assertEqual(pool.pool_id, _hash(0x66))
        self.assertEqual(
            [k.key_type for k in footprint.read_only + footprint.read_write],
            [
                x.LEDGER_ENTRY_TYPE_ACCOUNT,
                x.LEDGER_ENTRY_TYPE_TRUSTLINE,
                x.LEDGER_ENTRY_TYPE_OFFER,
                x.LEDGER_ENTRY_TYPE_DATA,
                x.LEDGER_ENTRY_TYPE_CLAIMABLE_BALANCE,
                x.LEDGER_ENTRY_TYPE_LIQUIDITY_POOL,
            ],
        )

    def test_ttl_and_config_setting_keys_footprint(self) -> None:
        footprint = _footprint("soroban-footprint-ttl-config-keys")
        ttl, config = footprint.read_only
        self.assertEqual((ttl.key_type, ttl.hash), (x.LEDGER_ENTRY_TYPE_TTL, _hash(0xAA)))
        self.assertEqual(
            (config.key_type, config.config_setting_id), (x.LEDGER_ENTRY_TYPE_CONFIG_SETTING, 1)
        )
        self.assertEqual(footprint.read_write[0].key, ("symbol", "counter"))

    def test_the_empty_footprint_envelope_is_unchanged(self) -> None:
        _, _, raw, _ = _load(EMPTY_BASELINE)
        envelope = x.decode_xdr("TransactionEnvelope", raw)
        footprint = envelope.v1.tx.ext.soroban_data.resources.footprint
        self.assertEqual((footprint.read_only, footprint.read_write), ([], []))
        self.assertEqual(x.encode_xdr("TransactionEnvelope", envelope), raw)

    def test_negative_fixtures_differ_from_their_base_in_exactly_one_word(self) -> None:
        for slug, base, anchor, delta, value, old, _ in NEGATIVE:
            with self.subTest(slug=slug):
                _, _, base_raw, _ = _load(base)
                _, _, raw, _ = _load(slug)
                self.assertEqual(
                    raw, _patched(base_raw, _offset(base_raw, anchor, delta), value, old)
                )

    def test_negative_fixtures_are_rejected_for_the_stated_reason(self) -> None:
        for slug, _, _, _, _, _, expected in NEGATIVE:
            with self.subTest(slug=slug):
                _, _, raw, _ = _load(slug)
                with self.assertRaises(x.XdrCodecError) as caught:
                    x.decode_xdr("TransactionEnvelope", raw)
                self.assertIn(expected, str(caught.exception))

    def test_every_truncation_of_a_footprint_envelope_is_rejected(self) -> None:
        _, _, raw, _ = _load("soroban-footprint-classic-keys")
        for cut in range(len(raw)):
            with self.subTest(cut=cut), self.assertRaises(x.XdrCodecError):
                x.decode_xdr("TransactionEnvelope", raw[:cut])

    def test_trailing_bytes_after_the_envelope_are_rejected(self) -> None:
        for slug in ROUNDTRIP:
            with self.subTest(slug=slug), self.assertRaises(x.XdrCodecError):
                x.decode_xdr("TransactionEnvelope", _load(slug)[2] + bytes(4))

    def test_the_encoder_refuses_a_key_with_a_missing_or_malformed_field(self) -> None:
        writer = x.XdrWriter()
        cases = (
            x.LedgerKey(key_type=x.LEDGER_ENTRY_TYPE_ACCOUNT),
            x.LedgerKey(key_type=x.LEDGER_ENTRY_TYPE_TTL, hash=b"short"),
            x.LedgerKey(key_type=x.LEDGER_ENTRY_TYPE_CONFIG_SETTING, config_setting_id=21),
            x.LedgerKey(
                key_type=x.LEDGER_ENTRY_TYPE_DATA,
                account_id=x.PublicKey(0, _hash(1)),
                data_name=b"x" * 65,
            ),
            x.LedgerKey(key_type=10),
        )
        for key in cases:
            with self.subTest(key=key):
                with self.assertRaises(x.XdrCodecError):
                    x._encode_ledger_key(writer, key)

    def test_the_largest_data_name_and_the_last_config_setting_round_trip(self) -> None:
        for key in (
            x.LedgerKey(
                key_type=x.LEDGER_ENTRY_TYPE_DATA,
                account_id=x.PublicKey(0, _hash(1)),
                data_name=b"n" * 64,
            ),
            x.LedgerKey(key_type=x.LEDGER_ENTRY_TYPE_CONFIG_SETTING, config_setting_id=20),
            x.LedgerKey(key_type=x.LEDGER_ENTRY_TYPE_CONFIG_SETTING, config_setting_id=0),
        ):
            with self.subTest(key=key):
                writer = x.XdrWriter()
                x._encode_ledger_key(writer, key)
                self.assertEqual(x._decode_ledger_key(x.XdrReader(writer.to_bytes())), key)

    def test_structural_records_bind_the_fixture_bytes(self) -> None:
        for slug in ROUNDTRIP + tuple(n[0] for n in NEGATIVE):
            with self.subTest(slug=slug):
                _, _, _, path = _load(slug)
                record = json.loads((RECORDS / f"{PREFIX}{slug}.json").read_text(encoding="utf-8"))
                self.assertEqual(record["fixtureId"], PREFIX + slug)
                self.assertEqual(record["method"], "structural")
                self.assertEqual(
                    record["fixtureSha256"], hashlib.sha256(path.read_bytes()).hexdigest()
                )


if __name__ == "__main__":
    unittest.main()

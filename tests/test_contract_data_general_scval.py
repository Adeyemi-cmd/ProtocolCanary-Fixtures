"""Focused offline checks for general ScVal keys and values in ContractDataEntry (issue #724).

``ContractDataEntry`` keys and values used to decode only ``SCV_U32`` and
``SCV_SYMBOL``. They now go through ``tests/scval_xdr.py``, so every ScVal arm
that module implements can appear in a ``CONTRACT_DATA`` ledger entry. The
payloads were produced and round-tripped by the official ``stellar-xdr`` 28.0.1
crate; the symbol and u32 fixtures that existed before must be unchanged.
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

from tests import scval_xdr, xdr_codec  # noqa: E402

PACK = REPO_ROOT / "protocol-28"
DIRECTORY = PACK / "xdr" / "ledger-entry"
RECORDS = PACK / "evidence" / "records"
PREFIX = "p28-xdr-ledger-entry-contract-data-"

ROUNDTRIP = (
    "address-key-i128-value",
    "vec-key-map-value",
    "bytes-key-bool-value",
    "string-key-u64-value",
    "i64-key-void-value",
)
# slug, derived-from slug, byte offset, new word, old word, text the error must carry
NEGATIVE = (
    (
        "key-unknown-discriminant",
        "address-key-i128-value",
        48,
        99,
        18,
        "unsupported ScVal discriminant 99",
    ),
    (
        "value-unknown-discriminant",
        "bytes-key-bool-value",
        68,
        23,
        0,
        "unsupported ScVal discriminant 23",
    ),
    ("key-symbol-length-33", "vec-key-map-value", 72, 33, 1, "exceeds the limit of 32"),
)


def _load(slug: str) -> tuple[dict, str, bytes, Path]:
    path = DIRECTORY / f"{PREFIX}{slug}.toml"
    text = path.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    return data, text, base64.b64decode(data["value_base64"], validate=True), path


def _patched(raw: bytes, offset: int, value: int, old: int) -> bytes:
    assert int.from_bytes(raw[offset : offset + 4], "big") == old, "fixture layout changed"
    return raw[:offset] + value.to_bytes(4, "big") + raw[offset + 4 :]


class ContractDataGeneralScValTests(unittest.TestCase):
    def test_metadata_is_pinned_and_explained(self) -> None:
        for slug in ROUNDTRIP + tuple(n[0] for n in NEGATIVE):
            with self.subTest(slug=slug):
                data, text, _, _ = _load(slug)
                self.assertEqual(data["id"], PREFIX + slug)
                self.assertEqual(data["protocol"], 28)
                self.assertEqual(data["surface"], "xdr")
                self.assertEqual(data["type"], "LedgerEntry")
                self.assertEqual(
                    data["kind"], "roundtrip" if slug in ROUNDTRIP else "decode-failure"
                )
                self.assertIn("/Stellar-ledger-entries.x", data["source_reference"])
                self.assertIn("`stellar-xdr 28.0.1`", text)
                self.assertIn("synthetic", text)

    def test_every_roundtrip_fixture_decodes_and_reencodes_byte_for_byte(self) -> None:
        for slug in ROUNDTRIP:
            with self.subTest(slug=slug):
                _, _, raw, _ = _load(slug)
                entry = xdr_codec.decode_ledger_entry(raw)
                self.assertEqual(entry, xdr_codec.decode_xdr("LedgerEntry", raw))
                self.assertEqual(xdr_codec.encode_ledger_entry(entry), raw)
                self.assertEqual(xdr_codec.encode_xdr("LedgerEntry", entry), raw)

    def test_decoded_keys_and_values(self) -> None:
        def contract_data(slug: str) -> xdr_codec.ContractDataEntry:
            return xdr_codec.decode_ledger_entry(_load(slug)[2]).contract_data

        entry = contract_data("address-key-i128-value")
        self.assertEqual(entry.key[0], "address")
        self.assertEqual(entry.val, ("i128", -100))
        self.assertEqual(entry.durability, xdr_codec.CONTRACT_DATA_PERSISTENT)

        entry = contract_data("vec-key-map-value")
        self.assertEqual(entry.key, ("vec", [("u32", 1), ("symbol", "k")]))
        self.assertEqual(
            entry.val,
            ("map", [(("symbol", "a"), ("bool", True)), (("symbol", "b"), ("void", None))]),
        )

        entry = contract_data("bytes-key-bool-value")
        self.assertEqual(entry.key, ("bytes", bytes([0xDE, 0xAD, 0xBE, 0xEF, 0x01])))
        self.assertEqual(entry.val, ("bool", True))

        entry = contract_data("string-key-u64-value")
        self.assertEqual(entry.key, ("string", "ledger key"))
        self.assertEqual(entry.val, ("u64", 2**64 - 1))
        self.assertEqual(entry.durability, xdr_codec.CONTRACT_DATA_TEMPORARY)

        entry = contract_data("i64-key-void-value")
        self.assertEqual(entry.key, ("i64", -9_000_000_000))
        self.assertEqual(entry.val, ("void", None))

    def test_the_embedded_scval_bytes_equal_the_standalone_scval_codec(self) -> None:
        # The key and value are exactly what tests/scval_xdr.py encodes on its own.
        for slug in ROUNDTRIP:
            with self.subTest(slug=slug):
                _, _, raw, _ = _load(slug)
                entry = xdr_codec.decode_ledger_entry(raw).contract_data
                key_bytes = scval_xdr.encode(entry.key)
                val_bytes = scval_xdr.encode(entry.val)
                self.assertEqual(raw[48 : 48 + len(key_bytes)], key_bytes)
                self.assertEqual(raw[48 + len(key_bytes) + 4 :][: len(val_bytes)], val_bytes)
                self.assertEqual(len(raw), 48 + len(key_bytes) + 4 + len(val_bytes) + 4)

    def test_the_old_u32_and_symbol_entries_are_unchanged(self) -> None:
        for slug in ("contract-data", "contract-data-key-truncated"):
            path = DIRECTORY / f"p28-xdr-ledger-entry-{slug}.toml"
            raw = base64.b64decode(tomllib.loads(path.read_text(encoding="utf-8"))["value_base64"])
            if slug.endswith("truncated"):
                with self.assertRaises(xdr_codec.XdrCodecError):
                    xdr_codec.decode_ledger_entry(raw)
                continue
            entry = xdr_codec.decode_ledger_entry(raw).contract_data
            self.assertEqual((entry.key, entry.val), (("symbol", "counter"), ("u32", 42)))
            self.assertEqual(
                xdr_codec.encode_ledger_entry(xdr_codec.decode_ledger_entry(raw)), raw
            )

    def test_negative_fixtures_differ_from_their_base_in_exactly_one_word(self) -> None:
        for slug, base, offset, value, old, _ in NEGATIVE:
            with self.subTest(slug=slug):
                _, _, base_raw, _ = _load(base)
                _, _, raw, _ = _load(slug)
                self.assertEqual(raw, _patched(base_raw, offset, value, old))

    def test_negative_fixtures_are_rejected_by_both_decoders_for_the_stated_reason(self) -> None:
        for slug, _, _, _, _, expected in NEGATIVE:
            with self.subTest(slug=slug):
                _, _, raw, _ = _load(slug)
                for decode in (
                    xdr_codec.decode_ledger_entry,
                    lambda value: xdr_codec.decode_xdr("LedgerEntry", value),
                ):
                    with self.assertRaises(xdr_codec.XdrCodecError) as caught:
                        decode(raw)
                    self.assertIn(expected, str(caught.exception))

    def test_a_value_cut_short_inside_a_nested_scval_is_rejected_at_every_length(self) -> None:
        _, _, raw, _ = _load("vec-key-map-value")
        for cut in range(len(raw)):
            with self.subTest(cut=cut), self.assertRaises(xdr_codec.XdrCodecError):
                xdr_codec.decode_ledger_entry(raw[:cut])

    def test_trailing_bytes_after_the_entry_are_rejected(self) -> None:
        for slug in ROUNDTRIP:
            with self.subTest(slug=slug):
                _, _, raw, _ = _load(slug)
                with self.assertRaises(xdr_codec.XdrCodecError):
                    xdr_codec.decode_ledger_entry(raw + bytes(4))

    def test_the_encoder_rejects_what_scval_xdr_rejects(self) -> None:
        _, _, raw, _ = _load("address-key-i128-value")
        entry = xdr_codec.decode_ledger_entry(raw)
        for bad in (("u32", 2**32), ("symbol", "x" * 33), ("nonsense", 1)):
            with self.subTest(bad=bad):
                broken = xdr_codec.LedgerEntry(
                    last_modified_ledger_seq=1,
                    entry_type=xdr_codec.LEDGER_ENTRY_TYPE_CONTRACT_DATA,
                    contract_data=xdr_codec.ContractDataEntry(
                        contract=entry.contract_data.contract,
                        key=bad,
                        durability=xdr_codec.CONTRACT_DATA_PERSISTENT,
                        val=("void", None),
                    ),
                )
                with self.assertRaises(xdr_codec.XdrCodecError):
                    xdr_codec.encode_ledger_entry(broken)

    def test_decode_prefix_leaves_following_bytes_and_reports_the_end(self) -> None:
        encoded = scval_xdr.encode(("symbol", "abc"))
        value, end = scval_xdr.decode_prefix(b"\xff\xff\xff\xff" + encoded + b"tail", 4)
        self.assertEqual((value, end), (("symbol", "abc"), 4 + len(encoded)))
        with self.assertRaises(scval_xdr.XdrDecodeError):
            scval_xdr.decode_prefix(encoded, len(encoded) + 1)
        with self.assertRaises(scval_xdr.XdrDecodeError):
            scval_xdr.decode_prefix(encoded, -1)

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

"""Focused offline checks for the non-zero ``ext`` arms of ledger entries (issue #723).

``AccountEntry``, ``TrustLineEntry`` and ``LedgerEntry`` each end in an ``ext``
union. The codec used to reject every arm but the empty one, so a real entry
with liabilities, sponsorship or a sequence-number time could not be decoded.
These fixtures cover the arms the Protocol 28 XDR defines:

* ``AccountEntry.ext`` V1 (liabilities), then V2 (sponsorship counters and a
  vector of optional sponsor ids), then V3 (``seqLedger`` and ``seqTime``);
* ``TrustLineEntry.ext`` V1 (liabilities), then V2 (``liquidityPoolUseCount``);
* ``LedgerEntry.ext`` V1 (an optional ``sponsoringID``).

The payloads were produced and round-tripped by the official ``stellar-xdr``
28.0.1 crate; nothing here claims behaviour beyond the structure it checks.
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
DIRECTORY = PACK / "xdr" / "ledger-entry"
RECORDS = PACK / "evidence" / "records"
PREFIX = "p28-xdr-ledger-entry-"

ROUNDTRIP = (
    "account-ext-v1",
    "account-ext-v2",
    "account-ext-v3",
    "trustline-ext-v1",
    "trustline-ext-v2",
    "ext-v1-sponsored",
    "ext-v1-unsponsored",
)
# slug, derived-from slug, offset from the END of the payload, value written,
# old value, text the codec error must carry
NEGATIVE = (
    (
        "account-ext-unknown-discriminant",
        "account-ext-v3",
        60,
        2,
        1,
        "AccountEntry.ext discriminant: 2",
    ),
    (
        "account-ext-v2-unknown-inner-discriminant",
        "account-ext-v3",
        24,
        2,
        3,
        "AccountEntryExtensionV2.ext discriminant: 2",
    ),
    (
        "trustline-ext-v1-unknown-inner-discriminant",
        "trustline-ext-v2",
        16,
        3,
        2,
        "TrustLineEntry.ext.v1.ext discriminant: 3",
    ),
    ("ext-unknown-discriminant", "account-ext-v1", 4, 2, 0, "LedgerEntry.ext discriminant: 2"),
)

LIABILITIES = xdr_codec.Liabilities(buying=1_000_000, selling=2_000_000)


def _load(slug: str) -> tuple[dict, str, bytes, Path]:
    path = DIRECTORY / f"{PREFIX}{slug}.toml"
    text = path.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    return data, text, base64.b64decode(data["value_base64"], validate=True), path


def _key(byte: int) -> xdr_codec.PublicKey:
    return xdr_codec.PublicKey(
        key_type=xdr_codec.PUBLIC_KEY_TYPE_ED25519, ed25519=bytes([byte]) * 32
    )


def _patched(raw: bytes, offset_from_end: int, value: int, old: int) -> bytes:
    start = len(raw) - offset_from_end
    assert int.from_bytes(raw[start : start + 4], "big") == old, "fixture layout changed"
    return raw[:start] + value.to_bytes(4, "big") + raw[start + 4 :]


class LedgerEntryExtArmTests(unittest.TestCase):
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
                self.assertIn(
                    "/blob/9c9c145953e80990d6ff1ae3a6a973a0ce6d0694/Stellar-ledger-entries.x",
                    data["source_reference"],
                )
                self.assertIn("`stellar-xdr 28.0.1`", text)
                self.assertIn("synthetic", text)

    def test_every_roundtrip_fixture_decodes_and_reencodes_byte_for_byte(self) -> None:
        for slug in ROUNDTRIP:
            with self.subTest(slug=slug):
                _, _, raw, _ = _load(slug)
                entry = xdr_codec.decode_xdr("LedgerEntry", raw)
                self.assertEqual(entry, xdr_codec.decode_ledger_entry(raw))
                self.assertEqual(xdr_codec.encode_xdr("LedgerEntry", entry), raw)
                self.assertEqual(xdr_codec.encode_ledger_entry(entry), raw)

    def test_account_ext_v1_carries_liabilities(self) -> None:
        _, _, raw, _ = _load("account-ext-v1")
        account = xdr_codec.decode_ledger_entry(raw).account
        self.assertEqual(
            account.ext_v1, xdr_codec.AccountEntryExtensionV1(liabilities=LIABILITIES, v2=None)
        )
        # The fields before the ext are the ones the V0 account fixture has.
        self.assertEqual(account.home_domain, "example.test")
        self.assertEqual(account.balance, 100_000_000)

    def test_account_ext_v2_carries_sponsorship_with_a_present_and_an_absent_id(self) -> None:
        _, _, raw, _ = _load("account-ext-v2")
        account = xdr_codec.decode_ledger_entry(raw).account
        self.assertEqual(len(account.signers), 2)
        v2 = account.ext_v1.v2
        self.assertEqual(account.ext_v1.liabilities, LIABILITIES)
        self.assertEqual((v2.num_sponsored, v2.num_sponsoring), (1, 2))
        self.assertEqual(v2.signer_sponsoring_ids, (_key(0x66), None))
        self.assertIsNone(v2.v3)

    def test_account_ext_v3_carries_the_sequence_time(self) -> None:
        _, _, raw, _ = _load("account-ext-v3")
        v3 = xdr_codec.decode_ledger_entry(raw).account.ext_v1.v2.v3
        self.assertEqual(
            v3, xdr_codec.AccountEntryExtensionV3(seq_ledger=1_234_000, seq_time=1_790_000_000)
        )
        self.assertEqual(
            xdr_codec.decode_ledger_entry(raw).account.ext_v1.v2.signer_sponsoring_ids, ()
        )

    def test_trustline_ext_arms(self) -> None:
        _, _, raw, _ = _load("trustline-ext-v1")
        v1 = xdr_codec.decode_ledger_entry(raw).trustline.ext_v1
        self.assertEqual(v1, xdr_codec.TrustLineEntryV1(liabilities=LIABILITIES, v2=None))
        _, _, raw, _ = _load("trustline-ext-v2")
        v1 = xdr_codec.decode_ledger_entry(raw).trustline.ext_v1
        self.assertEqual(v1.liabilities, LIABILITIES)
        self.assertEqual(v1.v2, xdr_codec.TrustLineEntryExtensionV2(liquidity_pool_use_count=3))

    def test_ledger_entry_ext_sponsored_and_unsponsored_differ_by_exactly_the_id(self) -> None:
        _, _, sponsored, _ = _load("ext-v1-sponsored")
        _, _, unsponsored, _ = _load("ext-v1-unsponsored")
        self.assertEqual(
            xdr_codec.decode_ledger_entry(sponsored).ext_v1,
            xdr_codec.LedgerEntryExtensionV1(sponsoring_id=_key(0x77)),
        )
        self.assertEqual(
            xdr_codec.decode_ledger_entry(unsponsored).ext_v1,
            xdr_codec.LedgerEntryExtensionV1(sponsoring_id=None),
        )
        # An absent id writes only its flag: 32 key bytes and a 4-byte key type fewer.
        self.assertEqual(len(sponsored) - len(unsponsored), 36)

    def test_existing_v0_entries_are_unchanged(self) -> None:
        for name in ("account", "trustline", "ttl", "contract-data", "contract-code"):
            with self.subTest(name=name):
                data = tomllib.loads(
                    (DIRECTORY / f"{PREFIX}{name}.toml").read_text(encoding="utf-8")
                )
                raw = base64.b64decode(data["value_base64"], validate=True)
                entry = xdr_codec.decode_ledger_entry(raw)
                self.assertIsNone(entry.ext_v1)
                self.assertIsNone(entry.account.ext_v1 if entry.account else None)
                self.assertIsNone(entry.trustline.ext_v1 if entry.trustline else None)
                self.assertEqual(xdr_codec.encode_ledger_entry(entry), raw)

    def test_negative_fixtures_differ_from_their_base_in_exactly_one_discriminant(self) -> None:
        for slug, base, offset, value, old, _ in NEGATIVE:
            with self.subTest(slug=slug):
                _, _, base_raw, _ = _load(base)
                _, _, raw, _ = _load(slug)
                self.assertEqual(raw, _patched(base_raw, offset, value, old))

    def test_negative_fixtures_are_rejected_for_the_discriminant_not_for_length(self) -> None:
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

    # --- boundary and hostile cases beyond the fixtures. The official crate
    # --- rejects each of these as well (checked on 2026-12-19, see the PR).

    def test_every_truncation_of_the_deepest_chain_is_rejected(self) -> None:
        _, _, raw, _ = _load("account-ext-v3")
        for cut in range(len(raw)):
            with self.subTest(cut=cut), self.assertRaises(xdr_codec.XdrCodecError):
                xdr_codec.decode_ledger_entry(raw[:cut])

    def test_trailing_bytes_after_the_ext_are_rejected(self) -> None:
        for slug in ROUNDTRIP:
            with self.subTest(slug=slug):
                _, _, raw, _ = _load(slug)
                with self.assertRaises(xdr_codec.XdrCodecError):
                    xdr_codec.decode_ledger_entry(raw + bytes(4))

    def test_a_nonzero_extension_point_in_v3_is_rejected(self) -> None:
        _, _, raw, _ = _load("account-ext-v3")
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_ledger_entry(_patched(raw, 20, 1, 0))
        self.assertIn("ExtensionPoint", str(caught.exception))

    def test_a_presence_flag_other_than_zero_or_one_is_rejected(self) -> None:
        _, _, raw, _ = _load("account-ext-v2")
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_ledger_entry(_patched(raw, 52, 2, 1))
        self.assertIn("presence flag", str(caught.exception))

    def test_more_than_twenty_sponsor_ids_are_rejected_before_they_are_read(self) -> None:
        _, _, raw, _ = _load("account-ext-v3")
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_ledger_entry(_patched(raw, 28, 21, 0))
        self.assertIn("exceeds maximum 20", str(caught.exception))

    def test_the_encoder_refuses_what_the_decoder_refuses(self) -> None:
        _, _, raw, _ = _load("account-ext-v2")
        entry = xdr_codec.decode_ledger_entry(raw)
        too_many = xdr_codec.AccountEntryExtensionV2(
            num_sponsored=0, num_sponsoring=0, signer_sponsoring_ids=(None,) * 21
        )
        account = entry.account.__class__(
            **{
                **entry.account.__dict__,
                "ext_v1": xdr_codec.AccountEntryExtensionV1(LIABILITIES, too_many),
            }
        )
        broken = xdr_codec.LedgerEntry(
            last_modified_ledger_seq=1,
            entry_type=xdr_codec.LEDGER_ENTRY_TYPE_ACCOUNT,
            account=account,
        )
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.encode_ledger_entry(broken)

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

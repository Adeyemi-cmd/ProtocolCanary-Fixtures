"""Unit tests for independent pure-Python XDR codec (issue #348)."""

from __future__ import annotations

import base64
import json
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests import xdr_codec


class XdrCodecUnitTests(unittest.TestCase):
    def test_stellar_value_basic_roundtrip(self) -> None:
        raw_b64 = "EREREREREREREREREREREREREREREREREREREREREREAAAAAaOd4AAAAAAAAAAAA"
        raw = base64.b64decode(raw_b64)
        val = xdr_codec.decode_stellar_value(raw)
        self.assertEqual(val.ext.ext_type, xdr_codec.STELLAR_VALUE_BASIC)
        re_encoded = xdr_codec.encode_stellar_value(val)
        self.assertEqual(raw, re_encoded)

    def test_stellar_value_signed_roundtrip(self) -> None:
        raw_b64 = "EREREREREREREREREREREREREREREREREREREREREREAAAAAaOd4AAAAAAAAAAABAAAAACIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiAAAAQDMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM="
        raw = base64.b64decode(raw_b64)
        val = xdr_codec.decode_stellar_value(raw)
        self.assertEqual(val.ext.ext_type, xdr_codec.STELLAR_VALUE_SIGNED)
        re_encoded = xdr_codec.encode_stellar_value(val)
        self.assertEqual(raw, re_encoded)

    def test_stellar_value_empty_tx_set_roundtrip(self) -> None:
        raw_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAaIwDgAAAAAAAAAACEREREREREREREREREREREREREREREREREREREREREREiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIgAAABwAAAAAMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMAAABARERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERA=="
        raw = base64.b64decode(raw_b64)
        val = xdr_codec.decode_stellar_value(raw)
        self.assertEqual(val.ext.ext_type, xdr_codec.STELLAR_VALUE_EMPTY_TX_SET)
        re_encoded = xdr_codec.encode_stellar_value(val)
        self.assertEqual(raw, re_encoded)

    def test_contract_executable_wasm_roundtrip(self) -> None:
        raw_b64 = "AAAAAKurq6urq6urq6urq6urq6urq6urq6urq6urq6urq6ur"
        raw = base64.b64decode(raw_b64)
        val = xdr_codec.decode_contract_executable(raw)
        self.assertEqual(val.executable_type, xdr_codec.CONTRACT_EXECUTABLE_WASM)
        re_encoded = xdr_codec.encode_contract_executable(val)
        self.assertEqual(raw, re_encoded)

    def test_contract_executable_stellar_asset_roundtrip(self) -> None:
        raw_b64 = "AAAAAQ=="
        raw = base64.b64decode(raw_b64)
        val = xdr_codec.decode_contract_executable(raw)
        self.assertEqual(val.executable_type, xdr_codec.CONTRACT_EXECUTABLE_STELLAR_ASSET)
        re_encoded = xdr_codec.encode_contract_executable(val)
        self.assertEqual(raw, re_encoded)

    def test_contract_executable_external_ref_roundtrip(self) -> None:
        raw_b64 = "AAAAAgAAAAFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVQAAAAhmbGVldC12MQ=="
        raw = base64.b64decode(raw_b64)
        val = xdr_codec.decode_contract_executable(raw)
        self.assertEqual(val.executable_type, xdr_codec.CONTRACT_EXECUTABLE_EXTERNAL_REF)
        self.assertEqual(val.external_ref.tag, "fleet-v1")
        re_encoded = xdr_codec.encode_contract_executable(val)
        self.assertEqual(raw, re_encoded)

    def test_truncation_at_every_byte_offset(self) -> None:
        # Test on both StellarValue and ContractExecutable
        fixtures = [
            (
                "StellarValue",
                base64.b64decode(
                    "EREREREREREREREREREREREREREREREREREREREREREAAAAAaOd4AAAAAAAAAAAA"
                ),
            ),
            (
                "ContractExecutable",
                base64.b64decode(
                    "AAAAAgAAAAFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVQAAAAhmbGVldC12MQ=="
                ),
            ),
        ]
        for type_name, full_bytes in fixtures:
            for length in range(len(full_bytes)):
                truncated = full_bytes[:length]
                with self.assertRaises(
                    xdr_codec.XdrCodecError, msg=f"{type_name} cut at offset {length}"
                ):
                    xdr_codec.decode_xdr(type_name, truncated)

    def test_trailing_bytes_rejected(self) -> None:
        raw = base64.b64decode("AAAAAQ==")  # ContractExecutable StellarAsset (4 bytes)
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.decode_contract_executable(raw + b"\x00")

    def test_unknown_discriminants_rejected(self) -> None:
        # ContractExecutable discriminant 99
        bad_exec = (99).to_bytes(4, "big")
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.decode_contract_executable(bad_exec)

        # StellarValue ext discriminant 99
        # 32 bytes txSetHash + 8 bytes closeTime + 4 bytes upgrades(0) + 4 bytes ext(99)
        bad_sv = (
            (b"\x11" * 32)
            + (100).to_bytes(8, "big")
            + (0).to_bytes(4, "big")
            + (99).to_bytes(4, "big")
        )
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.decode_stellar_value(bad_sv)

    def test_truncated_base64_strings_raise_decoding_errors(self) -> None:
        # Every proper prefix of a valid payload is either invalid base64 or a
        # shortened byte string that the XDR decoder must reject (issue #585).
        fixtures = {
            "StellarValue": base64.b64encode(
                base64.b64decode(
                    "EREREREREREREREREREREREREREREREREREREREREREAAAAAaOd4AAAAAAAAAAAA"
                )
            ).decode("ascii"),
            "ContractExecutable": base64.b64encode(
                base64.b64decode(
                    "AAAAAgAAAAFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVQAAAAhmbGVldC12MQ=="
                )
            ).decode("ascii"),
        }
        for type_name, encoded in fixtures.items():
            for length in range(len(encoded)):
                with self.subTest(type_name=type_name, base64_length=length):
                    with self.assertRaises(ValueError):
                        # validate=True turns non-alphabet characters and a
                        # misplaced/absent '=' into binascii.Error (a ValueError).
                        raw = base64.b64decode(encoded[:length], validate=True)
                        xdr_codec.decode_xdr(type_name, raw)

    def test_truncated_base64_payload_is_a_descriptive_xdr_error(self) -> None:
        # A prefix aligned to 4 base64 characters is valid base64 but decodes
        # to a truncated XDR payload, so the decode error names the truncation.
        encoded = "EREREREREREREREREREREREREREREREREREREREREREAAAAAaOd4AAAAAAAAAAAA"
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            raw = base64.b64decode(encoded[:44], validate=True)
            xdr_codec.decode_xdr("StellarValue", raw)
        self.assertIn("truncated input", str(caught.exception))

    def test_invalid_base64_padding_rejected(self) -> None:
        # Missing padding, and padding that is not at the end of the string,
        # is a base64 decoding error before any XDR decoding happens.
        for bad in ("AAAAAQ", "AAAAAQ===", "ERER=ERER", "AAAA=AQ=="):
            with self.subTest(payload=bad):
                with self.assertRaises(ValueError):
                    base64.b64decode(bad, validate=True)

    def test_invalid_union_discriminants_raise_value_error(self) -> None:
        # Each case carries a valid prologue followed by a discriminant that
        # the XDR definition does not allow (issue #585).
        def u32(value: int) -> bytes:
            return value.to_bytes(4, "big")

        cases = {
            "ContractExecutableType": (
                "ContractExecutable",
                u32(3),
                "ContractExecutableType",
            ),
            "StellarValueType": (
                "StellarValue",
                (b"\x11" * 32) + (100).to_bytes(8, "big") + u32(0) + u32(99),
                "StellarValueType",
            ),
            "SCAddressType": (
                "ContractExecutable",
                u32(2) + u32(99),
                "SCAddressType",
            ),
            "ClaimableBalanceIDType": (
                "ContractExecutable",
                u32(2) + u32(3) + u32(1),
                "ClaimableBalanceIDType",
            ),
            "EnvelopeType": (
                "TransactionEnvelope",
                u32(99),
                "EnvelopeType",
            ),
            "CryptoKeyType": (
                "TransactionEnvelope",
                u32(xdr_codec.ENVELOPE_TYPE_TX) + u32(99),
                "CryptoKeyType",
            ),
            "PublicKeyType": (
                "StellarValue",
                (b"\x11" * 32)
                + (100).to_bytes(8, "big")
                + u32(0)
                + u32(xdr_codec.STELLAR_VALUE_SIGNED)
                + u32(99),
                "PublicKeyType",
            ),
            "PreconditionType": (
                "TransactionEnvelope",
                u32(xdr_codec.ENVELOPE_TYPE_TX)
                + u32(xdr_codec.KEY_TYPE_ED25519)
                + (b"\x11" * 32)
                + u32(100)
                + (1).to_bytes(8, "big")
                + u32(99),
                "PreconditionType",
            ),
            "MemoType": (
                "TransactionEnvelope",
                u32(xdr_codec.ENVELOPE_TYPE_TX_V0)
                + (b"\x11" * 32)
                + u32(100)
                + (1).to_bytes(8, "big")
                + u32(0)
                + u32(99),
                "MemoType",
            ),
            "AssetType": (
                "TransactionEnvelope",
                u32(xdr_codec.ENVELOPE_TYPE_TX_V0)
                + (b"\x11" * 32)
                + u32(100)
                + (1).to_bytes(8, "big")
                + u32(0)
                + u32(xdr_codec.MEMO_NONE)
                + u32(1)
                + u32(0)
                + u32(xdr_codec.OPERATION_TYPE_PAYMENT)
                + u32(xdr_codec.KEY_TYPE_ED25519)
                + (b"\x11" * 32)
                + u32(99),
                "AssetType",
            ),
        }
        for label, (type_name, payload, union_name) in cases.items():
            with self.subTest(union=label):
                with self.assertRaises(xdr_codec.XdrCodecError) as caught:
                    xdr_codec.decode_xdr(type_name, payload)
                message = str(caught.exception)
                self.assertIn("discriminant", message)
                self.assertIn(union_name, message)
                # XdrCodecError is the codec's ValueError subclass.
                self.assertIsInstance(caught.exception, ValueError)

    def test_non_zero_padding_rejected(self) -> None:
        # String length 3, followed by 3 chars, plus 1 padding byte which must be 0
        # ContractExecutable ExternalRef
        # Disc 2, SCAddress contract (1) + 32 bytes, string len 3 + "tag" + pad 0x01
        data = (
            (2).to_bytes(4, "big")
            + (1).to_bytes(4, "big")
            + (b"\x55" * 32)
            + (3).to_bytes(4, "big")
            + b"tag\x01"  # non-zero padding byte
        )
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.decode_contract_executable(data)

    def test_non_zero_padding_rejected_for_named_variable_length_fields(self) -> None:
        # Memo::TEXT, AccountEntry.homeDomain, DataEntry.dataName and
        # ContractCodeEntry.code are all variable-length fields. Each case below
        # encodes a 3-byte payload (so one zero padding byte follows) and then
        # corrupts that padding byte.
        def u32(value: int) -> bytes:
            return value.to_bytes(4, "big")

        pubkey = xdr_codec.PublicKey(
            key_type=xdr_codec.PUBLIC_KEY_TYPE_ED25519, ed25519=b"\x11" * 32
        )
        envelope = xdr_codec.TransactionEnvelope(
            envelope_type=xdr_codec.ENVELOPE_TYPE_TX,
            v1=xdr_codec.TransactionV1Envelope(
                tx=xdr_codec.Transaction(
                    source_account=xdr_codec.MuxedAccount(
                        key_type=xdr_codec.KEY_TYPE_ED25519,
                        ed25519=b"\x11" * 32,
                    ),
                    fee=100,
                    seq_num=1,
                    cond=xdr_codec.Preconditions(precond_type=xdr_codec.PRECOND_NONE),
                    memo=xdr_codec.Memo(memo_type=xdr_codec.MEMO_TEXT, text="abc"),
                    operations=[],
                    ext=xdr_codec.TransactionExt(ext_type=0),
                ),
                signatures=[],
            ),
        )
        account_entry = xdr_codec.LedgerEntry(
            last_modified_ledger_seq=1,
            entry_type=xdr_codec.LEDGER_ENTRY_TYPE_ACCOUNT,
            account=xdr_codec.AccountEntry(
                account_id=pubkey,
                balance=0,
                seq_num=0,
                num_sub_entries=0,
                inflation_dest=None,
                flags=0,
                home_domain="abc",
                thresholds=b"\x01\x02\x03\x04",
                signers=(),
            ),
        )
        data_entry = xdr_codec.LedgerEntry(
            last_modified_ledger_seq=1,
            entry_type=xdr_codec.LEDGER_ENTRY_TYPE_DATA,
            data=xdr_codec.DataEntry(account_id=pubkey, data_name=b"abc", data_value=b""),
        )
        contract_code_entry = xdr_codec.LedgerEntry(
            last_modified_ledger_seq=1,
            entry_type=xdr_codec.LEDGER_ENTRY_TYPE_CONTRACT_CODE,
            contract_code=xdr_codec.ContractCodeEntry(hash=b"\x55" * 32, code=b"abc"),
        )
        cases = {
            "Memo::TEXT": (
                "TransactionEnvelope",
                envelope,
                u32(xdr_codec.MEMO_TEXT) + u32(3) + b"abc\x00",
            ),
            "HomeDomain": (
                "LedgerEntry",
                account_entry,
                u32(3) + b"abc\x00",
            ),
            "DataName": (
                "LedgerEntry",
                data_entry,
                u32(3) + b"abc\x00",
            ),
            "ContractCode": (
                "LedgerEntry",
                contract_code_entry,
                u32(3) + b"abc\x00",
            ),
        }
        for label, (type_name, value, marker) in cases.items():
            with self.subTest(field=label):
                raw = xdr_codec.encode_xdr(type_name, value)
                index = raw.index(marker)
                pad_index = index + len(marker) - 1
                self.assertEqual(raw[pad_index], 0)
                corrupted = bytearray(raw)
                corrupted[pad_index] = 0xFF
                with self.assertRaises(xdr_codec.XdrCodecError) as caught:
                    xdr_codec.decode_xdr(type_name, bytes(corrupted))
                self.assertIn("non-zero padding", str(caught.exception))

    def test_writer_integer_methods_reject_bool_and_non_int(self) -> None:
        for method_name in (
            "write_int32",
            "write_uint32",
            "write_int64",
            "write_uint64",
        ):
            for bad in (True, False, 1.0, "1", None, b"\x00"):
                with self.subTest(method=method_name, value=bad):
                    writer = xdr_codec.XdrWriter()
                    with self.assertRaises(xdr_codec.XdrCodecError):
                        getattr(writer, method_name)(bad)

    def test_writer_integer_methods_enforce_bounds(self) -> None:
        specs = {
            "write_int32": (
                xdr_codec.XdrReader.read_int32,
                -(1 << 31),
                (1 << 31) - 1,
            ),
            "write_uint32": (
                xdr_codec.XdrReader.read_uint32,
                0,
                (1 << 32) - 1,
            ),
            "write_int64": (
                xdr_codec.XdrReader.read_int64,
                -(1 << 63),
                (1 << 63) - 1,
            ),
            "write_uint64": (
                xdr_codec.XdrReader.read_uint64,
                0,
                (1 << 64) - 1,
            ),
        }
        for method_name, (reader_method, low, high) in specs.items():
            for valid in (low, high):
                with self.subTest(method=method_name, value=valid):
                    writer = xdr_codec.XdrWriter()
                    getattr(writer, method_name)(valid)
                    reader = xdr_codec.XdrReader(writer.to_bytes())
                    self.assertEqual(reader_method(reader), valid)
            for invalid in (low - 1, high + 1):
                with self.subTest(method=method_name, value=invalid):
                    writer = xdr_codec.XdrWriter()
                    with self.assertRaises(xdr_codec.XdrCodecError):
                        getattr(writer, method_name)(invalid)

    def test_length_prefix_larger_than_input(self) -> None:
        # Length prefix claims 1000 bytes, but buffer has 4 bytes
        bad_len = (
            (2).to_bytes(4, "big")
            + (1).to_bytes(4, "big")
            + (b"\x55" * 32)
            + (1000).to_bytes(4, "big")
        )
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.decode_contract_executable(bad_len)

    def test_flipped_bits_rejected(self) -> None:
        # Test flipping bits in StellarValue basic
        valid = base64.b64decode(
            "EREREREREREREREREREREREREREREREREREREREREREAAAAAaOd4AAAAAAAAAAAA"
        )
        # Flip bit in upgrades count (offset 43) -> count becomes 1, input lacks upgrade entry
        corrupted = bytearray(valid)
        corrupted[43] ^= 1
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.decode_stellar_value(bytes(corrupted))

        # Flip bit in ext discriminant (offset 47) -> becomes discriminant 1 (SIGNED), lacks signature
        corrupted2 = bytearray(valid)
        corrupted2[47] ^= 1
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.decode_stellar_value(bytes(corrupted2))


class TransactionEnvelopeCodecTests(unittest.TestCase):
    """Codec-level tests for the TransactionEnvelope codec (F-089).

    The round-trip payloads are the pack's own crate-produced fixtures
    (``protocol-28/xdr/transaction-envelope/*.toml``): each ``value_base64``
    was produced by the official ``stellar-xdr`` 28.0.1 crate (features
    base64 and alloc) from the typed value whose generating expression is
    recorded in the fixture's header comment.  The fixture headers are the
    single source of truth for the bytes, so this file does not duplicate
    them.  The full generating program is quoted in the pull request that
    adds the fixtures.
    """

    FIXTURE_DIR = REPO_ROOT / "protocol-28" / "xdr" / "transaction-envelope"

    def _fixture_bytes(self, name: str) -> bytes:
        path = self.FIXTURE_DIR / name
        with open(path, "rb") as f:
            data = tomllib.load(f)
        self.assertEqual(data["type"], "TransactionEnvelope")
        return base64.b64decode(data["value_base64"])

    def test_pack_roundtrip_fixtures_decode_and_re_encode(self) -> None:
        fixtures = {
            "p28-xdr-transaction-envelope-v0-roundtrip.toml": xdr_codec.ENVELOPE_TYPE_TX_V0,
            "p28-xdr-transaction-envelope-v1-roundtrip.toml": xdr_codec.ENVELOPE_TYPE_TX,
            "p28-xdr-transaction-envelope-soroban-invoke-roundtrip.toml": xdr_codec.ENVELOPE_TYPE_TX,
            "p28-xdr-transaction-envelope-fee-bump-roundtrip.toml": xdr_codec.ENVELOPE_TYPE_TX_FEE_BUMP,
        }
        for name, envelope_type in fixtures.items():
            with self.subTest(fixture=name):
                raw = self._fixture_bytes(name)
                envelope = xdr_codec.decode_xdr("TransactionEnvelope", raw)
                self.assertEqual(envelope.envelope_type, envelope_type)
                self.assertEqual(xdr_codec.encode_xdr("TransactionEnvelope", envelope), raw)

    def test_v0_envelope_fields(self) -> None:
        raw = self._fixture_bytes("p28-xdr-transaction-envelope-v0-roundtrip.toml")
        envelope = xdr_codec.decode_transaction_envelope(raw)
        tx = envelope.v0.tx
        self.assertEqual(tx.fee, 100)
        self.assertEqual(tx.seq_num, 1_234_567)
        self.assertEqual(tx.memo.memo_type, xdr_codec.MEMO_NONE)
        self.assertIsNotNone(tx.time_bounds)
        self.assertEqual(tx.time_bounds.max_time, 1_760_000_000)
        self.assertEqual(len(tx.operations), 1)
        payment = tx.operations[0].body.payment
        self.assertEqual(tx.operations[0].body.op_type, xdr_codec.OPERATION_TYPE_PAYMENT)
        self.assertEqual(payment.amount, 1_000)
        self.assertEqual(payment.asset.asset_type, xdr_codec.ASSET_TYPE_NATIVE)

    def test_fee_bump_envelope_nests_an_inner_v1_envelope(self) -> None:
        raw = self._fixture_bytes("p28-xdr-transaction-envelope-fee-bump-roundtrip.toml")
        envelope = xdr_codec.decode_transaction_envelope(raw)
        fee_bump = envelope.fee_bump.tx
        self.assertEqual(fee_bump.fee, 200_000)
        self.assertEqual(fee_bump.inner_tx.tx.source_account.key_type, xdr_codec.KEY_TYPE_ED25519)
        self.assertEqual(fee_bump.inner_tx.tx.ext.ext_type, 0)

    def test_soroban_envelope_decodes_resources(self) -> None:
        raw = self._fixture_bytes("p28-xdr-transaction-envelope-soroban-invoke-roundtrip.toml")
        envelope = xdr_codec.decode_transaction_envelope(raw)
        tx = envelope.v1.tx
        self.assertEqual(tx.ext.ext_type, 1)
        soroban = tx.ext.soroban_data
        self.assertEqual(soroban.resource_fee, 1_000)
        self.assertEqual(soroban.resources.instructions, 1_000)
        self.assertEqual(soroban.resources.disk_read_bytes, 100)
        self.assertEqual(soroban.resources.write_bytes, 100)
        invoke = tx.operations[0].body.invoke_host_function
        self.assertEqual(
            invoke.host_function.host_function_type,
            xdr_codec.HOST_FUNCTION_TYPE_INVOKE_CONTRACT,
        )
        self.assertEqual(invoke.host_function.invoke_contract.function_name, "hello")

    def test_truncation_at_every_byte_offset(self) -> None:
        for name in (
            "p28-xdr-transaction-envelope-v0-roundtrip.toml",
            "p28-xdr-transaction-envelope-v1-roundtrip.toml",
            "p28-xdr-transaction-envelope-soroban-invoke-roundtrip.toml",
            "p28-xdr-transaction-envelope-fee-bump-roundtrip.toml",
        ):
            full = self._fixture_bytes(name)
            for length in range(len(full)):
                with self.subTest(fixture=name, offset=length):
                    with self.assertRaises(xdr_codec.XdrCodecError):
                        xdr_codec.decode_xdr("TransactionEnvelope", full[:length])

    def test_every_bit_flip_is_rejected_or_changes_the_payload(self) -> None:
        for name in (
            "p28-xdr-transaction-envelope-v0-roundtrip.toml",
            "p28-xdr-transaction-envelope-v1-roundtrip.toml",
            "p28-xdr-transaction-envelope-soroban-invoke-roundtrip.toml",
            "p28-xdr-transaction-envelope-fee-bump-roundtrip.toml",
        ):
            full = self._fixture_bytes(name)
            for index in range(len(full)):
                for bit in range(8):
                    corrupted = bytearray(full)
                    corrupted[index] ^= 1 << bit
                    with self.subTest(fixture=name, byte=index, bit=bit):
                        try:
                            decoded = xdr_codec.decode_xdr("TransactionEnvelope", bytes(corrupted))
                            re_encoded = xdr_codec.encode_xdr("TransactionEnvelope", decoded)
                        except xdr_codec.XdrCodecError:
                            continue
                        self.assertNotEqual(
                            re_encoded,
                            full,
                            f"a bit flip at byte {index} bit {bit} decoded unchanged",
                        )

    def test_trailing_bytes_rejected(self) -> None:
        raw = self._fixture_bytes("p28-xdr-transaction-envelope-v1-roundtrip.toml")
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.decode_xdr("TransactionEnvelope", raw + b"\x00")

    def test_unknown_envelope_type_rejected(self) -> None:
        raw = self._fixture_bytes("p28-xdr-transaction-envelope-v1-roundtrip.toml")
        mutated = bytearray(raw)
        mutated[0:4] = (63).to_bytes(4, "big")
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("TransactionEnvelope", bytes(mutated))
        self.assertIn("discriminant", str(caught.exception))

    def test_unsupported_operation_arm_rejected(self) -> None:
        # OperationType 27 is the first value past RESTORE_FOOTPRINT (26), which the
        # pinned Stellar-transaction.x does not define; the codec must refuse it.
        raw = self._fixture_bytes("p28-xdr-transaction-envelope-v0-roundtrip.toml")
        mutated = bytearray(raw)
        mutated[80:84] = (27).to_bytes(4, "big")
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("TransactionEnvelope", bytes(mutated))
        self.assertIn("unsupported OperationType arm", str(caught.exception))

    def test_unknown_preconditions_arm_rejected(self) -> None:
        # PreconditionType 0, 1 and 2 are defined; 3 is the first undefined value.
        raw = self._fixture_bytes("p28-xdr-transaction-envelope-v1-roundtrip.toml")
        mutated = bytearray(raw)
        mutated[52:56] = (3).to_bytes(4, "big")
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("TransactionEnvelope", bytes(mutated))
        self.assertIn("unknown PreconditionType discriminant: 3", str(caught.exception))

    def test_unsupported_type_name_rejected(self) -> None:
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec.decode_xdr("LedgerEntry", b"\x00\x00\x00\x00")


LEDGER_ENTRY_DIR = REPO_ROOT / "protocol-28" / "xdr" / "ledger-entry"
ENVELOPE_DIR = REPO_ROOT / "protocol-28" / "xdr" / "transaction-envelope"
CONFIG_SETTING_VECTORS = REPO_ROOT / "tests" / "vectors" / "config_setting" / "all_arms.json"


def _fixture(directory: Path, slug: str) -> tuple[dict, bytes]:
    with open(directory / f"p28-xdr-{directory.name}-{slug}.toml", "rb") as f:
        data = tomllib.load(f)
    return data, base64.b64decode(data["value_base64"], validate=True)


def _patched(raw: bytes, offset: int, old: int, new: int) -> bytes:
    assert int.from_bytes(raw[offset : offset + 4], "big") == old
    return raw[:offset] + new.to_bytes(4, "big") + raw[offset + 4 :]


class LedgerEntryArmCodecTests(unittest.TestCase):
    """CLAIMABLE_BALANCE, LIQUIDITY_POOL and CONFIG_SETTING ledger entries (issue #718)."""

    ROUNDTRIPS = (
        "claimable-balance-predicates",
        "claimable-balance-ext-v1-flags",
        "liquidity-pool-constant-product",
        "config-setting-contract-compute",
        "config-setting-cost-params-cpu",
        "config-setting-state-size-window",
        "config-setting-eviction-iterator",
        "config-setting-frozen-keys-delta",
    )
    FAILURES = (
        (
            "claimable-balance-predicate-unknown-discriminant",
            "unknown ClaimPredicateType discriminant: 6",
        ),
        (
            "claimable-balance-predicate-and-three-children",
            "child list length prefix 3 exceeds maximum 2",
        ),
        ("config-setting-unknown-id", "unknown ConfigSettingID discriminant: 21"),
        ("liquidity-pool-unknown-type", "unknown LiquidityPoolType discriminant: 1"),
    )

    def test_fixtures_roundtrip_byte_for_byte(self) -> None:
        for slug in self.ROUNDTRIPS:
            with self.subTest(slug):
                data, raw = _fixture(LEDGER_ENTRY_DIR, slug)
                self.assertEqual(data["kind"], "roundtrip")
                decoded = xdr_codec.decode_xdr("LedgerEntry", raw)
                self.assertEqual(xdr_codec.encode_xdr("LedgerEntry", decoded), raw)

    def test_failure_fixtures_are_rejected_with_a_specific_message(self) -> None:
        for slug, message in self.FAILURES:
            with self.subTest(slug):
                data, raw = _fixture(LEDGER_ENTRY_DIR, slug)
                self.assertEqual(data["kind"], "decode-failure")
                with self.assertRaises(xdr_codec.XdrCodecError) as caught:
                    xdr_codec.decode_xdr("LedgerEntry", raw)
                self.assertIn(message, str(caught.exception))

    def test_every_truncation_is_rejected(self) -> None:
        for slug in self.ROUNDTRIPS:
            _, raw = _fixture(LEDGER_ENTRY_DIR, slug)
            for length in range(len(raw)):
                with self.subTest(slug=slug, length=length):
                    with self.assertRaises(xdr_codec.XdrCodecError):
                        xdr_codec.decode_xdr("LedgerEntry", raw[:length])

    def test_claimable_balance_fields(self) -> None:
        _, raw = _fixture(LEDGER_ENTRY_DIR, "claimable-balance-predicates")
        entry = xdr_codec.decode_ledger_entry(raw)
        self.assertEqual(entry.entry_type, xdr_codec.LEDGER_ENTRY_TYPE_CLAIMABLE_BALANCE)
        balance = entry.claimable_balance
        self.assertEqual(balance.balance_id, b"\x55" * 32)
        self.assertEqual(balance.amount, 5_000_000)
        self.assertIsNone(balance.flags)
        first, second = balance.claimants
        self.assertEqual(first.predicate.predicate_type, 0)
        and_predicate = second.predicate
        self.assertEqual(and_predicate.predicate_type, 1)
        before, negated = and_predicate.children
        self.assertEqual(before.time, 1_800_000_000)
        self.assertEqual(negated.child.time, 86_400)

    def test_claimable_balance_v1_flags_and_absent_not_predicate(self) -> None:
        _, raw = _fixture(LEDGER_ENTRY_DIR, "claimable-balance-ext-v1-flags")
        balance = xdr_codec.decode_ledger_entry(raw).claimable_balance
        self.assertEqual(balance.flags, 1)
        (claimant,) = balance.claimants
        absent, relative = claimant.predicate.children
        self.assertIsNone(absent.child)
        self.assertEqual(relative.time, 3_600)

    def test_liquidity_pool_fields(self) -> None:
        _, raw = _fixture(LEDGER_ENTRY_DIR, "liquidity-pool-constant-product")
        pool = xdr_codec.decode_ledger_entry(raw).liquidity_pool
        self.assertEqual(pool.pool_id, b"\x66" * 32)
        self.assertEqual(pool.asset_a.asset_type, 0)
        self.assertEqual(pool.asset_b.asset_type, 1)
        self.assertEqual((pool.fee, pool.reserve_a, pool.reserve_b), (30, 10_000_000, 20_000_000))
        self.assertEqual(
            (pool.total_pool_shares, pool.pool_shares_trust_line_count), (14_142_135, 3)
        )

    def test_every_config_setting_arm_roundtrips(self) -> None:
        vectors = json.loads(CONFIG_SETTING_VECTORS.read_text(encoding="utf-8"))["vectors"]
        self.assertEqual(sorted(int(k) for k in vectors), list(range(21)))
        for key, vector in vectors.items():
            with self.subTest(setting_id=key, name=vector["name"]):
                raw = base64.b64decode(vector["value_base64"], validate=True)
                entry = xdr_codec.decode_xdr("LedgerEntry", raw)
                self.assertEqual(entry.entry_type, xdr_codec.LEDGER_ENTRY_TYPE_CONFIG_SETTING)
                self.assertEqual(entry.config_setting.setting_id, int(key))
                self.assertEqual(xdr_codec.encode_xdr("LedgerEntry", entry), raw)

    def test_config_setting_values(self) -> None:
        _, raw = _fixture(LEDGER_ENTRY_DIR, "config-setting-contract-compute")
        setting = xdr_codec.decode_ledger_entry(raw).config_setting
        self.assertEqual(setting.value, (500_000_000, 100_000_000, 25, 40_000_000))
        _, raw = _fixture(LEDGER_ENTRY_DIR, "config-setting-cost-params-cpu")
        self.assertEqual(
            xdr_codec.decode_ledger_entry(raw).config_setting.value, ((100, 0), (101, -2))
        )
        _, raw = _fixture(LEDGER_ENTRY_DIR, "config-setting-eviction-iterator")
        self.assertEqual(
            xdr_codec.decode_ledger_entry(raw).config_setting.value, (4, True, 123_456_789)
        )

    def test_bool_word_other_than_zero_or_one_is_rejected(self) -> None:
        # stellar-xdr reads any word other than 1 as false; that cannot round-trip, so
        # this codec rejects it instead of silently normalising.
        _, raw = _fixture(LEDGER_ENTRY_DIR, "config-setting-eviction-iterator")
        offset = raw.index((4).to_bytes(4, "big") + (1).to_bytes(4, "big")) + 4
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("LedgerEntry", _patched(raw, offset, 1, 2))
        self.assertIn("invalid bool word: 2", str(caught.exception))

    def test_cost_params_over_the_count_limit_are_rejected(self) -> None:
        _, raw = _fixture(LEDGER_ENTRY_DIR, "config-setting-cost-params-cpu")
        offset = raw.index((6).to_bytes(4, "big") + (2).to_bytes(4, "big")) + 4
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("LedgerEntry", _patched(raw, offset, 2, 1025))
        self.assertIn("exceeds maximum 1024", str(caught.exception))

    def test_more_than_ten_claimants_are_rejected(self) -> None:
        _, raw = _fixture(LEDGER_ENTRY_DIR, "claimable-balance-predicates")
        offset = raw.index(b"\x55" * 32) + 32
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("LedgerEntry", _patched(raw, offset, 2, 11))
        self.assertIn("claimants length prefix 11 exceeds maximum 10", str(caught.exception))

    def test_unsupported_ext_discriminants_are_rejected(self) -> None:
        _, raw = _fixture(LEDGER_ENTRY_DIR, "claimable-balance-ext-v1-flags")
        offset = len(raw) - 4 - 4 - 4 - 4  # LedgerEntry ext, flags, nested ext, entry ext
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("LedgerEntry", _patched(raw, offset, 1, 2))
        self.assertIn("ClaimableBalanceEntry ext discriminant: 2", str(caught.exception))

    def test_nesting_beyond_the_predicate_depth_limit_is_a_codec_error(self) -> None:
        from tests import claimant_xdr

        predicate = claimant_xdr.ClaimPredicate(
            predicate_type=claimant_xdr.CLAIM_PREDICATE_UNCONDITIONAL
        )
        for _ in range(claimant_xdr.MAX_PREDICATE_DEPTH + 1):
            predicate = claimant_xdr.ClaimPredicate(
                predicate_type=claimant_xdr.CLAIM_PREDICATE_NOT, child=predicate
            )
        with self.assertRaises(claimant_xdr.ClaimantCodecError):
            claimant_xdr.encode_predicate(xdr_codec.XdrWriter(), predicate)

    def test_encoding_rejects_malformed_values(self) -> None:
        from tests import config_setting_xdr

        writer = xdr_codec.XdrWriter()
        for entry in (
            config_setting_xdr.ConfigSettingEntry(99, 1),
            config_setting_xdr.ConfigSettingEntry(0, 2**32),
            config_setting_xdr.ConfigSettingEntry(1, (1, 2, 3)),
            config_setting_xdr.ConfigSettingEntry(13, (1, 1, 2)),
        ):
            with (
                self.subTest(entry=entry),
                self.assertRaises(config_setting_xdr.ConfigSettingCodecError),
            ):
                config_setting_xdr.encode_config_setting_entry(writer, entry)


class PreconditionsV2CodecTests(unittest.TestCase):
    """PRECOND_V2 (issue #718)."""

    def test_fixtures_roundtrip_and_decode_every_field(self) -> None:
        for slug in ("precond-v2-all-fields", "precond-v2-empty"):
            with self.subTest(slug):
                _, raw = _fixture(ENVELOPE_DIR, slug)
                envelope = xdr_codec.decode_xdr("TransactionEnvelope", raw)
                self.assertEqual(xdr_codec.encode_xdr("TransactionEnvelope", envelope), raw)
        _, raw = _fixture(ENVELOPE_DIR, "precond-v2-all-fields")
        cond = xdr_codec.decode_transaction_envelope(raw).v1.tx.cond
        self.assertEqual(cond.precond_type, xdr_codec.PRECOND_V2)
        v2 = cond.v2
        self.assertEqual(
            (v2.time_bounds.min_time, v2.time_bounds.max_time), (1_000, 2_000_000_000)
        )
        self.assertEqual((v2.ledger_bounds.min_ledger, v2.ledger_bounds.max_ledger), (10, 0))
        self.assertEqual(
            (v2.min_seq_num, v2.min_seq_age, v2.min_seq_ledger_gap), (3_456_788, 3_600, 5)
        )
        plain, signed = v2.extra_signers
        self.assertEqual((plain.key_type, plain.key, plain.payload), (0, b"\x99" * 32, None))
        self.assertEqual((signed.key_type, signed.payload), (3, bytes([1, 2, 3, 4, 5])))
        _, raw = _fixture(ENVELOPE_DIR, "precond-v2-empty")
        empty = xdr_codec.decode_transaction_envelope(raw).v1.tx.cond.v2
        self.assertEqual(
            (empty.time_bounds, empty.ledger_bounds, empty.min_seq_num, empty.extra_signers),
            (None, None, None, ()),
        )

    def test_failure_fixture_is_rejected(self) -> None:
        data, raw = _fixture(ENVELOPE_DIR, "precond-v2-three-extra-signers")
        self.assertEqual(data["kind"], "decode-failure")
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("TransactionEnvelope", raw)
        self.assertIn("extraSigners length prefix 3 exceeds maximum 2", str(caught.exception))

    def test_every_truncation_is_rejected(self) -> None:
        _, raw = _fixture(ENVELOPE_DIR, "precond-v2-all-fields")
        for length in range(len(raw)):
            with self.subTest(length=length), self.assertRaises(xdr_codec.XdrCodecError):
                xdr_codec.decode_xdr("TransactionEnvelope", raw[:length])

    def test_unknown_signer_key_type_and_oversize_payload_are_rejected(self) -> None:
        _, raw = _fixture(ENVELOPE_DIR, "precond-v2-all-fields")
        signed = raw.index(b"\xaa" * 32) - 4
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("TransactionEnvelope", _patched(raw, signed, 3, 4))
        self.assertIn("unknown SignerKeyType discriminant: 4", str(caught.exception))
        length = raw.index(b"\xaa" * 32) + 32
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("TransactionEnvelope", _patched(raw, length, 5, 65))
        self.assertIn("exceeds maximum allowed 64", str(caught.exception))

    def test_encoding_rejects_a_missing_v2_body(self) -> None:
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec._encode_preconditions(
                xdr_codec.XdrWriter(), xdr_codec.Preconditions(precond_type=xdr_codec.PRECOND_V2)
            )


class CreateContractCodecTests(unittest.TestCase):
    """HOST_FUNCTION_TYPE_CREATE_CONTRACT and CREATE_CONTRACT_V2 (issue #718)."""

    def _host_function(self, slug: str) -> xdr_codec.HostFunction:
        _, raw = _fixture(ENVELOPE_DIR, slug)
        envelope = xdr_codec.decode_xdr("TransactionEnvelope", raw)
        self.assertEqual(xdr_codec.encode_xdr("TransactionEnvelope", envelope), raw)
        return envelope.v1.tx.operations[0].body.invoke_host_function.host_function

    def test_create_contract_from_address(self) -> None:
        function = self._host_function("create-contract-from-address")
        self.assertEqual(function.host_function_type, xdr_codec.HOST_FUNCTION_TYPE_CREATE_CONTRACT)
        args = function.create_contract
        self.assertIsNone(args.constructor_args)
        preimage = args.contract_id_preimage
        self.assertEqual(preimage.preimage_type, xdr_codec.CONTRACT_ID_PREIMAGE_FROM_ADDRESS)
        self.assertEqual(preimage.salt, b"\x42" * 32)
        self.assertEqual(args.executable.wasm_hash, b"\x99" * 32)

    def test_create_contract_v2_with_asset_preimage_and_constructor_args(self) -> None:
        function = self._host_function("create-contract-v2-constructor-args")
        self.assertEqual(
            function.host_function_type, xdr_codec.HOST_FUNCTION_TYPE_CREATE_CONTRACT_V2
        )
        args = function.create_contract
        self.assertEqual(
            args.contract_id_preimage.preimage_type, xdr_codec.CONTRACT_ID_PREIMAGE_FROM_ASSET
        )
        self.assertEqual(
            args.executable.executable_type, xdr_codec.CONTRACT_EXECUTABLE_STELLAR_ASSET
        )
        self.assertEqual(args.constructor_args, [("u32", 7), ("symbol", "admin")])

    def test_create_contract_v2_with_external_reference(self) -> None:
        args = self._host_function("create-contract-v2-external-ref").create_contract
        self.assertEqual(args.constructor_args, [])
        reference = args.executable.external_ref
        self.assertEqual(reference.tag, "v1")
        self.assertEqual(reference.executable_owner.contract_id, b"\xcd" * 32)

    def test_failure_fixture_is_rejected(self) -> None:
        data, raw = _fixture(ENVELOPE_DIR, "create-contract-unknown-preimage-type")
        self.assertEqual(data["kind"], "decode-failure")
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("TransactionEnvelope", raw)
        self.assertIn("unknown ContractIDPreimageType discriminant: 2", str(caught.exception))

    def test_every_truncation_is_rejected(self) -> None:
        for slug in ("create-contract-from-address", "create-contract-v2-constructor-args"):
            _, raw = _fixture(ENVELOPE_DIR, slug)
            for length in range(len(raw)):
                with (
                    self.subTest(slug=slug, length=length),
                    self.assertRaises(xdr_codec.XdrCodecError),
                ):
                    xdr_codec.decode_xdr("TransactionEnvelope", raw[:length])

    def test_invalid_constructor_argument_is_a_codec_error(self) -> None:
        _, raw = _fixture(ENVELOPE_DIR, "create-contract-v2-constructor-args")
        offset = raw.index((3).to_bytes(4, "big") + (7).to_bytes(4, "big"))
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.decode_xdr("TransactionEnvelope", _patched(raw, offset, 3, 23))
        self.assertIn("invalid SCVal in vector", str(caught.exception))

    def test_constructor_args_must_match_the_arm(self) -> None:
        v1 = self._host_function("create-contract-from-address")
        v2 = self._host_function("create-contract-v2-constructor-args")
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec._encode_create_contract_args(xdr_codec.XdrWriter(), v1.create_contract, True)
        with self.assertRaises(xdr_codec.XdrCodecError):
            xdr_codec._encode_create_contract_args(
                xdr_codec.XdrWriter(), v2.create_contract, False
            )


class EncodeLimitTests(unittest.TestCase):
    """Encode-time vector limits for operations, signatures and signers (issue #741)."""

    def _payment_operation(self) -> xdr_codec.Operation:
        return xdr_codec.Operation(
            source_account=None,
            body=xdr_codec.OperationBody(
                op_type=xdr_codec.OPERATION_TYPE_PAYMENT,
                payment=xdr_codec.PaymentOp(
                    destination=xdr_codec.MuxedAccount(
                        key_type=xdr_codec.KEY_TYPE_ED25519,
                        ed25519=b"\x22" * 32,
                    ),
                    asset=xdr_codec.Asset(asset_type=xdr_codec.ASSET_TYPE_NATIVE),
                    amount=1,
                ),
            ),
        )

    def _envelope(self, operations=(), signatures=()):
        return xdr_codec.TransactionEnvelope(
            envelope_type=xdr_codec.ENVELOPE_TYPE_TX,
            v1=xdr_codec.TransactionV1Envelope(
                tx=xdr_codec.Transaction(
                    source_account=xdr_codec.MuxedAccount(
                        key_type=xdr_codec.KEY_TYPE_ED25519,
                        ed25519=b"\x11" * 32,
                    ),
                    fee=100,
                    seq_num=1,
                    cond=xdr_codec.Preconditions(precond_type=xdr_codec.PRECOND_NONE),
                    memo=xdr_codec.Memo(memo_type=xdr_codec.MEMO_NONE),
                    operations=list(operations),
                    ext=xdr_codec.TransactionExt(ext_type=0),
                ),
                signatures=list(signatures),
            ),
        )

    def _account_entry(self, signers):
        return xdr_codec.LedgerEntry(
            last_modified_ledger_seq=1,
            entry_type=xdr_codec.LEDGER_ENTRY_TYPE_ACCOUNT,
            account=xdr_codec.AccountEntry(
                account_id=xdr_codec.PublicKey(
                    key_type=xdr_codec.PUBLIC_KEY_TYPE_ED25519,
                    ed25519=b"\x11" * 32,
                ),
                balance=0,
                seq_num=0,
                num_sub_entries=0,
                inflation_dest=None,
                flags=0,
                home_domain="",
                thresholds=b"\x01\x02\x03\x04",
                signers=tuple(signers),
            ),
        )

    def test_operations_over_max_are_rejected_on_encode(self) -> None:
        ops = [self._payment_operation() for _ in range(xdr_codec.MAX_OPS_PER_TX)]
        self.assertEqual(len(ops), 100)
        xdr_codec.encode_xdr("TransactionEnvelope", self._envelope(operations=ops))
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.encode_xdr(
                "TransactionEnvelope",
                self._envelope(operations=ops + [self._payment_operation()]),
            )
        self.assertIn("operations count 101 exceeds maximum 100", str(caught.exception))

    def test_signatures_over_max_are_rejected_on_encode(self) -> None:
        sig = xdr_codec.DecoratedSignature(hint=b"\x00" * 4, signature=b"")
        sigs = [sig] * xdr_codec.MAX_SIGNATURES
        self.assertEqual(len(sigs), 20)
        xdr_codec.encode_xdr("TransactionEnvelope", self._envelope(signatures=sigs))
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.encode_xdr("TransactionEnvelope", self._envelope(signatures=sigs + [sig]))
        self.assertIn("signatures count 21 exceeds maximum 20", str(caught.exception))

    def test_signers_over_max_are_rejected_on_encode(self) -> None:
        signer = xdr_codec.Signer(key_type=0, key=b"\x11" * 32, weight=1)
        signers = [signer] * 20
        xdr_codec.encode_xdr("LedgerEntry", self._account_entry(signers))
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.encode_xdr("LedgerEntry", self._account_entry(signers + [signer]))
        self.assertIn("signers count 21 exceeds maximum 20", str(caught.exception))


class LedgerEntryCodecTests(unittest.TestCase):
    """Codec-level regression tests for LedgerEntry fixtures."""

    FIXTURE_DIR = REPO_ROOT / "protocol-28" / "xdr" / "ledger-entry"

    FIXTURE_NAMES = (
        "p28-xdr-ledger-entry-account.toml",
        "p28-xdr-ledger-entry-trustline.toml",
        "p28-xdr-ledger-entry-offer-roundtrip.toml",
        "p28-xdr-ledger-entry-data-roundtrip.toml",
        "p28-xdr-ledger-entry-contract-data.toml",
        "p28-xdr-ledger-entry-contract-code.toml",
        "p28-xdr-ledger-entry-ttl.toml",
        "p28-xdr-ledger-entry-last-modified-u32-max.toml",
    )

    def _fixture_bytes(self, name: str) -> bytes:
        path = self.FIXTURE_DIR / name
        with open(path, "rb") as f:
            data = tomllib.load(f)
        self.assertEqual(data["type"], "LedgerEntry")
        return base64.b64decode(data["value_base64"])

    def test_pack_roundtrip_fixtures_decode_and_re_encode(self) -> None:
        for name in self.FIXTURE_NAMES:
            with self.subTest(fixture=name):
                raw = self._fixture_bytes(name)
                entry = xdr_codec.decode_xdr("LedgerEntry", raw)
                self.assertEqual(
                    xdr_codec.encode_xdr("LedgerEntry", entry),
                    raw,
                )

    def test_truncation_at_every_byte_offset(self) -> None:
        for name in self.FIXTURE_NAMES:
            full = self._fixture_bytes(name)
            for length in range(len(full)):
                with self.subTest(fixture=name, offset=length):
                    with self.assertRaises(xdr_codec.XdrCodecError):
                        xdr_codec.decode_xdr("LedgerEntry", full[:length])

    def test_every_bit_flip_is_rejected_or_changes_the_payload(self) -> None:
        for name in self.FIXTURE_NAMES:
            full = self._fixture_bytes(name)
            for index in range(len(full)):
                for bit in range(8):
                    corrupted = bytearray(full)
                    corrupted[index] ^= 1 << bit
                    with self.subTest(fixture=name, byte=index, bit=bit):
                        try:
                            decoded = xdr_codec.decode_xdr("LedgerEntry", bytes(corrupted))
                            re_encoded = xdr_codec.encode_xdr("LedgerEntry", decoded)
                        except xdr_codec.XdrCodecError:
                            continue
                        self.assertNotEqual(
                            re_encoded,
                            full,
                            f"a bit flip at byte {index} bit {bit} decoded unchanged",
                        )


if __name__ == "__main__":
    unittest.main()
